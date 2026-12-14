"""ScanCode Toolkit run inside this process over the real tree of a snapshot, one file at a time.

Importing this module imports ScanCode Toolkit, which the package's 'scan' extra installs, and ScanCode changes
multiprocessing's pool when it is imported, so only a scan imports it.
"""

import functools
import multiprocessing
import multiprocessing.connection
import resource
import shutil
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from multiprocessing.connection import Connection
from pathlib import Path
from typing import Any, cast

import scancode_config
from commoncode.resource import Codebase
from formattedcode.output_json import get_results
from licensedcode.detection import LicenseDetectionFromResult, find_referenced_resource
from plugincode import PluginManager
from scancode import Scanner
from scancode import cli as scancode_cli

# The scans that the evidence reads, as ScanCode's command-line options --license, --classify,
# --license-references, --summary, and --package name them.
_SCANS: Mapping[str, Any] = {
    "license": True,
    "classify": True,
    "license_references": True,
    "summary": True,
    "package": True,
}
_STAGES = ("pre_scan", "scan", "post_scan", "output_filter")

ScanResult = tuple[str, str, list[str], float, dict[str, Any], dict[str, float] | None]


class SessionError(Exception):
    """An error of ScanCode Toolkit that concerns the scan as a whole rather than one file."""


class BackslashName(Exception):
    """A file that the scan reads and that ScanCode Toolkit cannot tell apart, because it reads a backslash in a name
    as a separator: a file whose own name holds a backslash, or whose path another file's name gives."""


class Session:
    """ScanCode Toolkit's view of a tree, with its plugins set up and its license index loaded, on which chosen files
    are scanned, each in a forked child process, before ScanCode's own post-scan steps run over them."""

    def __init__(self, root: Path, license_score: int, timeout: int, memory_limit: int, processes: int) -> None:
        options: dict[str, Any] = {option.name: option.default for option in scancode_cli.plugin_options}
        options.update(_SCANS)
        options.update(
            input=str(root),
            license_score=license_score,
            timeout=timeout,
            processes=processes,
            strip_root=False,
            full_root=False,
            quiet=True,
            verbose=False,
            from_json=False,
            timing=False,
            max_in_memory=0,
            test_mode=False,
            test_slow_mode=False,
            test_error_mode=False,
        )
        self.options = options
        self.timeout = timeout
        self.memory_limit = memory_limit
        self.location = root
        self.processes = max(processes, 1)
        self.plugins = _setup_plugins(options)
        resource_attributes = _attributes(self.plugins, "resource_attributes", options)
        codebase_attributes = _attributes(self.plugins, "codebase_attributes", options)
        # With max_in_memory=0 every resource stays in memory, so the post-scan steps' changes to them are kept.
        self.codebase = Codebase(
            location=str(root),
            resource_attributes=resource_attributes,
            codebase_attributes=codebase_attributes,
            max_in_memory=0,
        )
        self.codebase.get_or_create_current_header().tool_name = "scancode-toolkit"
        self.root: str = self.codebase.root.path
        self.scanners = [Scanner(name=p.name, function=p.get_scanner(**options)) for p in self.plugins["scan"]]
        self.scanned: list[str] = []

    def _path(self, relative: str) -> str:
        return f"{self.root}/{relative}"

    def _location(self, relative: str) -> str:
        """Return the location of the file at a path relative to the root, or raise BackslashName when the file's name
        holds a backslash or ScanCode's resource at that path is another file."""
        if "\\" in relative:
            raise BackslashName(
                f"ScanCode Toolkit reads the backslash in the name of the declaring file {relative} as a separator, so "
                "it cannot scan the file"
            )
        location = Path(self.codebase.get_resource(self._path(relative)).location)
        if location != self.location / relative:
            other = location.relative_to(self.location).as_posix()
            raise BackslashName(
                f"ScanCode Toolkit reads the backslashes in the name of the file {other} as separators, which gives it "
                f"the path of the file {relative} that the scan reads"
            )
        return str(location)

    def scan(self, paths: Sequence[str]) -> None:
        """Scan the files at these paths relative to the root, each in a forked child process, recording an error for
        a file whose scan fails, times out, or ends its process."""
        work = [(self._location(p), self._path(p)) for p in paths]
        runner = functools.partial(
            scancode_cli.scan_resource, scanners=self.scanners, timeout=self.timeout, with_timing=False
        )
        for path, errors, result in self._forked(runner, work):
            target = self.codebase.get_resource(path)
            target.scan_errors.extend(errors)
            for key, value in result.items():
                if not value:
                    continue
                if key.startswith("extra_data."):
                    target.extra_data[key.removeprefix("extra_data.")] = value
                else:
                    setattr(target, key, value)
            self.codebase.save_resource(target)
        self.scanned.extend(paths)

    def _forked(
        self, runner: Callable[[tuple[str, str]], ScanResult], work: Sequence[tuple[str, str]]
    ) -> Iterator[tuple[str, list[str], dict[str, Any]]]:
        """Yield each file's scan errors and results, scanning at most `processes` files at once."""
        context = multiprocessing.get_context("fork")
        pending = list(work)
        running: dict[Connection, tuple[Any, str, float]] = {}
        deadline_seconds = 2 * self.timeout + 5
        while pending or running:
            while pending and len(running) < self.processes:
                location, path = pending.pop(0)
                receiver, sender = context.Pipe(duplex=False)
                process = context.Process(target=_child, args=(sender, runner, location, path, self.memory_limit))
                process.start()
                sender.close()
                running[receiver] = (process, path, time.monotonic() + deadline_seconds)
            ready = multiprocessing.connection.wait(list(running), timeout=1)
            now = time.monotonic()
            for connection in list(running):
                process, path, deadline = running[connection]
                outcome: tuple[list[str], dict[str, Any]] | None = None
                if connection in ready:
                    try:
                        _, _, errors, _, result, _ = connection.recv()
                        outcome = (errors, result)
                    except EOFError:
                        process.join()
                        outcome = ([f"ERROR: the process that scanned the file ended with status {process.exitcode}"], {})
                elif now > deadline:
                    process.kill()
                    outcome = ([f"ERROR: the process that scanned the file was killed after {deadline_seconds} seconds"], {})
                if outcome is not None:
                    del running[connection]
                    connection.close()
                    process.join()
                    yield path, outcome[0], outcome[1]

    def referenced(self, path: str, manifest: bool) -> list[str]:
        """Return the paths, relative to the root, of the files that ScanCode's own lookup finds for the referenced
        file names of the rules of the matches of a scanned file's detections: those of the license fields of its
        package data for a manifest, and those of its text otherwise, or none for a file whose scan has errors, since
        the evidence records no detection of it."""
        scanned = self.codebase.get_resource(self._path(path))
        mappings: list[Any] = []
        if scanned.scan_errors:
            return []
        if manifest:
            for package in scanned.package_data:
                mappings.extend(package.get("license_detections") or [])
        else:
            mappings.extend(scanned.license_detections)
        found: list[str] = []
        for mapping in mappings:
            detection = LicenseDetectionFromResult.from_license_detection_mapping(mapping, file_path=scanned.path)
            for match in detection.matches:
                for name in match.rule.referenced_filenames or ():
                    target = find_referenced_resource(name, scanned, self.codebase)
                    if target is not None and target.is_file:
                        found.append(str(target.path).removeprefix(f"{self.root}/"))
        return list(dict.fromkeys(found))

    def _prune(self, directory: Any, keep: set[str]) -> None:
        """Remove every resource under a directory whose path is not kept, finding each through its directory."""
        # ScanCode reads a backslash in a name as a separator, so such a resource has no parent to find it by.
        for child in directory.children(self.codebase):
            if child.path in keep:
                if not child.is_file:
                    self._prune(child, keep)
                continue
            for descendant in child.walk(self.codebase, topdown=False):
                self.codebase._remove_resource(descendant)  # pyright: ignore[reportPrivateUsage]
            self.codebase._remove_resource(child)  # pyright: ignore[reportPrivateUsage]
            directory.children_names.remove(child.name)
        directory.save(self.codebase)

    def finish(self) -> dict[str, Any]:
        """Run ScanCode's post-scan steps over the scanned files in a forked child process, under the same memory limit
        and kill deadline as the scan of one file, and return ScanCode's results, or raise SessionError when the steps
        fail, run out of memory, or are killed."""
        context = multiprocessing.get_context("fork")
        receiver, sender = context.Pipe(duplex=False)
        process = context.Process(target=self._finish_child, args=(sender,))
        process.start()
        sender.close()
        deadline_seconds = 2 * self.timeout + 5
        try:
            if not receiver.poll(deadline_seconds):
                process.kill()
                raise SessionError(f"ScanCode Toolkit's post-scan steps were killed after {deadline_seconds} seconds")
            try:
                failure, value = receiver.recv()
            except EOFError:
                process.join()
                raise SessionError(
                    f"the process that ran ScanCode Toolkit's post-scan steps ended with status {process.exitcode}"
                ) from None
        finally:
            receiver.close()
            process.join()
        if failure:
            raise SessionError(value)
        return cast(dict[str, Any], value)

    def _finish_child(self, sender: Connection) -> None:
        resource.setrlimit(resource.RLIMIT_AS, (self.memory_limit, self.memory_limit))
        try:
            sender.send((False, self._post_scan()))
        except SessionError as error:
            sender.send((True, str(error)))
        except MemoryError:
            sender.send((True, self._out_of_memory()))
        sender.close()

    def _out_of_memory(self) -> str:
        return f"ScanCode Toolkit's post-scan steps needed more than the memory limit of {self.memory_limit} bytes"

    def _post_scan(self) -> dict[str, Any]:
        """Remove every resource that is neither a scanned file nor a directory that holds one, run ScanCode's
        pre-scan, codebase, post-scan, and output-filter steps over the rest, and return ScanCode's results."""
        keep = {self.root}
        for path in self.scanned:
            parts = self._path(path).split("/")
            keep.update("/".join(parts[:i]) for i in range(1, len(parts) + 1))
        self._prune(self.codebase.root, keep)
        for stage in _STAGES:
            ok = scancode_cli.run_codebase_plugins(
                stage=stage,
                plugins=self.plugins[stage],
                codebase=self.codebase,
                kwargs=self.options,
                echo_func=_silent,
            )
            if not ok or self.codebase.errors:
                # ScanCode records each failed plugin as a message line followed by its traceback.
                failures = [error.strip().splitlines() for error in self.codebase.errors]
                if any(lines[-1] == "MemoryError" for lines in failures):
                    raise SessionError(self._out_of_memory())
                summary = "; ".join(f"{lines[0]} {lines[-1]}" for lines in failures)
                raise SessionError(f"ScanCode Toolkit failed in its {stage} step: {summary}")
        return get_results(self.codebase, as_list=True, **self.options)


def remove_temporary_files() -> None:
    """Remove the temporary directory that ScanCode Toolkit creates when it is imported."""
    shutil.rmtree(scancode_config.scancode_temp_dir, ignore_errors=True)


def _silent(*_args: object, **_kwargs: object) -> None:
    pass


def _child(
    sender: Connection, runner: Callable[[tuple[str, str]], ScanResult], location: str, path: str, memory_limit: int
) -> None:
    resource.setrlimit(resource.RLIMIT_AS, (memory_limit, memory_limit))
    sender.send(runner((location, path)))
    sender.close()


def _setup_plugins(options: Mapping[str, Any]) -> dict[str, list[Any]]:
    """Return the enabled plugins of each stage, set up as ScanCode's run_scan sets them up, with the plugins they
    require."""
    by_stage: dict[str, list[Any]] = {}
    enabled: dict[str, Any] = {}
    disabled: dict[str, Any] = {}
    for stage, manager in PluginManager.managers.items():
        by_stage[stage] = []
        for plugin_class in manager.plugin_classes:
            plugin = plugin_class(**options)
            if plugin.is_enabled(**options):
                by_stage[stage].append(plugin)
                enabled[plugin_class.qname()] = plugin
            else:
                disabled[plugin_class.qname()] = plugin
    required: list[Any] = []
    for plugin in enabled.values():
        names: list[str] = plugin.required_plugins or []
        required.extend(disabled[name] for name in names if name not in enabled)
    for plugin in [*required, *enabled.values()]:
        try:
            plugin.setup(**options)
        except Exception as error:
            raise SessionError(f"ScanCode Toolkit could not set up its plugin {plugin.name}: {error}") from None
    return by_stage


def _attributes(plugins: Mapping[str, Sequence[Any]], kind: str, options: dict[str, Any]) -> dict[str, Any]:
    """Return the resource or codebase attributes that the plugins contribute, in ScanCode's order, and record them
    per plugin in the options, as ScanCode's run_scan does."""
    sortable: list[tuple[int, str, Mapping[str, Any]]] = []
    per_plugin: dict[str, Any] = {}
    for stage_plugins in plugins.values():
        for plugin in stage_plugins:
            attributes: Mapping[str, Any] = getattr(plugin, kind)
            sortable.append((plugin.sort_order, plugin.name, attributes))
            per_plugin[plugin.qname()] = attributes.keys()
    merged: dict[str, Any] = {}
    for _, _, attributes in sorted(sortable, key=lambda entry: (entry[0], entry[1])):
        merged.update(attributes)
    # ScanCode orders the attributes of its classes by these counters.
    for order, attribute in enumerate(merged.values(), 100):
        attribute.counter = order
    options[f"{kind}_by_plugin"] = per_plugin
    return merged
