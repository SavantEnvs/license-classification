"""Extracting the license evidence of a source tree with ScanCode Toolkit and licensee."""

import decimal
import importlib.metadata
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from license_classification import __version__, canonical, configs, evidence, licensefiles, roles, schema, spdx, tree

SCANCODE = "scancode-toolkit"
LICENSEE = "licensee"
PRODUCER = "license-classification"
SCANCODE_OPTIONS = ("--license", "--classify", "--license-clarity-score", "--license-references", "--summary")
LICENSEE_OPTIONS = ("detect", "--json", "--filesystem")
LICENSES_DIRECTORY = "LICENSES"

_EXPRESSION = re.compile(schema.schema("license-evidence")["$defs"]["expression"]["pattern"])
_SPDX_ID = re.compile(r"[A-Za-z0-9.+-]+")
_LICENSEE_NO_LICENSE = frozenset({"NOASSERTION", "NONE", "OTHER"})
_SYNTHETIC_SUFFIX = re.compile(r"-[0-9a-f]{40}$")
_SHOWN_ERRORS = 10
_TRACEBACK = "Traceback (most recent call last):"


class ScannerDefect(Exception):
    """Evidence that the scan produced but that fails the evidence schema or its consistency checks."""


class ScanError(Exception):
    """A scanning tool that is missing, failed, or reported something the evidence cannot record."""


@dataclass(frozen=True)
class SourceTree:
    """A source tree on disk, whose files are named by their paths relative to its root."""

    root: Path

    def read_bytes(self, path: str) -> bytes:
        """Return the bytes of a file, following symbolic links."""
        return (self.root / path).read_bytes()

    def is_file(self, path: str) -> bool:
        """Return whether a path leads to a regular file, following symbolic links wherever they point."""
        return (self.root / path).is_file()

    def text(self, path: str) -> str | None:
        """Return the contents of a file decoded as UTF-8, or None when they are not valid UTF-8."""
        try:
            return self.read_bytes(path).decode("utf-8")
        except UnicodeDecodeError:
            return None

    def resolve(self, path: str) -> str | None:
        """Return the path of the regular file inside the tree that a path leads to, or None when there is none."""
        if not self.is_file(path):
            return None
        root = self.root.resolve()
        target = (self.root / path).resolve()
        if not target.is_relative_to(root):
            return None
        return target.relative_to(root).as_posix()


@dataclass(frozen=True)
class ScanConfigs:
    """The configuration files of the components of a scan, each as the JSON value read from it."""

    core: Mapping[str, Any]
    roles: Mapping[str, Any]
    scancode: Mapping[str, Any]
    licensee: Mapping[str, Any]

    @classmethod
    def load(cls, options: Mapping[configs.ScanConfigName, Path | None]) -> "ScanConfigs":
        """Resolve and read every configuration file of a scan, raising configs.ConfigNotFound, OSError, or
        schema.DocumentError."""
        return cls(**{name: configs.load(name, options.get(name)) for name in configs.SCAN_CONFIG_NAMES})


@dataclass(frozen=True)
class ToolOutput:
    """The parsed JSON output of one scanning tool, and the tool with the configuration it ran with."""

    run: evidence.ToolRun
    output: Mapping[str, Any]

    @property
    def tool(self) -> evidence.Tool:
        """Return the tool by name and version."""
        return self.run.tool


def scancode_version() -> str:
    """Return the version of the installed ScanCode Toolkit, or raise ScanError when it is not installed."""
    try:
        return importlib.metadata.version(SCANCODE)
    except importlib.metadata.PackageNotFoundError:
        raise ScanError(
            "ScanCode Toolkit is not installed; install the package with its 'scan' extra, for example "
            "'pip install license-classification[scan]'"
        ) from None


def run_scancode(source: Path, processes: int, config: Mapping[str, Any]) -> ToolOutput:
    """Run ScanCode Toolkit over a source tree in a separate process, with the options of its configuration, and
    return its output."""
    version = scancode_version()
    with tempfile.TemporaryDirectory(prefix="license-classification-") as scratch:
        output = Path(scratch) / "scancode.json"
        command = [
            sys.executable,
            "-I",
            "-m",
            "scancode.cli",
            *SCANCODE_OPTIONS,
            "--license-score",
            str(config["license_score"]),
            "--timeout",
            str(config["timeout"]),
            "--processes",
            str(processes),
            "--json",
            str(output),
            str(source.resolve()),
        ]
        # Isolated mode and a scratch directory keep modules in the scanned tree off the import path.
        completed = subprocess.run(command, cwd=scratch, stdout=sys.stderr, check=False)
        data = _loads(output.read_bytes()) if output.is_file() else None
    output_data = cast(dict[str, Any], data) if isinstance(data, dict) else {}
    if not isinstance(output_data.get("files"), list):
        raise ScanError(f"ScanCode Toolkit failed with exit status {completed.returncode} and wrote no scan results")
    check_scancode_status(completed.returncode, output_data)
    return ToolOutput(evidence.ToolRun(SCANCODE, version, evidence.ConfigRecord(config)), output_data)


def run_licensee(source: Path, config: Mapping[str, Any]) -> ToolOutput | None:
    """Run licensee over a source tree, with the options of its configuration, and return its output, or None when
    licensee is not on PATH."""
    executable = shutil.which(LICENSEE)
    if executable is None:
        return None
    version = subprocess.run([executable, "version"], capture_output=True, check=False, text=True)
    if version.returncode != 0 or not version.stdout.strip():
        raise ScanError(f"{executable} version failed: {version.stderr.strip()}")
    completed = subprocess.run(
        [executable, *LICENSEE_OPTIONS, "--confidence", str(config["confidence"]), str(source.resolve())],
        capture_output=True,
        check=False,
    )
    # licensee exits with status 1, and still prints its JSON report, when it finds no license.
    data = _loads(completed.stdout) if completed.returncode in (0, 1) else None
    if not isinstance(data, dict) or "matched_files" not in data:
        message = completed.stderr.decode("utf-8", "replace").strip() or f"exit status {completed.returncode}"
        raise ScanError(f"licensee failed: {message}")
    run = evidence.ToolRun(LICENSEE, version.stdout.strip(), evidence.ConfigRecord(config))
    return ToolOutput(run, cast(dict[str, Any], data))


def _loads(data: bytes) -> Any:
    try:
        return json.loads(data)
    except ValueError:
        return None


def _score(value: object) -> evidence.Score:
    """Return a tool's numeric score as an integer or a decimal string."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ScanError(f"a score is not a number: {value!r}")
    if isinstance(value, int):
        return value
    text = format(decimal.Decimal(repr(value)), "f")
    return text


def _check_expression(expression: str, path: str, tool: str) -> str:
    if not _EXPRESSION.match(expression):
        raise ScanError(f"{tool} named a license of {path} outside SPDX and LicenseRef-scancode names: {expression!r}")
    try:
        spdx.licenses(expression)
    except spdx.ExpressionSyntaxError as error:
        raise ScanError(f"{tool} reported a malformed expression for {path}: {error}") from None
    return expression


def _unknown_keys(output: Mapping[str, Any]) -> frozenset[str]:
    """Return the SPDX forms of the ScanCode license keys that stand for unidentified license text."""
    keys: set[str] = set()
    for reference in output.get("license_references", []):
        if reference.get("is_unknown"):
            keys.add(reference.get("spdx_license_key") or f"LicenseRef-scancode-{reference['key']}")
    return frozenset(keys)


def _rule_key(identifier: str, synthetic: bool) -> str:
    return _SYNTHETIC_SUFFIX.sub("", identifier) if synthetic else identifier


def _rule_flags(output: Mapping[str, Any]) -> dict[str, tuple[evidence.LicenseFlag, ...]]:
    """Return the is_license_* flags that hold for each ScanCode rule, keyed by the rule's identifier."""
    return {
        _rule_key(rule["identifier"], bool(rule.get("is_synthetic"))): tuple(
            flag for flag in evidence.LICENSE_FLAGS if rule.get(flag)
        )
        for rule in output.get("license_rule_references", [])
    }


def _license_flags(
    matches: Sequence[Mapping[str, Any]], rules: Mapping[str, tuple[evidence.LicenseFlag, ...]], path: str
) -> tuple[evidence.LicenseFlag, ...]:
    """Return the flags of the rules that the matches came from, in ScanCode's order."""
    found: set[evidence.LicenseFlag] = set()
    for match in matches:
        identifier: str = match["rule_identifier"]
        # A synthetic rule's identifier ends in a hash of the matched text, which the rule references recompute
        # without that text, so such a rule is found by its identifier without the hash.
        flags = rules.get(identifier, rules.get(_rule_key(identifier, True)))
        if flags is None:
            raise ScanError(f"ScanCode Toolkit matched {path} to rule {identifier!r}, which its rule references omit")
        found.update(flags)
    return tuple(flag for flag in evidence.LICENSE_FLAGS if flag in found)


def _match_scores(matches: Sequence[Mapping[str, Any]]) -> dict[str, evidence.Score]:
    return {
        "score": _score(min(m["score"] for m in matches)),
        "match_coverage": _score(min(m["match_coverage"] for m in matches)),
        "rule_relevance": _score(min(m["rule_relevance"] for m in matches)),
        "matched_length": _score(sum(m["matched_length"] for m in matches)),
        "start_line": _score(min(m["start_line"] for m in matches)),
        "end_line": _score(max(m["end_line"] for m in matches)),
    }


def _is_unknown(expression: str, unknown: frozenset[str]) -> bool:
    return all(spdx.base_license(name) in unknown for name in spdx.licenses(expression))


def _text_sha256(data: bytes, matches: Sequence[Mapping[str, Any]], whole: bool) -> str:
    """Return the digest of the whole file, or of the lines the matches span."""
    if whole:
        return canonical.sha256_bytes(data)
    lines = data.splitlines(keepends=True)
    start = min(m["start_line"] for m in matches)
    end = max(m["end_line"] for m in matches)
    return canonical.sha256_bytes(b"".join(lines[start - 1 : end]))


def _group(expressions: Sequence[str]) -> str:
    unique = list(dict.fromkeys(expressions))
    if len(unique) == 1:
        return unique[0]
    return " AND ".join(f"({e})" if " " in e else e for e in unique)


def _scancode_detections(
    path: str,
    entry: Mapping[str, Any],
    unknown: frozenset[str],
    rules: Mapping[str, tuple[evidence.LicenseFlag, ...]],
    source: SourceTree,
    license_file: bool,
) -> list[evidence.Detection]:
    detections: list[evidence.Detection] = []
    for detection in entry.get("license_detections", []):
        expression = _check_expression(detection["license_expression_spdx"], path, SCANCODE)
        matches: list[Mapping[str, Any]] = detection["matches"]
        if not any(name in unknown for name in map(spdx.base_license, spdx.licenses(expression))):
            detections.append(
                evidence.LicenseDetection(expression, _match_scores(matches), _license_flags(matches, rules, path))
            )
            continue
        unidentified = [m for m in matches if _is_unknown(m["license_expression_spdx"], unknown)]
        identified = [m for m in matches if not _is_unknown(m["license_expression_spdx"], unknown)]
        if identified:
            known = _group([_check_expression(m["license_expression_spdx"], path, SCANCODE) for m in identified])
            detections.append(
                evidence.LicenseDetection(known, _match_scores(identified), _license_flags(identified, rules, path))
            )
        if unidentified:
            digest = _text_sha256(source.read_bytes(path), unidentified, whole=license_file)
            flags = _license_flags(unidentified, rules, path)
            detections.append(evidence.UnknownDetection(digest, _match_scores(unidentified), flags))
    if not detections and license_file:
        detections.append(evidence.UnknownDetection(canonical.sha256_bytes(source.read_bytes(path)), {}))
    return _unique(detections)


def _unique(detections: Sequence[evidence.Detection]) -> list[evidence.Detection]:
    seen: list[evidence.Detection] = []
    for detection in detections:
        if detection not in seen:
            seen.append(detection)
    return seen


def scancode_files(output: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    """Return ScanCode's entries for the files of the scanned tree, keyed by their path relative to its root."""
    entries: list[Mapping[str, Any]] = output["files"]
    if not entries:
        return {}
    root = min((e["path"] for e in entries if e["type"] == "directory"), key=len, default="")
    prefix = f"{root}/" if root else ""
    result: dict[str, Mapping[str, Any]] = {}
    for entry in entries:
        if entry["type"] != "file":
            continue
        path: str = entry["path"]
        if not path.startswith(prefix):
            raise ScanError(f"ScanCode reported a file outside the scanned tree: {path!r}")
        result[path[len(prefix) :]] = entry
    return result


def whole_scan_errors(output: Mapping[str, Any]) -> list[str]:
    """Return the errors ScanCode reported for the scan as a whole rather than for single files."""
    # ScanCode repeats each file's errors in its headers as "Path: <path>".
    per_file = {f"Path: {e['path']}" for e in output["files"] if e["type"] == "file" and e.get("scan_errors")}
    errors = [str(e) for header in output.get("headers", []) for e in header.get("errors", [])]
    return [e for e in errors if e not in per_file]


def _raise_whole_scan_errors(errors: Sequence[str], status: int | None = None) -> None:
    shown = "; ".join(errors[:_SHOWN_ERRORS]) + ("; ..." if len(errors) > _SHOWN_ERRORS else "")
    exit_status = "" if status is None else f" and exit status {status}"
    raise ScanError(
        f"ScanCode Toolkit reported {len(errors)} errors{exit_status}, so the evidence would be incomplete: {shown}"
    )


def check_scancode_status(returncode: int, output: Mapping[str, Any]) -> None:
    """Raise ScanError unless ScanCode succeeded or failed only on single files, which the evidence records."""
    if returncode == 0:
        return
    errors = whole_scan_errors(output)
    if errors:
        _raise_whole_scan_errors(errors, returncode)
    if not any(e["type"] == "file" and e.get("scan_errors") for e in output["files"]):
        raise ScanError(f"ScanCode Toolkit failed with exit status {returncode} and reported no error")


def file_error_message(message: str) -> str:
    """Return a ScanCode file error on one line, without the Python traceback that names the installation's paths."""
    lines = [line.strip() for line in message.splitlines() if line.strip()]
    if _TRACEBACK in lines:
        lines = lines[: lines.index(_TRACEBACK)] + lines[-1:]
    return " ".join(lines)


def _file_errors(files: Mapping[str, Mapping[str, Any]], tool: evidence.Tool) -> dict[str, tuple[evidence.FileError, ...]]:
    """Return the errors ScanCode reported for single files, which leave only those files unread."""
    errors: dict[str, tuple[evidence.FileError, ...]] = {}
    for path, entry in files.items():
        messages = [file_error_message(str(e)) for e in entry.get("scan_errors", [])]
        found = tuple(dict.fromkeys(evidence.FileError(tool, m or "unspecified error") for m in messages))
        if found:
            errors[path] = found
    return errors


def _licensee_detections(match: Mapping[str, Any], path: str) -> list[evidence.Detection]:
    """Return the license licensee named for a file, or nothing when it named none, as with NOASSERTION."""
    name = match.get("matched_license")
    if (
        not isinstance(name, str)
        or not _SPDX_ID.fullmatch(name)
        or name.upper() in _LICENSEE_NO_LICENSE
        or name.startswith("LicenseRef-")
    ):
        return []
    matcher: Mapping[str, Any] | None = match.get("matcher")
    scores: dict[str, evidence.Score] = {}
    if matcher is not None and matcher.get("confidence") is not None:
        scores["confidence"] = _score(matcher["confidence"])
    return [evidence.LicenseDetection(_check_expression(name, path, LICENSEE), scores)]


def _licensee_candidates(
    name: str, reports: Sequence[Mapping[str, Any]], source: SourceTree
) -> list[tuple[Mapping[str, Any], str | None]]:
    """Pair each of licensee's reports on a file name with the path it is about, or None when that is ambiguous."""
    # licensee examines the root and the LICENSES directory and reports a file by its name alone.
    candidates = [p for p in dict.fromkeys((name, f"{LICENSES_DIRECTORY}/{name}")) if source.is_file(p)]
    if not candidates:
        raise ScanError(f"licensee reported a file that is not in the tree: {name!r}")
    if len(candidates) == 1:
        return [(report, candidates[0]) for report in reports]
    texts = {path: source.text(path) for path in candidates}
    fits = [[p for p in candidates if texts[p] is not None and texts[p] == r.get("content")] for r in reports]
    if len(reports) == len(candidates) and all(fit == candidates for fit in fits):
        return list(zip(reports, candidates))
    return [(report, fit[0] if len(fit) == 1 else None) for report, fit in zip(reports, fits)]


def _licensee_reports(
    matches: Sequence[Mapping[str, Any]], files: Mapping[str, Mapping[str, Any]], source: SourceTree
) -> dict[str, list[Mapping[str, Any]]]:
    """Return licensee's reports keyed by the scanned file each is about, dropping those that name no such file."""
    by_name: dict[str, list[Mapping[str, Any]]] = {}
    for match in matches:
        by_name.setdefault(str(match["filename"]), []).append(match)
    result: dict[str, list[Mapping[str, Any]]] = {}
    for name, reports in by_name.items():
        for report, path in _licensee_candidates(name, reports, source):
            if path is None:
                other = f"{LICENSES_DIRECTORY}/{name}"
                _warn(f"licensee reported {name!r}, which may be either {name!r} or {other!r}")
                continue
            target = source.resolve(path)
            if target is None or target not in files:
                if target == path:
                    raise ScanError(f"licensee reported a file that ScanCode did not scan: {path!r}")
                _warn(f"licensee reported {path!r}, a symbolic link to no file of the tree that ScanCode scanned")
                continue
            result.setdefault(target, []).append(report)
    return result


def _warn(message: str) -> None:
    print(f"{message}, so its report is not recorded", file=sys.stderr)


def build_evidence(
    snapshot: evidence.Snapshot,
    scancode: ToolOutput,
    licensee: ToolOutput | None,
    submodules: Sequence[str],
    source: SourceTree,
    scan_configs: ScanConfigs,
) -> evidence.Evidence:
    """Return the evidence of a snapshot from its tools' outputs, reading file contents from the source tree and
    deciding license files and roles by the scan's configuration."""
    files = scancode_files(scancode.output)
    errors = whole_scan_errors(scancode.output)
    if errors:
        _raise_whole_scan_errors(errors)
    file_errors = _file_errors(files, scancode.tool)
    unknown = _unknown_keys(scancode.output)
    rules = _rule_flags(scancode.output)
    detected: dict[tuple[str, str], list[evidence.Detection]] = {}
    relevant: set[str] = set(file_errors)
    license_files = licensefiles.LicenseFiles(licensefiles.CoreConfig.from_json(scan_configs.core))
    for path, entry in files.items():
        license_file = license_files.is_license_file(path)
        if license_file:
            relevant.add(path)
        found = _scancode_detections(path, entry, unknown, rules, source, license_file)
        if found:
            detected[(path, SCANCODE)] = found
            relevant.add(path)
    if licensee is not None:
        for path, reports in _licensee_reports(licensee.output["matched_files"], files, source).items():
            detected[(path, LICENSEE)] = _unique([d for r in reports for d in _licensee_detections(r, path)])
            relevant.add(path)
    roles_file = roles.RolesFile.from_json(scan_configs.roles)
    assignments = roles.assign(files.keys(), submodules, roles_file, license_files)
    runs = [scancode.run] + ([licensee.run] if licensee is not None else [])
    tools = {run.name: run.tool for run in runs}
    return evidence.Evidence(
        snapshot=snapshot,
        producer=evidence.ToolRun(PRODUCER, __version__, evidence.ConfigRecord(scan_configs.core)),
        tools=tuple(runs),
        roles_file=evidence.ConfigRecord(scan_configs.roles),
        files=tuple(
            evidence.File(
                path=path,
                sha256=canonical.sha256_bytes(source.read_bytes(path)),
                role=assignments[path].role,
                role_reason=assignments[path].reason,
                errors=file_errors.get(path, ()),
            )
            for path in sorted(relevant)
        ),
        findings=tuple(
            evidence.Finding(path=path, tool=tools[name], detections=tuple(found))
            for (path, name), found in sorted(detected.items())
        ),
        readings=(),
    )


def scan(
    source: Path, commit: str, repository: str | None, scan_configs: ScanConfigs, processes: int | None = None
) -> evidence.Evidence:
    """Scan a source tree at a commit with the given configuration and return its license evidence, checked against
    the evidence schema."""
    snapshot = tree.snapshot(source, commit, repository)
    scancode = run_scancode(source, processes or os.cpu_count() or 1, scan_configs.scancode)
    licensee = run_licensee(source, scan_configs.licensee)
    if licensee is None:
        print("licensee is not on PATH, so only ScanCode Toolkit scanned the tree", file=sys.stderr)
    submodules = tree.submodules(source)
    result = build_evidence(snapshot, scancode, licensee, submodules, SourceTree(source), scan_configs)
    document = result.to_json()
    problems = schema.problems("license-evidence", document) or evidence.consistency_problems(document)
    if problems:
        raise ScannerDefect("the evidence the scan produced fails its own checks: " + "; ".join(problems))
    return result
