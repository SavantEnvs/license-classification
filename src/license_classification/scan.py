"""Writing the license evidence of a source tree: the declaring files, ScanCode Toolkit's and licensee's answers about
them, and the verdicts of the providers' rules of evidence."""

import decimal
import importlib.metadata
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, cast

import jsonschema
import platformdirs

from license_classification import __version__, canonical, configs, evidence, licensefiles, schema, spdx, tree

SCANCODE = evidence.SCANCODE
LICENSEE = evidence.LICENSEE
PRODUCER = "license-classification"
PACKAGE_INDEX_CACHE = "SCANCODE_PACKAGE_INDEX_CACHE"
LICENSEE_OPTIONS = ("detect", "--json", "--filesystem")
LICENSES_DIRECTORY = "LICENSES"
FLAGS = (
    "is_license_text",
    "is_license_notice",
    "is_license_reference",
    "is_license_tag",
    "is_license_intro",
    "is_license_clue",
)

_LICENSEE_NO_LICENSE = frozenset({"NOASSERTION", "NONE", "OTHER"})
_SYNTHETIC_SUFFIX = re.compile(r"-[0-9a-f]{40}$")
_SHOWN_PROBLEMS = 5
_TRACEBACK = "Traceback (most recent call last):"
_RULE_MEMBERS = frozenset({"id", "verdict", "reason"})

_NUMBER: Mapping[str, Any] = {"type": "number"}
_STRING: Mapping[str, Any] = {"type": "string"}
_LINE: Mapping[str, Any] = {"type": "integer", "minimum": 1}
_DETECTIONS: Mapping[str, Any] = {
    "type": "array",
    "items": {
        "type": "object",
        "required": ["license_expression_spdx", "matches"],
        "properties": {
            "license_expression_spdx": _STRING,
            "matches": {
                "type": "array",
                "minItems": 1,
                "items": {
                    "type": "object",
                    "required": [
                        "rule_identifier",
                        "license_expression_spdx",
                        "score",
                        "match_coverage",
                        "rule_relevance",
                        "matched_length",
                    ],
                    "properties": {
                        "rule_identifier": _STRING,
                        "license_expression_spdx": _STRING,
                        "start_line": _LINE,
                        "end_line": _LINE,
                        "score": _NUMBER,
                        "match_coverage": _NUMBER,
                        "rule_relevance": _NUMBER,
                        "matched_length": _NUMBER,
                        "from_file": {"type": ["string", "null"]},
                    },
                },
            },
        },
    },
}
SCANCODE_OUTPUT: Mapping[str, Any] = {
    "type": "object",
    "required": ["files"],
    "properties": {
        "summary": {
            "type": ["object", "null"],
            "properties": {"declared_license_expression": {"type": ["string", "null"]}},
        },
        "license_references": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["key"],
                "properties": {"key": _STRING, "spdx_license_key": {"type": ["string", "null"]}},
            },
        },
        "license_rule_references": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["identifier"],
                "properties": {
                    "identifier": _STRING,
                    "referenced_filenames": {"type": ["array", "null"], "items": _STRING},
                },
            },
        },
        "files": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["path", "type"],
                "properties": {
                    "path": _STRING,
                    "type": _STRING,
                    "license_detections": _DETECTIONS,
                    "scan_errors": {"type": "array"},
                    "package_data": {
                        "type": ["array", "null"],
                        "items": {
                            "type": "object",
                            "properties": {"license_detections": {"anyOf": [_DETECTIONS, {"type": "null"}]}},
                        },
                    },
                },
            },
        },
    },
}
LICENSEE_OUTPUT: Mapping[str, Any] = {
    "type": "object",
    "required": ["matched_files"],
    "properties": {
        "matched_files": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["filename", "matched_license"],
                "properties": {
                    "filename": _STRING,
                    "matched_license": _STRING,
                    "content": {"type": ["string", "null"]},
                    "matcher": {"type": ["object", "null"]},
                },
            },
        }
    },
}


class ScannerDefect(Exception):
    """Evidence that the scan produced but that fails the evidence schema or its consistency checks, or that would
    record ScanCode's answer about one file under the path of another."""


class ScanError(Exception):
    """A provider that is missing, failed, or reported something the evidence cannot record."""


def output_problems(output_schema: Mapping[str, Any], output: Any) -> list[str]:
    """Return how a provider's output departs from the form of the members that the scan reads, as sorted
    'pointer: message' strings."""
    validator = jsonschema.Draft202012Validator(output_schema)
    errors: list[jsonschema.ValidationError] = list(validator.iter_errors(output))  # pyright: ignore[reportUnknownMemberType]
    return sorted({f"/{'/'.join(map(str, error.absolute_path))}: {error.message}" for error in errors})


def _check_output(provider: str, output_schema: Mapping[str, Any], output: Any) -> None:
    found = output_problems(output_schema, output)
    if found:
        shown = "; ".join(found[:_SHOWN_PROBLEMS]) + ("; ..." if len(found) > _SHOWN_PROBLEMS else "")
        raise ScanError(f"{provider} wrote output in a form that the scan cannot read: {shown}")


def text_of(data: bytes) -> str:
    """Return the text of a file: its bytes decoded as UTF-8, or as Latin-1 when they are not valid UTF-8, with every
    line end made a line feed."""
    try:
        decoded = data.decode("utf-8")
    except UnicodeDecodeError:
        decoded = data.decode("latin-1")
    return decoded.replace("\r\n", "\n").replace("\r", "\n")


def digest(text: str) -> str:
    """Return the SHA-256 digest of a text's UTF-8 encoding."""
    return canonical.sha256_bytes(text.encode("utf-8"))


def lines_digest(text: str, start: int, end: int) -> str:
    """Return the digest of the lines from start to end of a text, numbered from 1, each ending at its line feed."""
    parts = text.split("\n")
    lines = [part + "\n" for part in parts[:-1]] + ([parts[-1]] if parts[-1] else [])
    return digest("".join(lines[start - 1 : end]))


@dataclass
class SourceTree:
    """A source tree on disk, whose files are named by their paths relative to its root, with their texts read
    once."""

    root: Path
    _texts: dict[str, str] = field(default_factory=dict[str, str])

    def read_bytes(self, path: str) -> bytes:
        """Return the bytes of a file."""
        return (self.root / path).read_bytes()

    def text(self, path: str) -> str:
        """Return the text of a file, as text_of gives it."""
        if path not in self._texts:
            self._texts[path] = text_of(self.read_bytes(path))
        return self._texts[path]


@dataclass(frozen=True)
class ScanConfigs:
    """The configuration files of the components of a scan, each as the JSON value read from it."""

    core: Mapping[str, Any]
    scancode: Mapping[str, Any]
    licensee: Mapping[str, Any]

    @classmethod
    def load(cls, options: Mapping[configs.ScanConfigName, Path | None]) -> "ScanConfigs":
        """Resolve and read every configuration file of a scan, raising configs.ConfigNotFound, OSError, or
        schema.DocumentError."""
        return cls(
            core=configs.load("core", options.get("core")),
            scancode=configs.load("scancode", options.get("scancode")),
            licensee=configs.load("licensee", options.get("licensee")),
        )


@dataclass(frozen=True)
class Declaring:
    """A declaring file by its kind, the pattern that selected it, and the declaring files that refer to it when it
    is a declaring file only because of them."""

    kind: evidence.Kind
    pattern: str | None
    referenced_by: tuple[str, ...] = ()


class Scanner(Protocol):
    """What following references needs of ScanCode Toolkit: scanning files and looking up the files they refer to."""

    def scan(self, paths: Sequence[str]) -> None:
        """Scan the files at these paths."""
        ...

    def referenced(self, path: str, manifest: bool) -> list[str]:
        """Return the files that ScanCode's lookup finds for the names that the recorded detections of a scanned file
        refer to: those of its license field for a manifest, of its text otherwise."""
        ...


def row_files(regular: Sequence[str], declaring: licensefiles.DeclaringFiles) -> dict[str, Declaring]:
    """Return the regular files that a row other than a reference makes declaring files, each by its kind and its
    selecting pattern, or raise tree.TreeError when one has a name that the evidence cannot hold."""
    rows = {p: Declaring(*row) for p in regular if (row := declaring.row(p)) is not None}
    check_names(list(rows))
    return rows


def declaring_files(
    scanner: Scanner, rows: Mapping[str, Declaring], regular: Sequence[str], declaring: licensefiles.DeclaringFiles
) -> dict[str, Declaring]:
    """Scan the declaring files of the rows, then every regular, non-excluded file that a scanned file refers to,
    until no new file is found, and return every declaring file."""
    found = dict(rows)
    by_row = set(found)
    regular_files = frozenset(regular)
    referrers: dict[str, set[str]] = {}
    batch = sorted(found)
    while batch:
        check_names(batch)
        scanner.scan(batch)
        new: list[str] = []
        for path in batch:
            for target in scanner.referenced(path, found[path].kind == "manifest"):
                if target == path or target not in regular_files or declaring.excluded(target):
                    continue
                referrers.setdefault(target, set()).add(path)
                if target not in found and target not in new:
                    new.append(target)
        for target in new:
            found[target] = Declaring(*declaring.referred_kind(target))
        batch = new
    return {
        path: entry if path in by_row else Declaring(entry.kind, entry.pattern, tuple(sorted(referrers[path])))
        for path, entry in found.items()
    }


def scancode_version() -> str:
    """Return the version of the installed ScanCode Toolkit, or raise ScanError when it is not installed."""
    try:
        return importlib.metadata.version(SCANCODE)
    except importlib.metadata.PackageNotFoundError:
        raise ScanError(
            "ScanCode Toolkit is not installed; install the package with its 'scan' extra, for example "
            "'pip install license-classification[scan]'"
        ) from None


def set_package_index_cache() -> None:
    """Point ScanCode Toolkit at a package-index cache under the user's cache directory when the environment names
    none."""
    if not os.environ.get(PACKAGE_INDEX_CACHE):
        cache = platformdirs.user_cache_path(configs.APPLICATION) / "scancode-package-index"
        os.environ[PACKAGE_INDEX_CACHE] = str(cache)


def run_scancode(
    source: Path,
    rows: Mapping[str, Declaring],
    regular: Sequence[str],
    declaring: licensefiles.DeclaringFiles,
    config: Mapping[str, Any],
    processes: int,
) -> tuple[dict[str, Declaring], dict[str, Any]]:
    """Run ScanCode Toolkit inside this process over the declaring files of a tree and the files they refer to, and
    return the declaring files and ScanCode's results."""
    scancode_version()
    set_package_index_cache()
    # The 'scan' extra installs ScanCode, and importing it changes multiprocessing, so only a scan imports it.
    from license_classification import scancode_session

    try:
        session = scancode_session.Session(
            source.resolve(), config["license_score"], config["timeout"], config["memory_limit"], processes
        )
        files = declaring_files(session, rows, regular, declaring)
        results = session.finish()
    except scancode_session.SessionError as error:
        raise ScanError(str(error)) from None
    except scancode_session.BackslashName as error:
        raise ScannerDefect(str(error)) from None
    finally:
        scancode_session.remove_temporary_files()
    output = cast(dict[str, Any], json.loads(json.dumps(results)))
    _check_output("ScanCode Toolkit", SCANCODE_OUTPUT, output)
    return files, output


def run_licensee(
    source: "SourceTree", files: Mapping[str, Declaring], config: Mapping[str, Any]
) -> tuple[str, dict[str, Any]] | None:
    """Run licensee over a copy of the declaring files at the root and in its LICENSES directory, with the options of
    its configuration, and return its version and output, or None when licensee is not on PATH."""
    executable = shutil.which(LICENSEE)
    if executable is None:
        return None
    version = subprocess.run([executable, "version"], capture_output=True, check=False, text=True)
    if version.returncode != 0 or not version.stdout.strip():
        raise ScanError(f"{executable} version failed: {version.stderr.strip()}")
    with tempfile.TemporaryDirectory(prefix="license-classification-") as scratch:
        for path in files:
            if path.rpartition("/")[0] in ("", LICENSES_DIRECTORY):
                target = Path(scratch) / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(source.read_bytes(path))
        completed = subprocess.run(
            [executable, *LICENSEE_OPTIONS, "--confidence", str(config["confidence"]), scratch],
            capture_output=True,
            check=False,
        )
    # licensee exits with status 1, and still prints its JSON report, when it finds no license.
    data = _loads(completed.stdout) if completed.returncode in (0, 1) else None
    if not isinstance(data, dict) or "matched_files" not in data:
        message = completed.stderr.decode("utf-8", "replace").strip() or f"exit status {completed.returncode}"
        raise ScanError(f"licensee failed: {message}")
    output = cast(dict[str, Any], data)
    _check_output("licensee", LICENSEE_OUTPUT, output)
    return version.stdout.strip(), output


def _loads(data: bytes) -> Any:
    try:
        return json.loads(data)
    except ValueError:
        return None


def number(value: object) -> int | str:
    """Return a provider's number as an integer, or as a decimal string when it has a fraction."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ScanError(f"a number is not a number: {value!r}")
    if isinstance(value, int):
        return value
    return format(decimal.Decimal(repr(value)), "f")


def verbatim(value: Any) -> Any:
    """Return a provider's JSON value with every number that has a fraction written as a decimal string."""
    if isinstance(value, float):
        return number(value)
    if isinstance(value, dict):
        return {str(k): verbatim(v) for k, v in cast(dict[str, Any], value).items()}
    if isinstance(value, list):
        return [verbatim(v) for v in cast(list[Any], value)]  # type: ignore[redundant-cast]
    return value


def check_expression(expression: str, path: str, provider: str) -> str:
    """Return an expression of a provider, or raise ScanError when it is outside the grammar or names a reserved
    identifier."""
    try:
        spdx.licenses(expression)
    except spdx.ExpressionSyntaxError as error:
        raise ScanError(f"{provider} reported a malformed expression for {path}: {error}") from None
    reserved = [name for name in sorted(spdx.ids(expression)) if name.lower().startswith(evidence.RESERVED_PREFIX)]
    if reserved:
        raise ScanError(f"{provider} reported the reserved identifier {reserved[0]!r} for {path}")
    return expression


def judge(rules: Sequence[Mapping[str, Any]], holds: Callable[[str, Any], bool]) -> tuple[evidence.Verdict, str | None]:
    """Return the verdict and the id of the first rule of evidence whose conditions all hold, or 'contested' and None
    when no rule applies."""
    for rule in rules:
        if all(holds(name, value) for name, value in rule.items() if name not in _RULE_MEMBERS):
            return rule["verdict"], rule["id"]
    return "contested", None


def is_unknown(license_name: str, unknown: frozenset[str]) -> bool:
    """Return whether a license, 'X' or 'X WITH Y', is unknown in a set of identifiers."""
    return license_name in unknown or any(name in unknown for name in license_name.split(" WITH "))


def scancode_holds(
    path: str,
    kind: evidence.Kind,
    expression: str,
    matches: Sequence[evidence.Match],
    flags: Sequence[str],
    unknown: frozenset[str],
) -> Callable[[str, Any], bool]:
    """Return the test of the conditions of ScanCode's rules of evidence on a detection of a file."""
    own = [m for m in matches if m.from_file == path]
    declaring = [any(m.raw.get(flag) is True for flag in flags) for m in own]

    def repeating() -> bool:
        declared = {name for m, d in zip(own, declaring) if d for name in spdx.licenses(m.expression)}
        mentioned = {name for m, d in zip(own, declaring) if not d for name in spdx.licenses(m.expression)}
        return all(name in declared or is_unknown(name, unknown) for name in mentioned)

    def holds(condition: str, value: Any) -> bool:
        if condition == "kinds":
            return kind in value
        if condition == "unknown":
            return any(is_unknown(name, unknown) for name in spdx.licenses(expression)) is value
        if value == "none":
            return not own
        if value == "all-declaring":
            return bool(own) and all(declaring)
        if value == "none-declaring":
            return bool(own) and not any(declaring)
        return bool(own) and repeating()

    return holds


def licensee_holds(kind: evidence.Kind, match: evidence.Match) -> Callable[[str, Any], bool]:
    """Return the test of the conditions of licensee's rules of evidence on a detection of a file."""

    def holds(condition: str, value: Any) -> bool:
        if condition == "kinds":
            return kind in value
        return match.raw.get("name") in value

    return holds


def _rule_key(identifier: str, synthetic: bool) -> str:
    return _SYNTHETIC_SUFFIX.sub("", identifier) if synthetic else identifier


def scancode_rules(output: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Return the flags and the referenced file names of each ScanCode rule, keyed by the rule's identifier."""
    return {
        _rule_key(rule["identifier"], bool(rule.get("is_synthetic"))): {
            **{flag: bool(rule.get(flag)) for flag in FLAGS},
            "referenced_filenames": [str(name) for name in rule.get("referenced_filenames") or ()],
        }
        for rule in output.get("license_rule_references", [])
    }


_UNDESCRIBED: Mapping[str, Any] = {**{flag: False for flag in FLAGS}, "referenced_filenames": []}


def _rule(identifier: str, rules: Mapping[str, Mapping[str, Any]]) -> Mapping[str, Any]:
    """Return what ScanCode's rule references say of a match's rule, or no flags and no names when they omit it."""
    # A synthetic rule's identifier ends in a hash of the matched text, which the rule references recompute without
    # that text, so such a rule is found by its identifier without the hash.
    return rules.get(identifier, rules.get(_rule_key(identifier, True), _UNDESCRIBED))


def scancode_files(output: Mapping[str, Any]) -> tuple[str, dict[str, Mapping[str, Any]]]:
    """Return the prefix that ScanCode's paths of the scanned tree start with and its entries for files, keyed by
    their path relative to the root of the tree."""
    entries: list[Mapping[str, Any]] = output["files"]
    root = min((e["path"] for e in entries if e["type"] == "directory"), key=len, default="")
    prefix = f"{root}/" if root else ""
    result: dict[str, Mapping[str, Any]] = {}
    for entry in entries:
        if entry["type"] != "file":
            continue
        path: str = entry["path"]
        if not path.startswith(prefix):
            raise ScanError(f"ScanCode Toolkit reported a file outside the scanned tree: {path!r}")
        result[path.removeprefix(prefix)] = entry
    return prefix, result


def unknown_identifiers(output: Mapping[str, Any]) -> frozenset[str]:
    """Return the identifiers, as ScanCode writes them in expressions, of the licenses it flags as unknown."""
    return frozenset(
        reference.get("spdx_license_key") or f"LicenseRef-scancode-{reference['key']}"
        for reference in output.get("license_references", [])
        if reference.get("is_unknown")
    )


def _statement_text(statement: object) -> str:
    """Return a manifest's license field as ScanCode extracted it, as text."""
    return statement if isinstance(statement, str) else json.dumps(statement, sort_keys=True, ensure_ascii=False)


def _field_detections(entry: Mapping[str, Any]) -> list[tuple[Mapping[str, Any], str]]:
    """Return the detections of a manifest's license field, each with the text of the field as ScanCode extracted it.

    A package without a license statement has no field, and ScanCode copies the manifest's own text detections into
    it, so those copies are left out, while detections that ScanCode fills in from other files are kept."""
    text_detections: list[Mapping[str, Any]] = entry.get("license_detections", [])
    packages: list[Mapping[str, Any]] = entry.get("package_data") or []
    found: list[tuple[Mapping[str, Any], str]] = []
    for package in packages:
        statement: object = package.get("extracted_license_statement")
        detections: list[Mapping[str, Any]] = package.get("license_detections") or []
        for detection in detections:
            if not statement and detection in text_detections:
                continue
            found.append((detection, _statement_text(statement)))
    return found


def _match_key(match: Mapping[str, Any]) -> str:
    return json.dumps(match, sort_keys=True)


def _field_matches(entry: Mapping[str, Any]) -> dict[str, str]:
    """Return the text of the license field of each match of a manifest's field detections, keyed by the match."""
    return {
        _match_key(m): field
        for detection, field in _field_detections(entry)
        for m in detection["matches"]
        if m.get("from_file") == entry["path"]
    }


def _found(entry: Mapping[str, Any], kind: evidence.Kind) -> list[Mapping[str, Any]]:
    """Return ScanCode's detections of a declaring file: of its license field for a manifest, of its text otherwise."""
    if kind != "manifest":
        return list(entry.get("license_detections", []))
    return [detection for detection, _ in _field_detections(entry)]


@dataclass(frozen=True)
class ScanCodeAnswers:
    """What the evidence records of ScanCode's output: a finding or the errors of each declaring file, the
    identifiers ScanCode marks as unknown, and its own summary of the declared license."""

    findings: Mapping[str, tuple[evidence.Detection, ...]]
    errors: Mapping[str, tuple[str, ...]]
    unknown: tuple[str, ...]
    declared_expression: str | None


@dataclass(frozen=True)
class _Context:
    """What turning ScanCode's matches into the evidence's needs: the declaring files and their texts, the license-file
    test, the descriptions of ScanCode's rules, the prefix of ScanCode's paths, and the matches of each manifest's
    license field with the field's text."""

    files: Mapping[str, Declaring]
    source: SourceTree
    license_files: licensefiles.LicenseFiles
    rules: Mapping[str, Mapping[str, Any]]
    prefix: str
    fields: Mapping[str, Mapping[str, str]]


def _match(context: _Context, path: str, match: Mapping[str, Any]) -> evidence.Match:
    """Return the evidence's record of one of ScanCode's matches in a detection of a declaring file."""
    src = str(match.get("from_file") or f"{context.prefix}{path}").removeprefix(context.prefix)
    if src not in context.files:
        raise ScanError(f"ScanCode Toolkit copied a match into {path} from {src!r}, which is not a declaring file")
    field = context.fields.get(src, {}).get(_match_key(match))
    start: int | None = None if field is not None else match.get("start_line")
    end: int | None = None if field is not None else match.get("end_line")
    if start is None or end is None:
        start = end = None
    if context.license_files.is_license_file(src):
        text_sha256 = digest(context.source.text(src))
    elif field is not None:
        text_sha256 = digest(field)
    elif start is None or end is None:
        text_sha256 = digest(context.source.text(src))
    else:
        text_sha256 = lines_digest(context.source.text(src), start, end)
    raw = {
        "rule_identifier": match["rule_identifier"],
        "score": number(match["score"]),
        "matched_length": number(match["matched_length"]),
        "match_coverage": number(match["match_coverage"]),
        "rule_relevance": number(match["rule_relevance"]),
        **_rule(match["rule_identifier"], context.rules),
    }
    expression = check_expression(match["license_expression_spdx"], path, SCANCODE)
    return evidence.Match(expression, src, text_sha256, raw, start, end)


def scancode_answers(
    output: Mapping[str, Any],
    files: Mapping[str, Declaring],
    source: SourceTree,
    license_files: licensefiles.LicenseFiles,
    config: Mapping[str, Any],
) -> ScanCodeAnswers:
    """Return ScanCode's answers about the declaring files from its results, each detection judged by the rules of
    evidence of its configuration."""
    prefix, entries = scancode_files(output)
    missing = sorted(set(files) - set(entries))
    if missing:
        raise ScanError(f"ScanCode Toolkit did not scan the declaring files {', '.join(map(repr, missing))}")
    fields = {p: _field_matches(entries[p]) for p, declared in files.items() if declared.kind == "manifest"}
    context = _Context(files, source, license_files, scancode_rules(output), prefix, fields)
    found: dict[str, list[Mapping[str, Any]]] = {}
    file_errors: dict[str, tuple[str, ...]] = {}
    for path, declared in files.items():
        messages = [file_error_message(str(e)) or "unspecified error" for e in entries[path].get("scan_errors", [])]
        if messages:
            file_errors[path] = tuple(messages)
        else:
            found[path] = _found(entries[path], declared.kind)
    written = {
        name
        for items in found.values()
        for item in items
        for m in [item, *item["matches"]]
        for name in spdx.ids(m["license_expression_spdx"])
    }
    unknown = frozenset(written & unknown_identifiers(output))
    findings: dict[str, tuple[evidence.Detection, ...]] = {}
    for path, items in found.items():
        detections: list[evidence.Detection] = []
        for item in items:
            matches = tuple(_match(context, path, m) for m in item["matches"])
            expression = check_expression(item["license_expression_spdx"], path, SCANCODE)
            holds = scancode_holds(path, files[path].kind, expression, matches, config["declaring_flags"], unknown)
            verdict, rule_id = judge(config["rules_of_evidence"], holds)
            detections.append(
                evidence.Detection(
                    expression=expression,
                    text_sha256=detection_digest(path, matches, source, license_files),
                    verdict=verdict,
                    rule_of_evidence=rule_id,
                    matches=matches,
                )
            )
        findings[path] = tuple(detections)
    return ScanCodeAnswers(findings, file_errors, tuple(sorted(unknown)), declared_expression(output))


def detection_digest(
    path: str, matches: Sequence[evidence.Match], source: SourceTree, license_files: licensefiles.LicenseFiles
) -> str:
    """Return the text digest of a detection of a file: the file's whole text for a license file, else the lines its
    own matches span, else the digest of its first own match, else the digest of its matches' digests."""
    if license_files.is_license_file(path):
        return digest(source.text(path))
    own = [m for m in matches if m.from_file == path]
    spans = [(m.start_line, m.end_line) for m in own if m.start_line is not None and m.end_line is not None]
    if spans:
        return lines_digest(source.text(path), min(s for s, _ in spans), max(e for _, e in spans))
    if own:
        return own[0].text_sha256
    return evidence.dig([m.text_sha256 for m in matches])


def declared_expression(output: Mapping[str, Any]) -> str | None:
    """Return ScanCode's summary of the license the scanned files declare, in SPDX terms through its license
    references, or None when it concludes none."""
    summary: Mapping[str, Any] = output.get("summary") or {}
    expression: object = summary.get("declared_license_expression")
    if not isinstance(expression, str) or not expression:
        return None
    spdx_keys = {
        r["key"]: r.get("spdx_license_key") or f"LicenseRef-scancode-{r['key']}"
        for r in output.get("license_references", [])
    }

    def convert(match: re.Match[str]) -> str:
        key = match.group(0)
        if key.upper() in spdx.KEYWORDS:
            return key.upper()
        if key not in spdx_keys:
            raise ScanError(f"ScanCode Toolkit declared the license {key!r}, which its license references omit")
        return str(spdx_keys[key])

    return check_expression(spdx.WORD.sub(convert, expression), "the declared license", SCANCODE)


def file_error_message(message: str) -> str:
    """Return a ScanCode file error on one line, without the Python traceback that names the installation's paths."""
    lines = [line.strip() for line in message.splitlines() if line.strip()]
    if _TRACEBACK in lines:
        lines = lines[: lines.index(_TRACEBACK)] + lines[-1:]
    return " ".join(lines)


def _utf8(source: SourceTree, path: str) -> str | None:
    try:
        return source.read_bytes(path).decode("utf-8")
    except UnicodeDecodeError:
        return None


def _licensee_paths(
    name: str, reports: Sequence[Mapping[str, Any]], files: Mapping[str, Declaring], source: SourceTree
) -> list[str | None]:
    """Return the declaring file that each of licensee's reports on a file name is about, or None when the scan cannot
    tell which."""
    candidates = [p for p in dict.fromkeys((name, f"{LICENSES_DIRECTORY}/{name}")) if p in files]
    if not candidates:
        raise ScanError(f"licensee reported {name!r}, which is not a declaring file")
    if len(candidates) == 1:
        return [candidates[0]] * len(reports)
    texts = {path: _utf8(source, path) for path in candidates}
    fits = [[p for p in candidates if texts[p] is not None and texts[p] == r.get("content")] for r in reports]
    if len(reports) == len(candidates) and all(fit == candidates for fit in fits):
        return list(candidates)
    return [fit[0] if len(fit) == 1 else None for fit in fits]


def licensee_answers(
    output: Mapping[str, Any], files: Mapping[str, Declaring], source: SourceTree, config: Mapping[str, Any]
) -> dict[str, tuple[evidence.Detection, ...]]:
    """Return licensee's answers about the declaring files that it reported on, each detection judged by the rules
    of evidence of its configuration."""
    by_name: dict[str, list[Mapping[str, Any]]] = {}
    for report in output["matched_files"]:
        by_name.setdefault(str(report["filename"]), []).append(report)
    answers: dict[str, list[evidence.Detection]] = {}
    for name, reports in by_name.items():
        for report, path in zip(reports, _licensee_paths(name, reports, files, source)):
            if path is None:
                print(
                    f"licensee reported {name!r}, which may be either {name!r} or {LICENSES_DIRECTORY}/{name}, so "
                    "its report is not recorded",
                    file=sys.stderr,
                )
                continue
            detections = answers.setdefault(path, [])
            license_name: str = report["matched_license"]
            if license_name.upper() in _LICENSEE_NO_LICENSE:
                continue
            if not spdx.WORD.fullmatch(license_name):
                raise ScanError(f"licensee reported {license_name!r} for {path}, which is not one identifier")
            whole = digest(source.text(path))
            expression = check_expression(license_name, path, LICENSEE)
            match = evidence.Match(expression, path, whole, verbatim(report.get("matcher") or {}))
            verdict, rule_id = judge(config["rules_of_evidence"], licensee_holds(files[path].kind, match))
            detections.append(evidence.Detection(expression, whole, verdict, rule_id, (match,)))
    return {path: tuple(detections) for path, detections in answers.items()}


def check_names(paths: Sequence[str]) -> None:
    """Raise tree.TreeError when a file that the evidence would record has a name that is not UTF-8, which a path
    holds as lone surrogates and the evidence cannot."""
    unnamed: list[str] = []
    for path in paths:
        try:
            path.encode("utf-8")
        except UnicodeEncodeError:
            unnamed.append(path)
    if unnamed:
        shown = ", ".join(repr(os.fsencode(p)) for p in sorted(unnamed))
        raise tree.TreeError(
            f"the evidence would record files whose names are not UTF-8, which it cannot hold: {shown}; rename them "
            "to scan this tree"
        )


def build_evidence(
    snapshot: evidence.Snapshot,
    files: Mapping[str, Declaring],
    source: SourceTree,
    scan_configs: ScanConfigs,
    scancode: tuple[str, Mapping[str, Any]],
    licensee: tuple[str, Mapping[str, Any]] | None,
) -> evidence.Evidence:
    """Return the evidence of a snapshot from its declaring files and each provider's version and output."""
    license_files = licensefiles.LicenseFiles(licensefiles.CoreConfig.from_json(scan_configs.core))
    answers = scancode_answers(scancode[1], files, source, license_files, scan_configs.scancode)
    scancode_provider = evidence.Provider(
        SCANCODE,
        scancode[0],
        evidence.ConfigRecord(scan_configs.scancode),
        answers.unknown,
        answers.declared_expression,
    )
    providers = [scancode_provider]
    findings = [evidence.Finding(p, scancode_provider.tool, d) for p, d in answers.findings.items()]
    if licensee is not None:
        licensee_provider = evidence.Provider(LICENSEE, licensee[0], evidence.ConfigRecord(scan_configs.licensee))
        providers.append(licensee_provider)
        findings.extend(
            evidence.Finding(p, licensee_provider.tool, d)
            for p, d in licensee_answers(licensee[1], files, source, scan_configs.licensee).items()
        )
    entries = tuple(
        evidence.File(
            path=path,
            sha256=canonical.sha256_bytes(source.read_bytes(path)),
            text_sha256=digest(source.text(path)),
            kind=declared.kind,
            pattern=declared.pattern,
            referenced_by=declared.referenced_by,
            errors=tuple(evidence.FileError(scancode_provider.tool, m) for m in answers.errors.get(path, ())),
        )
        for path, declared in files.items()
    )
    return evidence.Evidence(
        snapshot=snapshot,
        producer=evidence.Provider(PRODUCER, __version__, evidence.ConfigRecord(scan_configs.core)),
        providers=tuple(providers),
        files=entries,
        findings=tuple(findings),
        readings=(),
    )


def check(result: evidence.Evidence) -> None:
    """Raise ScannerDefect when evidence that the scan produced fails the evidence schema, its consistency checks, or
    the canonical form."""
    document = result.to_json()
    problems = schema.problems("license-evidence", document) or evidence.consistency_problems(document)
    if not problems:
        try:
            canonical.dumps(document)
        except canonical.CanonicalError as error:
            problems = [str(error)]
    if problems:
        raise ScannerDefect("the evidence the scan produced fails its own checks: " + "; ".join(problems))


def scan(
    source: Path, commit: str, repository: str | None, scan_configs: ScanConfigs, processes: int | None = None
) -> evidence.Evidence:
    """Scan the declaring files of a source tree at a commit with the given configuration, and return its license
    evidence, checked against the evidence schema."""
    if processes is not None and processes < 0:
        raise ValueError(f"the number of ScanCode processes is negative: {processes}")
    snapshot, regular = tree.snapshot(source, commit, repository)
    declaring = licensefiles.DeclaringFiles(licensefiles.CoreConfig.from_json(scan_configs.core))
    workers = (os.cpu_count() or 1) if processes is None else processes
    rows = row_files(regular, declaring)
    files, output = run_scancode(source, rows, regular, declaring, scan_configs.scancode, workers)
    source_tree = SourceTree(source)
    licensee = run_licensee(source_tree, files, scan_configs.licensee)
    if licensee is None:
        print("licensee is not on PATH, so only ScanCode Toolkit scanned the tree", file=sys.stderr)
    result = build_evidence(snapshot, files, source_tree, scan_configs, (scancode_version(), output), licensee)
    check(result)
    return result
