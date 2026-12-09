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
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from license_classification import __version__, canonical, evidence, roles, schema, spdx, tree

SCANCODE = "scancode-toolkit"
LICENSEE = "licensee"
PRODUCER = evidence.Tool("license-classification", __version__)
SCANCODE_OPTIONS = (
    "--license",
    "--classify",
    "--license-clarity-score",
    "--license-references",
    "--summary",
    "--timeout",
    "600",
)
LICENSEE_OPTIONS = ("detect", "--json", "--confidence", "70")

_EXPRESSION = re.compile(schema.schema("license-evidence")["$defs"]["expression"]["pattern"])
_SPDX_ID = re.compile(r"[A-Za-z0-9.+-]+")
_LICENSEE_NO_LICENSE = frozenset({"NOASSERTION", "NONE", "OTHER"})
_SYNTHETIC_SUFFIX = re.compile(r"-[0-9a-f]{40}$")
_SHOWN_ERRORS = 10

ReadBytes = Callable[[str], bytes]


class ScannerDefect(Exception):
    """Evidence that the scan produced but that fails the evidence schema or its consistency checks."""


class ScanError(Exception):
    """A scanning tool that is missing, failed, or reported something the evidence cannot record."""


@dataclass(frozen=True)
class ToolOutput:
    """The parsed JSON output of one scanning tool and the tool's identity."""

    tool: evidence.Tool
    output: Mapping[str, Any]


def scancode_version() -> str:
    """Return the version of the installed ScanCode Toolkit, or raise ScanError when it is not installed."""
    try:
        return importlib.metadata.version(SCANCODE)
    except importlib.metadata.PackageNotFoundError:
        raise ScanError(
            "ScanCode Toolkit is not installed; install the package with its 'scan' extra, for example "
            "'pip install license-classification[scan]'"
        ) from None


def run_scancode(source: Path, processes: int) -> ToolOutput:
    """Run ScanCode Toolkit over a source tree in a separate process and return its output."""
    version = scancode_version()
    with tempfile.TemporaryDirectory(prefix="license-classification-") as scratch:
        output = Path(scratch) / "scancode.json"
        command = [
            sys.executable,
            "-I",
            "-m",
            "scancode.cli",
            *SCANCODE_OPTIONS,
            "--processes",
            str(processes),
            "--json",
            str(output),
            str(source.resolve()),
        ]
        # Isolated mode and a scratch directory keep modules in the scanned tree off the import path.
        completed = subprocess.run(command, cwd=scratch, stdout=sys.stderr, check=False)
        if completed.returncode != 0 or not output.is_file():
            raise ScanError(f"ScanCode Toolkit failed with exit status {completed.returncode}")
        data: dict[str, Any] = json.loads(output.read_bytes())
    return ToolOutput(evidence.Tool(SCANCODE, version), data)


def run_licensee(source: Path) -> ToolOutput | None:
    """Run licensee over a source tree and return its output, or None when licensee is not on PATH."""
    executable = shutil.which(LICENSEE)
    if executable is None:
        return None
    version = subprocess.run([executable, "version"], capture_output=True, check=False, text=True)
    if version.returncode != 0 or not version.stdout.strip():
        raise ScanError(f"{executable} version failed: {version.stderr.strip()}")
    completed = subprocess.run(
        [executable, *LICENSEE_OPTIONS, str(source.resolve())], capture_output=True, check=False
    )
    # licensee exits with status 1, and still prints its JSON report, when it finds no license.
    data = _loads(completed.stdout) if completed.returncode in (0, 1) else None
    if not isinstance(data, dict) or "matched_files" not in data:
        message = completed.stderr.decode("utf-8", "replace").strip() or f"exit status {completed.returncode}"
        raise ScanError(f"licensee failed: {message}")
    return ToolOutput(evidence.Tool(LICENSEE, version.stdout.strip()), cast(dict[str, Any], data))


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
    read_bytes: ReadBytes,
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
            digest = _text_sha256(read_bytes(path), unidentified, whole=license_file)
            flags = _license_flags(unidentified, rules, path)
            detections.append(evidence.UnknownDetection(digest, _match_scores(unidentified), flags))
    if not detections and license_file:
        detections.append(evidence.UnknownDetection(canonical.sha256_bytes(read_bytes(path)), {}))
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


def _scancode_errors(output: Mapping[str, Any]) -> list[str]:
    return [str(e) for header in output.get("headers", []) for e in header.get("errors", [])]


def _file_errors(files: Mapping[str, Mapping[str, Any]], tool: evidence.Tool) -> dict[str, tuple[evidence.FileError, ...]]:
    """Return the errors ScanCode reported for single files, which leave only those files unread."""
    errors: dict[str, tuple[evidence.FileError, ...]] = {}
    for path, entry in files.items():
        messages = [str(e).strip() for e in entry.get("scan_errors", [])]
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


def build_evidence(
    snapshot: evidence.Snapshot,
    scancode: ToolOutput,
    licensee: ToolOutput | None,
    submodules: Sequence[str],
    read_bytes: ReadBytes,
) -> evidence.Evidence:
    """Return the evidence of a snapshot from its tools' outputs, reading file contents with the given function."""
    files = scancode_files(scancode.output)
    errors = _scancode_errors(scancode.output)
    if errors:
        shown = "; ".join(errors[:_SHOWN_ERRORS]) + ("; ..." if len(errors) > _SHOWN_ERRORS else "")
        raise ScanError(f"ScanCode Toolkit reported {len(errors)} errors, so the evidence would be incomplete: {shown}")
    file_errors = _file_errors(files, scancode.tool)
    unknown = _unknown_keys(scancode.output)
    rules = _rule_flags(scancode.output)
    detected: dict[tuple[str, str], list[evidence.Detection]] = {}
    relevant: set[str] = set(file_errors)
    for path, entry in files.items():
        license_file = roles.is_license_file(path) or bool(entry.get("is_legal"))
        if license_file:
            relevant.add(path)
        found = _scancode_detections(path, entry, unknown, rules, read_bytes, license_file)
        if found:
            detected[(path, SCANCODE)] = found
            relevant.add(path)
    if licensee is not None:
        for match in licensee.output["matched_files"]:
            path = str(match["filename"])
            if path not in files:
                raise ScanError(f"licensee reported a file that ScanCode did not scan: {path!r}")
            detected[(path, LICENSEE)] = _licensee_detections(match, path)
            relevant.add(path)
    assignments = roles.assign(files.keys(), submodules)
    tools = {SCANCODE: scancode.tool} | ({LICENSEE: licensee.tool} if licensee is not None else {})
    return evidence.Evidence(
        snapshot=snapshot,
        producer=PRODUCER,
        tools=tuple(tools.values()),
        files=tuple(
            evidence.File(
                path=path,
                sha256=canonical.sha256_bytes(read_bytes(path)),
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


def _reader(source: Path) -> ReadBytes:
    def read_bytes(path: str) -> bytes:
        return (source / path).read_bytes()

    return read_bytes


def scan(source: Path, commit: str, repository: str | None, processes: int | None = None) -> evidence.Evidence:
    """Scan a source tree at a commit and return its license evidence, checked against the evidence schema."""
    snapshot = tree.snapshot(source, commit, repository)
    scancode = run_scancode(source, processes or os.cpu_count() or 1)
    licensee = run_licensee(source)
    if licensee is None:
        print("licensee is not on PATH, so only ScanCode Toolkit scanned the tree", file=sys.stderr)
    result = build_evidence(snapshot, scancode, licensee, tree.submodules(source), _reader(source))
    document = result.to_json()
    problems = schema.problems("license-evidence", document) or evidence.consistency_problems(document)
    if problems:
        raise ScannerDefect("the evidence the scan produced fails its own checks: " + "; ".join(problems))
    return result
