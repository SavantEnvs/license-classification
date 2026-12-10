"""Extracting the license evidence of a source tree with ScanCode Toolkit and licensee."""

import dataclasses
import decimal
import importlib.metadata
import json
import os
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable, Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

import jsonschema
import platformdirs

from license_classification import __version__, canonical, configs, evidence, licensefiles, roles, schema, spdx, tree

SCANCODE = "scancode-toolkit"
LICENSEE = "licensee"
PRODUCER = "license-classification"
SCANCODE_OPTIONS = ("--license", "--classify", "--license-clarity-score", "--license-references", "--summary")
PACKAGE_OPTION = "--package"
PACKAGE_INDEX_CACHE = "SCANCODE_PACKAGE_INDEX_CACHE"
DECLARES = "declares the project's license"
MAX_RUNS = 32
LICENSEE_OPTIONS = ("detect", "--json", "--filesystem")
LICENSES_DIRECTORY = "LICENSES"
LICENSEREF = "LicenseRef-"
LICENSEREF_SCANCODE = "LicenseRef-scancode-"

_EXPRESSION = re.compile(schema.schema("license-evidence")["$defs"]["expression"]["pattern"])
_LICENSEE_NO_LICENSE = frozenset({"NOASSERTION", "NONE", "OTHER"})
_SYNTHETIC_SUFFIX = re.compile(r"-[0-9a-f]{40}$")
_SHOWN_ERRORS = 10
_TRACEBACK = "Traceback (most recent call last):"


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
                        "start_line",
                        "end_line",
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
        "headers": {"type": "array", "items": {"type": "object", "properties": {"errors": {"type": "array"}}}},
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
                "required": ["filename"],
                "properties": {
                    "filename": _STRING,
                    "content": {"type": ["string", "null"]},
                    "matcher": {"type": ["object", "null"], "properties": {"confidence": {"type": ["number", "null"]}}},
                },
            },
        }
    },
}
_SHOWN_PROBLEMS = 5


def output_problems(output_schema: Mapping[str, Any], output: Any) -> list[str]:
    """Return how a scanning tool's output departs from the form of the members that the scan reads, as sorted
    'pointer: message' strings."""
    validator = jsonschema.Draft202012Validator(output_schema)
    errors: Iterable[jsonschema.ValidationError] = validator.iter_errors(output)  # pyright: ignore[reportUnknownMemberType]
    return sorted({f"/{'/'.join(map(str, error.absolute_path))}: {error.message}" for error in errors})


def _check_output(tool: str, output_schema: Mapping[str, Any], output: Any) -> None:
    found = output_problems(output_schema, output)
    if found:
        shown = "; ".join(found[:_SHOWN_PROBLEMS]) + ("; ..." if len(found) > _SHOWN_PROBLEMS else "")
        raise ScanError(f"{tool} wrote output in a form that the scan cannot read: {shown}")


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
        """Return whether a path names a regular file of the tree, not a symbolic link."""
        location = self.root / path
        return not location.is_symlink() and location.is_file()

    def text(self, path: str) -> str | None:
        """Return the contents of a file decoded as UTF-8, or None when they are not valid UTF-8."""
        try:
            return self.read_bytes(path).decode("utf-8")
        except UnicodeDecodeError:
            return None

    def regular_files(self) -> list[str]:
        """Return the paths of the regular files of the tree, without symbolic links, .git directories, and the files
        of nested git repositories, in code-point order."""
        return self.walk()[0]

    def walk(self) -> tuple[list[str], list[str]]:
        """Return the regular files of the tree, as regular_files does, and the directories below the root that hold a
        .git entry, nested repositories and initialized submodules, whose files git records in the tree only as a
        commit, each in code-point order."""
        found: list[str] = []
        nested: list[str] = []
        for directory, subdirectories, names in os.walk(self.root):
            relative = Path(directory).relative_to(self.root).as_posix()
            if relative != "." and (".git" in subdirectories or ".git" in names):
                nested.append(relative)
                subdirectories[:] = []
                continue
            subdirectories[:] = [d for d in subdirectories if d != ".git"]
            for name in names:
                if stat.S_ISREG(os.lstat(os.path.join(directory, name)).st_mode):
                    found.append(name if relative == "." else f"{relative}/{name}")
        return sorted(found), sorted(nested)


@dataclass(frozen=True)
class ScanConfigs:
    """The configuration files of the components of a scan, each as the JSON value read from it; the roles file only
    for a deep scan."""

    core: Mapping[str, Any]
    roles: Mapping[str, Any] | None
    scancode: Mapping[str, Any]
    licensee: Mapping[str, Any]

    @classmethod
    def load(cls, options: Mapping[configs.ScanConfigName, Path | None], deep: bool = False) -> "ScanConfigs":
        """Resolve and read every configuration file of a scan, and the roles file only for a deep scan, raising
        configs.ConfigNotFound, OSError, or schema.DocumentError."""
        return cls(
            core=configs.load("core", options.get("core")),
            roles=configs.load("roles", options.get("roles")) if deep else None,
            scancode=configs.load("scancode", options.get("scancode")),
            licensee=configs.load("licensee", options.get("licensee")),
        )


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


def scancode_environment() -> dict[str, str]:
    """Return the environment for ScanCode Toolkit, with a package-index cache under the user's cache directory when
    the environment names none."""
    environment = dict(os.environ)
    if not environment.get(PACKAGE_INDEX_CACHE):
        cache = platformdirs.user_cache_path(configs.APPLICATION) / "scancode-package-index"
        environment[PACKAGE_INDEX_CACHE] = str(cache)
    return environment


def run_scancode(source: Path, processes: int, config: Mapping[str, Any], package: bool = False) -> ToolOutput:
    """Run ScanCode Toolkit over a source tree in a separate process, with the options of its configuration and, for
    the declaring files, its package handlers, and return its output."""
    version = scancode_version()
    with tempfile.TemporaryDirectory(prefix="license-classification-") as scratch:
        output = Path(scratch) / "scancode.json"
        command = [
            sys.executable,
            "-I",
            "-m",
            "scancode.cli",
            *SCANCODE_OPTIONS,
            *((PACKAGE_OPTION,) if package else ()),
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
        completed = subprocess.run(
            command, cwd=scratch, env=scancode_environment(), stdout=sys.stderr, check=False
        )
        data = _loads(output.read_bytes()) if output.is_file() else None
    output_data = cast(dict[str, Any], data) if isinstance(data, dict) else {}
    if not isinstance(output_data.get("files"), list):
        raise ScanError(f"ScanCode Toolkit failed with exit status {completed.returncode} and wrote no scan results")
    _check_output("ScanCode Toolkit", SCANCODE_OUTPUT, output_data)
    check_scancode_status(completed.returncode, output_data)
    return ToolOutput(evidence.ToolRun(SCANCODE, version, evidence.ConfigRecord(config)), scancode_names(output_data))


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
    output = cast(dict[str, Any], data)
    _check_output("licensee", LICENSEE_OUTPUT, output)
    run = evidence.ToolRun(LICENSEE, version.stdout.strip(), evidence.ConfigRecord(config))
    return ToolOutput(run, output)


def _respell(expression: str, names: Mapping[str, str]) -> str:
    return spdx.WORD.sub(lambda match: names.get(match.group(0), match.group(0)), expression)


def _respelled(detections: Sequence[Mapping[str, Any]], names: Mapping[str, str]) -> list[dict[str, Any]]:
    return [
        {
            **detection,
            "license_expression_spdx": _respell(detection["license_expression_spdx"], names),
            "matches": [
                {**m, "license_expression_spdx": _respell(m["license_expression_spdx"], names)}
                for m in detection["matches"]
            ],
        }
        for detection in detections
    ]


def scancode_names(output: Mapping[str, Any]) -> dict[str, Any]:
    """Return ScanCode's output with every LicenseRef name other than a LicenseRef-scancode name, which ScanCode
    gives a few licenses of its LicenseDB, respelled as LicenseRef-scancode-<key> by the license's key."""
    references: list[Mapping[str, Any]] = output.get("license_references", [])
    names = {
        r["spdx_license_key"]: f"{LICENSEREF_SCANCODE}{r['key']}"
        for r in references
        if (r.get("spdx_license_key") or "").startswith(LICENSEREF)
        and not r["spdx_license_key"].startswith(LICENSEREF_SCANCODE)
    }
    if not names:
        return dict(output)
    files: list[dict[str, Any]] = []
    for entry in output["files"]:
        respelled = {**entry, "license_detections": _respelled(entry.get("license_detections", []), names)}
        if entry.get("package_data"):
            respelled["package_data"] = [
                {**p, "license_detections": _respelled(p.get("license_detections") or [], names)}
                for p in entry["package_data"]
            ]
        files.append(respelled)
    return {
        **output,
        "license_references": [
            {**r, "spdx_license_key": names.get(r.get("spdx_license_key") or "", r.get("spdx_license_key"))}
            for r in references
        ],
        "files": files,
    }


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


@dataclass(frozen=True)
class Rule:
    """What the scan reads of a ScanCode rule: the labels of its is_license_* flags and the names of the files it
    refers to."""

    labels: tuple[evidence.Label, ...]
    referenced_filenames: tuple[str, ...] = ()


Rules = Mapping[str, Rule]


def scancode_rules(output: Mapping[str, Any]) -> dict[str, Rule]:
    """Return the labels and the referenced file names of each ScanCode rule, keyed by the rule's identifier."""
    return {
        _rule_key(rule["identifier"], bool(rule.get("is_synthetic"))): Rule(
            tuple(label for label in evidence.LABELS if rule.get(f"is_license_{label}")),
            tuple(str(name) for name in rule.get("referenced_filenames") or ()),
        )
        for rule in output.get("license_rule_references", [])
    }


_UNDESCRIBED = Rule(())


def _rule(match: Mapping[str, Any], rules: Rules) -> Rule:
    """Return what ScanCode's rule references say of a match's rule, or a rule with no labels and no referenced file
    names when they omit it."""
    identifier: str = match["rule_identifier"]
    # A synthetic rule's identifier ends in a hash of the matched text, which the rule references recompute without
    # that text, so such a rule is found by its identifier without the hash.
    return rules.get(identifier, rules.get(_rule_key(identifier, True), _UNDESCRIBED))


def _matches(matches: Sequence[Mapping[str, Any]], rules: Rules, path: str) -> tuple[evidence.Match, ...]:
    """Return the evidence's record of ScanCode's matches: each one's rule, the rule's labels and expression, and its
    lines."""
    return tuple(
        evidence.Match(
            match["rule_identifier"],
            _rule(match, rules).labels,
            _check_expression(match["license_expression_spdx"], path, SCANCODE),
            match["start_line"],
            match["end_line"],
        )
        for match in matches
    )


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


def _conjunction(expressions: Sequence[str]) -> str:
    """Return the expressions joined with AND, in normal form."""
    return spdx.render(spdx.combine("AND", [spdx.parse(e) for e in expressions]))


def own_detections(entry: Mapping[str, Any], detections: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """Return ScanCode's detections of a file with only the matches found in the file itself, leaving out the matches
    that ScanCode copied in from the files it refers to and the detections left with no match."""
    own: list[Mapping[str, Any]] = []
    for detection in detections:
        matches: list[Mapping[str, Any]] = detection["matches"]
        kept = [m for m in matches if m.get("from_file") in (None, entry["path"])]
        if len(kept) == len(matches):
            own.append(detection)
        elif kept:
            expression = _conjunction([m["license_expression_spdx"] for m in kept])
            own.append({**detection, "license_expression_spdx": expression, "matches": kept})
    return own


def _detections(
    path: str,
    found: Sequence[Mapping[str, Any]],
    unknown: frozenset[str],
    rules: Rules,
    digest: Callable[[Sequence[Mapping[str, Any]]], str],
) -> list[evidence.Detection]:
    """Return the evidence's detections of ScanCode's detections for a file, naming unknown text by a digest of the
    matches."""
    detections: list[evidence.Detection] = []
    for detection in found:
        expression = _check_expression(detection["license_expression_spdx"], path, SCANCODE)
        matches: list[Mapping[str, Any]] = detection["matches"]
        if not any(name in unknown for name in map(spdx.base_license, spdx.licenses(expression))):
            detections.append(
                evidence.LicenseDetection(expression, _match_scores(matches), _matches(matches, rules, path))
            )
            continue
        unidentified = [m for m in matches if _is_unknown(m["license_expression_spdx"], unknown)]
        identified = [m for m in matches if not _is_unknown(m["license_expression_spdx"], unknown)]
        if identified:
            known = _conjunction([_check_expression(m["license_expression_spdx"], path, SCANCODE) for m in identified])
            detections.append(
                evidence.LicenseDetection(known, _match_scores(identified), _matches(identified, rules, path))
            )
        if unidentified:
            recorded = _matches(unidentified, rules, path)
            detections.append(evidence.UnknownDetection(digest(unidentified), _match_scores(unidentified), recorded))
    return _unique(detections)


def _scancode_detections(
    path: str,
    entry: Mapping[str, Any],
    unknown: frozenset[str],
    rules: Rules,
    source: SourceTree,
    license_file: bool,
) -> list[evidence.Detection]:
    """Return what ScanCode detected in the text of a file, with the whole file as unknown text for a license file that
    it read and in which it detected nothing."""
    data = source.read_bytes(path)
    found = _detections(
        path,
        own_detections(entry, entry.get("license_detections", [])),
        unknown,
        rules,
        lambda m: _text_sha256(data, m, whole=license_file),
    )
    if not found and license_file and not entry.get("scan_errors"):
        found.append(evidence.UnknownDetection(canonical.sha256_bytes(data), {}))
    return found


def _statement_text(statement: object) -> str:
    """Return a manifest's license field as ScanCode extracted it, as text."""
    return statement if isinstance(statement, str) else json.dumps(statement, sort_keys=True, ensure_ascii=False)


def _license_fields(entry: Mapping[str, Any]) -> list[tuple[str, list[Mapping[str, Any]]]]:
    """Return, for each package that ScanCode's handlers read from a manifest and whose license field is not empty,
    the field as text and its detections, without the matches that the handlers filled in from other files."""
    fields: list[tuple[str, list[Mapping[str, Any]]]] = []
    packages: list[Mapping[str, Any]] = entry.get("package_data") or []
    for package in packages:
        statement: object = package.get("extracted_license_statement")
        if statement is None or statement == "":
            continue
        detections: list[Mapping[str, Any]] = package.get("license_detections") or []
        fields.append((_statement_text(statement), own_detections(entry, detections)))
    return fields


def manifest_detections(
    path: str, entry: Mapping[str, Any], unknown: frozenset[str], rules: Rules
) -> list[evidence.Detection]:
    """Return the license that a manifest's own license field states, as ScanCode's package handlers read it, without
    what they fill in from other files."""
    found: list[evidence.Detection] = []
    for text, detections in _license_fields(entry):
        digest = canonical.sha256_bytes(text.encode("utf-8"))
        found.extend(_detections(path, detections, unknown, rules, lambda _: digest))
    return _unique(found)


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

    return _check_expression(spdx.WORD.sub(convert, expression), "the declared license", SCANCODE)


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
        f"ScanCode Toolkit reported {len(errors)} {'error' if len(errors) == 1 else 'errors'}{exit_status}, so the "
        f"evidence would be incomplete: {shown}"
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
        or not spdx.WORD.fullmatch(name)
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
    matches: Sequence[Mapping[str, Any]], files: Collection[str], source: SourceTree
) -> dict[str, list[Mapping[str, Any]]]:
    """Return licensee's reports keyed by the declaring file each is about, dropping those whose file is ambiguous."""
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
            if path not in files:
                raise ScanError(f"licensee reported a file that ScanCode did not scan: {path!r}")
            result.setdefault(path, []).append(report)
    return result


def _warn(message: str) -> None:
    print(f"{message}, so its report is not recorded", file=sys.stderr)


def _with_names(
    path: str, detections: Sequence[evidence.Detection], rules: Rules, regular: Collection[str]
) -> list[evidence.Detection]:
    """Return a declaring file's detections with each match carrying the other regular files that its rule names."""
    directory = posixpath.dirname(path)

    def named(match: evidence.Match) -> evidence.Match:
        names = {
            target
            for name in _rule({"rule_identifier": match.rule}, rules).referenced_filenames
            if (target := _referenced_path(name, directory, regular)) is not None and target != path
        }
        return dataclasses.replace(match, names=tuple(sorted(names)))

    return [dataclasses.replace(d, matches=tuple(map(named, d.matches))) for d in detections]


def _recorded_matches(entry: Mapping[str, Any], declaration: evidence.Declaration) -> list[Mapping[str, Any]]:
    """Return the matches whose detections the scan records for a declaring file."""
    detections: list[Mapping[str, Any]]
    if declaration.by == "manifests":
        detections = [d for _, own in _license_fields(entry) for d in own]
    else:
        detections = own_detections(entry, entry.get("license_detections", []))
    return [m for d in detections for m in d["matches"]]


def _referenced_path(name: str, directory: str, regular: Collection[str]) -> str | None:
    """Return the regular file that a referenced name names, relative to a directory and else to the root, or None."""
    if not name or name.endswith("/"):
        return None
    for base in (directory, ""):
        candidate = posixpath.normpath(posixpath.join(base, name))
        if candidate in regular:
            return candidate
    return None


def named_files(
    output: Mapping[str, Any], declarations: Mapping[str, evidence.Declaration], regular: Collection[str]
) -> dict[str, set[str]]:
    """Return each regular file that a declaring file names through the referenced file names of the rules of its
    recorded matches, with the declaring files that name it."""
    rules = scancode_rules(output)
    files = scancode_files(output)
    named: dict[str, set[str]] = {}
    for path, declaration in declarations.items():
        entry = files.get(path)
        if entry is None:
            continue
        for match in _recorded_matches(entry, declaration):
            for name in _rule(match, rules).referenced_filenames:
                target = _referenced_path(name, posixpath.dirname(path), regular)
                if target is not None and target != path:
                    named.setdefault(target, set()).add(path)
    return named


def with_references(
    rows: Mapping[str, evidence.Declaration],
    named: Mapping[str, set[str]],
    declaring: licensefiles.DeclaringFiles,
) -> dict[str, evidence.Declaration]:
    """Return the declaring files by their rows, and the files they name that no row makes declaring files, each
    declared by reference."""
    result = dict(rows)
    for path, by in sorted(named.items()):
        if path not in rows and not declaring.excluded(path):
            result[path] = evidence.Declaration("reference", referenced_by=tuple(sorted(by)))
    return result


@dataclass(frozen=True)
class DeepScan:
    """The whole-tree pass of a deep scan: ScanCode's output over the tree in place, the regular files and the
    submodules of the tree, and the roles file that gives the discovered files their roles."""

    scancode: ToolOutput
    paths: Sequence[str]
    submodules: Sequence[str]
    roles: Mapping[str, Any]


@dataclass
class _Files:
    """The files and findings of evidence under construction."""

    detected: dict[tuple[str, str], list[evidence.Detection]] = field(
        default_factory=dict[tuple[str, str], list[evidence.Detection]]
    )
    errors: dict[str, tuple[evidence.FileError, ...]] = field(default_factory=dict[str, tuple[evidence.FileError, ...]])


def build_evidence(
    snapshot: evidence.Snapshot,
    scancode: ToolOutput,
    licensee: ToolOutput | None,
    declarations: Mapping[str, evidence.Declaration],
    source: SourceTree,
    scan_configs: ScanConfigs,
    deep: DeepScan | None = None,
    copy: SourceTree | None = None,
    regular: Collection[str] | None = None,
) -> evidence.Evidence:
    """Return the evidence of a snapshot from the tools' outputs over a copy of its declaring files and, for a deep
    scan, over the whole tree, reading file contents from the source tree, whose regular files the matches of
    declaring files name."""
    files = scancode_files(scancode.output)
    errors = whole_scan_errors(scancode.output)
    if errors:
        _raise_whole_scan_errors(errors)
    missing = sorted(set(declarations) - set(files))
    if missing:
        raise ScanError(f"ScanCode Toolkit did not scan the declaring files {', '.join(map(repr, missing))}")
    core = licensefiles.CoreConfig.from_json(scan_configs.core)
    license_files = licensefiles.LicenseFiles(core)
    found = _Files(errors=_file_errors({p: files[p] for p in declarations}, scancode.tool))
    unknown = _unknown_keys(scancode.output)
    rules = scancode_rules(scancode.output)
    tree_files = frozenset(source.regular_files() if regular is None else regular)
    for path, declaration in declarations.items():
        if declaration.by == "manifests":
            detections = manifest_detections(path, files[path], unknown, rules)
        else:
            detections = _scancode_detections(
                path, files[path], unknown, rules, source, license_files.is_license_file(path)
            )
        if detections:
            found.detected[(path, SCANCODE)] = _with_names(path, detections, rules, tree_files)
    if licensee is not None:
        reports_by_path = _licensee_reports(licensee.output["matched_files"], declarations, copy or source)
        for path, reports in reports_by_path.items():
            found.detected[(path, LICENSEE)] = _unique([d for r in reports for d in _licensee_detections(r, path)])
    entries = [
        evidence.File(
            path=path,
            sha256=canonical.sha256_bytes(source.read_bytes(path)),
            role="project",
            role_reason=DECLARES,
            errors=found.errors.get(path, ()),
            declaration=declaration,
        )
        for path, declaration in declarations.items()
    ]
    if deep is not None:
        entries.extend(_discovered(deep, declarations, license_files, source, found))
    runs = [
        evidence.ToolRun(SCANCODE, scancode.run.version, scancode.run.config, declared_expression(scancode.output))
    ] + ([licensee.run] if licensee is not None else [])
    tools = {run.name: run.tool for run in runs}
    return evidence.Evidence(
        snapshot=snapshot,
        producer=evidence.ToolRun(PRODUCER, __version__, evidence.ConfigRecord(scan_configs.core)),
        tools=tuple(runs),
        deep=deep is not None,
        roles_file=None if deep is None else evidence.ConfigRecord(deep.roles),
        files=tuple(entries),
        findings=tuple(
            evidence.Finding(path=path, tool=tools[name], detections=tuple(detections))
            for (path, name), detections in sorted(found.detected.items())
        ),
        readings=(),
    )


def _discovered(
    deep: DeepScan,
    declarations: Mapping[str, evidence.Declaration],
    license_files: licensefiles.LicenseFiles,
    source: SourceTree,
    found: _Files,
) -> list[evidence.File]:
    """Return the discovered files of a deep scan, those that are not declaring files, recording their findings."""
    regular = set(deep.paths)
    files = {p: e for p, e in scancode_files(deep.scancode.output).items() if p in regular and p not in declarations}
    errors = whole_scan_errors(deep.scancode.output)
    if errors:
        _raise_whole_scan_errors(errors)
    file_errors = _file_errors(files, deep.scancode.tool)
    found.errors.update(file_errors)
    unknown = _unknown_keys(deep.scancode.output)
    rules = scancode_rules(deep.scancode.output)
    relevant: set[str] = set(file_errors)
    for path, entry in files.items():
        license_file = license_files.is_license_file(path)
        detections = _scancode_detections(path, entry, unknown, rules, source, license_file)
        if detections:
            found.detected[(path, SCANCODE)] = detections
        if license_file or detections:
            relevant.add(path)
    roles_file = roles.RolesFile.from_json(deep.roles)
    assignments = roles.assign(deep.paths, deep.submodules, roles_file, license_files)
    return [
        evidence.File(
            path=path,
            sha256=canonical.sha256_bytes(source.read_bytes(path)),
            role=assignments[path].role,
            role_reason=assignments[path].reason,
            errors=file_errors.get(path, ()),
        )
        for path in sorted(relevant)
    ]


def check_names(paths: Iterable[str]) -> None:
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


def _copy(source: Path, paths: Collection[str], destination: Path) -> None:
    """Replace a directory with a copy of the given files of a source tree, each at its own path."""
    if destination.exists():
        shutil.rmtree(destination)
    destination.mkdir()
    for path in paths:
        target = destination / path
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / path, target)


def scan_declaring_files(
    source: Path, regular: Sequence[str], scan_configs: ScanConfigs, processes: int, copy: Path
) -> tuple[ToolOutput, dict[str, evidence.Declaration]]:
    """Run ScanCode Toolkit over a copy of the declaring files, again as the files they name add declaring files
    until none does, and return its last output and the declaring files."""
    declaring = licensefiles.DeclaringFiles(licensefiles.CoreConfig.from_json(scan_configs.core))
    rows = {p: d for p in regular if (d := declaring.declaration(p)) is not None}
    regular_set = frozenset(regular)
    declarations = dict(rows)
    for _ in range(MAX_RUNS):
        check_names(declarations)
        _copy(source, declarations, copy)
        output = run_scancode(copy, processes, scan_configs.scancode, package=True)
        found = with_references(rows, named_files(output.output, declarations, regular_set), declaring)
        if found == declarations:
            return output, declarations
        declarations = found
    raise ScanError(f"the files that the declaring files name did not settle after {MAX_RUNS} runs of ScanCode Toolkit")


def scan(
    source: Path,
    commit: str,
    repository: str | None,
    scan_configs: ScanConfigs,
    processes: int | None = None,
    deep: bool = False,
) -> evidence.Evidence:
    """Scan the declaring files of a source tree at a commit, and the whole tree for a deep scan, with the given
    configuration, and return its license evidence, checked against the evidence schema."""
    snapshot = tree.snapshot(source, commit, repository)
    roles_file = scan_configs.roles if deep else None
    if deep and roles_file is None:
        raise ValueError("a deep scan needs a roles file")
    if processes is not None and processes < 0:
        raise ValueError(f"the number of ScanCode processes is negative: {processes}")
    workers = (os.cpu_count() or 1) if processes is None else processes
    regular, nested = SourceTree(source).walk()
    if nested:
        shown = ", ".join(map(repr, nested[:_SHOWN_ERRORS])) + (", ..." if len(nested) > _SHOWN_ERRORS else "")
        print(
            f"the scan skips the files of {len(nested)} nested git repositories, which the tree records only by their "
            f"commits: {shown}",
            file=sys.stderr,
        )
    with tempfile.TemporaryDirectory(prefix="license-classification-") as scratch:
        copy = Path(scratch) / "declaring"
        scancode, declarations = scan_declaring_files(source, regular, scan_configs, workers, copy)
        licensee = run_licensee(copy, scan_configs.licensee)
        if licensee is None:
            print("licensee is not on PATH, so only ScanCode Toolkit scanned the tree", file=sys.stderr)
        copied = SourceTree(copy)
        whole: DeepScan | None = None
        if roles_file is not None:
            output = run_scancode(source, workers, scan_configs.scancode)
            whole = DeepScan(output, regular, tree.submodules(source), roles_file)
        result = build_evidence(
            snapshot, scancode, licensee, declarations, SourceTree(source), scan_configs, whole, copied, regular
        )
    check_names([f.path for f in result.files])
    document = result.to_json()
    problems = schema.problems("license-evidence", document) or evidence.consistency_problems(document)
    if not problems:
        try:
            canonical.dumps(document)
        except canonical.CanonicalError as error:
            problems = [str(error)]
    if problems:
        raise ScannerDefect("the evidence the scan produced fails its own checks: " + "; ".join(problems))
    return result
