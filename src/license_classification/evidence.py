"""The license evidence of a snapshot: its declaring files, the providers' findings, and readers' readings."""

import datetime
import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, TypeAlias, get_args

from license_classification import canonical, configs, schema, spdx

SCHEMA_VERSION = 1
SCANCODE = "scancode-toolkit"
LICENSEE = "licensee"
RESERVED_PREFIX = "licenseref-sha256-"
_TEXT_NAME = re.compile(r"LicenseRef-sha256-[0-9a-f]{64}")

Role = Literal["project", "vendored", "build", "test", "docs", "example", "optional", "assets", "unclear"]
ROLES: tuple[Role, ...] = get_args(Role)
ReaderKind = Literal["person", "agent"]
Kind = Literal["license", "readme", "manifest", "reference"]
KINDS: tuple[Kind, ...] = get_args(Kind)
Verdict = Literal["admitted", "excluded", "contested"]

_PROVIDER_CONFIGS: Mapping[str, configs.ScanConfigName] = {SCANCODE: "scancode", LICENSEE: "licensee"}
_PATTERN_LISTS: Mapping[str, str] = {"license": "license_files", "readme": "declaring_files", "manifest": "manifests"}


def dig(digests: Sequence[str]) -> str:
    """Return the digest that stands for a sequence of text digests: their common digest when they are all equal, and
    otherwise the digest of their distinct values joined with line feeds."""
    distinct = list(dict.fromkeys(digests))
    if len(distinct) == 1:
        return distinct[0]
    return hashlib.sha256("\n".join(distinct).encode("utf-8")).hexdigest()


def identifiers(expression: str) -> list[str]:
    """Return the identifiers of an expression: its tokens other than keywords and parentheses."""
    return [word for word in spdx.WORD.findall(expression) if word.upper() not in spdx.KEYWORDS]


@dataclass(frozen=True)
class Snapshot:
    """The source tree at one commit of a repository."""

    repository: str
    commit: str
    tree: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"repository": self.repository, "commit": self.commit, "tree": self.tree}

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Snapshot":
        """Build from a schema-valid JSON form."""
        return cls(repository=data["repository"], commit=data["commit"], tree=data["tree"])


@dataclass(frozen=True)
class Tool:
    """A provider by name and version, as findings and file errors name it."""

    name: str
    version: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"name": self.name, "version": self.version}

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Tool":
        """Build from a schema-valid JSON form."""
        return cls(name=data["name"], version=data["version"])


@dataclass(frozen=True)
class ConfigRecord:
    """A configuration file by its content: the JSON value read from it."""

    content: Mapping[str, Any]

    @property
    def sha256(self) -> str:
        """Return the SHA-256 digest of the content in canonical form."""
        return canonical.sha256(self.content)

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"sha256": self.sha256, "content": self.content}

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "ConfigRecord":
        """Build from a schema-valid JSON form."""
        return cls(content=data["content"])


@dataclass(frozen=True)
class Provider:
    """A program that ran over the snapshot: an evidence provider, with the identifiers it marked as unknown and, for
    ScanCode, its own summary of the declared license; or the producer, which records neither."""

    name: str
    version: str
    config: ConfigRecord
    unknown: tuple[str, ...] = ()
    declared_expression: str | None = None

    @property
    def tool(self) -> Tool:
        """Return the provider by name and version, as findings and file errors name it."""
        return Tool(self.name, self.version)

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form of an evidence provider, without a declared expression when there is none."""
        document = self.producer_json()
        document["unknown"] = list(self.unknown)
        if self.declared_expression is not None:
            document["declared_expression"] = self.declared_expression
        return document

    def producer_json(self) -> dict[str, Any]:
        """Return the JSON form of the producer: its name, its version, and its config."""
        return {"name": self.name, "version": self.version, "config": self.config.to_json()}

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Provider":
        """Build from a schema-valid JSON form of a provider or of the producer."""
        return cls(
            name=data["name"],
            version=data["version"],
            config=ConfigRecord.from_json(data["config"]),
            unknown=tuple(data.get("unknown", ())),
            declared_expression=data.get("declared_expression"),
        )


@dataclass(frozen=True)
class FileError:
    """An error of a provider that could not read a file."""

    provider: Tool
    message: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"provider": self.provider.to_json(), "message": self.message}

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "FileError":
        """Build from a schema-valid JSON form."""
        return cls(provider=Tool.from_json(data["provider"]), message=data["message"])


@dataclass(frozen=True)
class File:
    """A declaring file: its digests, its kind, the pattern that selected it or the declaring files that refer to it,
    and the errors of providers that could not read it."""

    path: str
    sha256: str
    text_sha256: str
    kind: Kind
    pattern: str | None = None
    referenced_by: tuple[str, ...] = ()
    errors: tuple[FileError, ...] = ()

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form, leaving out the members that do not apply."""
        document: dict[str, Any] = {
            "path": self.path,
            "sha256": self.sha256,
            "text_sha256": self.text_sha256,
            "kind": self.kind,
        }
        if self.pattern is not None:
            document["pattern"] = self.pattern
        if self.referenced_by:
            document["referenced_by"] = list(self.referenced_by)
        if self.errors:
            document["errors"] = [e.to_json() for e in self.errors]
        return document

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "File":
        """Build from a schema-valid JSON form."""
        return cls(
            path=data["path"],
            sha256=data["sha256"],
            text_sha256=data["text_sha256"],
            kind=data["kind"],
            pattern=data.get("pattern"),
            referenced_by=tuple(data.get("referenced_by", ())),
            errors=tuple(FileError.from_json(e) for e in data.get("errors", ())),
        )


@dataclass(frozen=True)
class Match:
    """A span of text that makes up a detection: its expression, the file whose text it covers, its lines when the
    provider gives them, its text digest, and the provider's own description of it."""

    expression: str
    from_file: str
    text_sha256: str
    raw: Mapping[str, Any]
    start_line: int | None = None
    end_line: int | None = None

    @property
    def lines(self) -> tuple[int, int] | None:
        """Return the first and last line the match covers, or None when the provider gives none."""
        if self.start_line is None or self.end_line is None:
            return None
        return self.start_line, self.end_line

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form, without lines when the match has none."""
        document: dict[str, Any] = {
            "expression": self.expression,
            "from_file": self.from_file,
            "text_sha256": self.text_sha256,
            "raw": dict(self.raw),
        }
        if self.lines is not None:
            document["start_line"] = self.start_line
            document["end_line"] = self.end_line
        return document

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Match":
        """Build from a schema-valid JSON form."""
        return cls(
            expression=data["expression"],
            from_file=data["from_file"],
            text_sha256=data["text_sha256"],
            raw=data["raw"],
            start_line=data.get("start_line"),
            end_line=data.get("end_line"),
        )


@dataclass(frozen=True)
class Detection:
    """What a provider reports as one license statement: its expression, its text digest, the verdict of the
    provider's rules of evidence with the rule that gave it, and its matches."""

    expression: str
    text_sha256: str
    verdict: Verdict
    rule_of_evidence: str | None
    matches: tuple[Match, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form, without a rule of evidence when no rule applied."""
        document: dict[str, Any] = {
            "expression": self.expression,
            "text_sha256": self.text_sha256,
            "verdict": self.verdict,
            "matches": [m.to_json() for m in self.matches],
        }
        if self.rule_of_evidence is not None:
            document["rule_of_evidence"] = self.rule_of_evidence
        return document

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Detection":
        """Build from a schema-valid JSON form."""
        return cls(
            expression=data["expression"],
            text_sha256=data["text_sha256"],
            verdict=data["verdict"],
            rule_of_evidence=data.get("rule_of_evidence"),
            matches=tuple(Match.from_json(m) for m in data["matches"]),
        )


@dataclass(frozen=True)
class Finding:
    """The answer of one provider about one declaring file that it read."""

    path: str
    provider: Tool
    detections: tuple[Detection, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {
            "path": self.path,
            "provider": self.provider.to_json(),
            "detections": [d.to_json() for d in self.detections],
        }

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Finding":
        """Build from a schema-valid JSON form."""
        return cls(
            path=data["path"],
            provider=Tool.from_json(data["provider"]),
            detections=tuple(Detection.from_json(d) for d in data["detections"]),
        )


@dataclass(frozen=True)
class Reader:
    """Who made a reading: a person or an agent, and its identifier."""

    kind: ReaderKind
    id: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"kind": self.kind, "id": self.id}

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Reader":
        """Build from a schema-valid JSON form."""
        return cls(kind=data["kind"], id=data["id"])


@dataclass(frozen=True)
class ReadingBase:
    """What every reading records: a statement, the files it rests on, the reader, and the date."""

    id: str
    statement: str
    files: tuple[str, ...]
    reader: Reader
    date: datetime.date
    supersedes: tuple[str, ...]

    def _base_json(self, kind: str) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": kind,
            "statement": self.statement,
            "files": list(self.files),
            "reader": self.reader.to_json(),
            "date": self.date.isoformat(),
            "supersedes": list(self.supersedes),
        }


@dataclass(frozen=True)
class RoleReading(ReadingBase):
    """A reading that a location holds code of the given role."""

    path: str
    role: Role

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {**self._base_json("role"), "path": self.path, "role": self.role}


@dataclass(frozen=True)
class DeclaredReading(ReadingBase):
    """A reading of the declared license of a scope: the license the project states for it, where '.' is the whole snapshot."""

    scope: str
    expression: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {**self._base_json("declared"), "scope": self.scope, "expression": self.expression}


@dataclass(frozen=True)
class NoteReading(ReadingBase):
    """A reading with no structured content beyond its statement."""

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return self._base_json("note")


Reading: TypeAlias = RoleReading | DeclaredReading | NoteReading


def reading_from_json(data: Mapping[str, Any]) -> Reading:
    """Build a reading from a schema-valid JSON form."""
    base: dict[str, Any] = {
        "id": data["id"],
        "statement": data["statement"],
        "files": tuple(data["files"]),
        "reader": Reader.from_json(data["reader"]),
        "date": datetime.date.fromisoformat(data["date"]),
        "supersedes": tuple(data["supersedes"]),
    }
    if data["kind"] == "role":
        return RoleReading(**base, path=data["path"], role=data["role"])
    if data["kind"] == "declared":
        return DeclaredReading(**base, scope=data["scope"], expression=data["expression"])
    return NoteReading(**base)


def covers(location: str, path: str) -> bool:
    """Return whether a location, a path or '.' for the whole snapshot, covers a path."""
    return location == "." or path == location or path.startswith(location + "/")


def active(readings: Sequence[Reading]) -> list[tuple[int, Reading]]:
    """Return the readings no other reading supersedes, each with its position in the evidence."""
    superseded = {old for reading in readings for old in reading.supersedes}
    return [(i, r) for i, r in enumerate(readings) if r.id not in superseded]


def role_reading(readings: Sequence[Reading], path: str) -> RoleReading | None:
    """Return the active role reading that gives a path its role: the one of the most specific covering location,
    then the newest, then the last recorded."""
    covering: list[tuple[int, RoleReading]] = [
        (i, r) for i, r in active(readings) if isinstance(r, RoleReading) and covers(r.path, path)
    ]
    if not covering:
        return None
    return max(covering, key=lambda entry: (len(entry[1].path), entry[1].date, entry[0]))[1]


@dataclass(frozen=True)
class Evidence:
    """The license evidence of one snapshot."""

    snapshot: Snapshot
    producer: Provider
    providers: tuple[Provider, ...]
    files: tuple[File, ...]
    findings: tuple[Finding, ...]
    readings: tuple[Reading, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form, with files, findings, and providers sorted and readings in recorded order."""
        return {
            "schema_version": SCHEMA_VERSION,
            "snapshot": self.snapshot.to_json(),
            "producer": self.producer.producer_json(),
            "providers": [p.to_json() for p in sorted(self.providers, key=lambda p: p.name)],
            "files": [f.to_json() for f in sorted(self.files, key=lambda f: f.path)],
            "findings": [f.to_json() for f in sorted(self.findings, key=lambda f: (f.path, f.provider.name))],
            "readings": [r.to_json() for r in self.readings],
        }

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Evidence":
        """Build from a schema-valid JSON form."""
        return cls(
            snapshot=Snapshot.from_json(data["snapshot"]),
            producer=Provider.from_json(data["producer"]),
            providers=tuple(Provider.from_json(p) for p in data["providers"]),
            files=tuple(File.from_json(f) for f in data["files"]),
            findings=tuple(Finding.from_json(f) for f in data["findings"]),
            readings=tuple(reading_from_json(r) for r in data["readings"]),
        )

    def sha256(self) -> str:
        """Return the SHA-256 digest of the evidence in canonical form."""
        return canonical.sha256(self.to_json())

    def write(self, path: Path) -> None:
        """Write the evidence to a file in canonical form."""
        canonical.write(path, self.to_json())


def consistency_problems(data: Mapping[str, Any]) -> list[str]:
    """Return the problems of a schema-valid evidence document that its schema cannot express."""
    found: list[str] = []
    paths: dict[str, Mapping[str, Any]] = {}
    for index, file in enumerate(data["files"]):
        if file["path"] in paths:
            found.append(f"/files/{index}: a second file with the path {file['path']!r}")
        paths[file["path"]] = file
    providers: dict[str, Mapping[str, Any]] = {}
    for index, provider in enumerate(data["providers"]):
        if provider["name"] in providers:
            found.append(f"/providers/{index}: a second entry for {provider['name']!r}")
        providers[provider["name"]] = provider
    tools = {(p["name"], p["version"]) for p in data["providers"]}
    failed: set[tuple[str, str]] = set()
    for index, file in enumerate(data["files"]):
        for position, error in enumerate(file.get("errors", [])):
            failed.add((file["path"], error["provider"]["name"]))
            found.extend(_provider_problems(f"/files/{index}/errors/{position}", error["provider"], tools))
    answered: set[tuple[str, str]] = set()
    for index, finding in enumerate(data["findings"]):
        where = f"/findings/{index}"
        key = (finding["path"], finding["provider"]["name"])
        found.extend(_provider_problems(where, finding["provider"], tools))
        if finding["path"] not in paths:
            found.append(f"{where}: the path {finding['path']!r} is not the path of a file")
        if key in answered:
            found.append(f"{where}: a second finding of {key[1]!r} for {key[0]!r}")
        if key in failed:
            found.append(f"{where}: {key[1]!r} has both a finding of {key[0]!r} and an error of that file")
        answered.add(key)
        provider = providers.get(finding["provider"]["name"])
        rules: set[str] = set()
        if provider is not None:
            rules = {r["id"] for r in provider["config"]["content"]["rules_of_evidence"]}
        for position, detection in enumerate(finding["detections"]):
            found.extend(_detection_problems(f"{where}/detections/{position}", detection, rules, paths))
    found.extend(_record_problems(data))
    found.extend(_file_problems(data, paths))
    found.extend(_reading_problems(data))
    return found


def _provider_problems(where: str, provider: Mapping[str, Any], tools: set[tuple[str, str]]) -> list[str]:
    if (provider["name"], provider["version"]) in tools:
        return []
    return [f"{where}: the provider {provider['name']!r} at version {provider['version']!r} is not in providers"]


def _detection_problems(
    where: str, detection: Mapping[str, Any], rules: set[str], paths: Mapping[str, Any]
) -> list[str]:
    """Return the problems of a detection: an expression outside the grammar or with a reserved name, a rule of
    evidence that its provider's config lacks, a contested verdict missing without a rule, and its matches' problems."""
    found = _expression_problems(where, detection["expression"], reserved=True)
    rule = detection.get("rule_of_evidence")
    if rule is None and detection["verdict"] != "contested":
        found.append(f"{where}: has no rule of evidence, so its verdict must be 'contested'")
    if rule is not None and rule not in rules:
        found.append(f"{where}/rule_of_evidence: {rule!r} is not the id of a rule of its provider's config")
    for number, match in enumerate(detection["matches"]):
        at = f"{where}/matches/{number}"
        found.extend(_expression_problems(at, match["expression"], reserved=True))
        if match["from_file"] not in paths:
            found.append(f"{at}/from_file: {match['from_file']!r} is not the path of a file")
        if "start_line" in match and match["end_line"] < match["start_line"]:
            found.append(f"{at}: end_line is before start_line")
    return found


def _record_problems(data: Mapping[str, Any]) -> list[str]:
    """Return the problems of the config records: a digest that is not that of the content, and an invalid config."""
    records: list[tuple[str, configs.ScanConfigName, Mapping[str, Any]]] = [
        ("/producer/config", "core", data["producer"]["config"])
    ]
    records.extend(
        (f"/providers/{i}/config", _PROVIDER_CONFIGS[p["name"]], p["config"]) for i, p in enumerate(data["providers"])
    )
    found: list[str] = []
    for where, name, record in records:
        digest = canonical.sha256(record["content"])
        if record["sha256"] != digest:
            found.append(f"{where}/sha256: is not the digest of the content, which is {digest}")
        found.extend(f"{where}/content{p}" for p in configs.content_problems(name, record["content"]))
    for index, provider in enumerate(data["providers"]):
        where = f"/providers/{index}"
        unknown: list[str] = provider["unknown"]
        if unknown != sorted(unknown):
            found.append(f"{where}/unknown: is not in code-point order")
        found.extend(f"{where}/unknown: {name!r} is a reserved name" for name in unknown if _reserved(name))
        if "declared_expression" in provider:
            found.extend(_expression_problems(f"{where}/declared_expression", provider["declared_expression"], True))
    return found


def _file_problems(data: Mapping[str, Any], paths: Mapping[str, Any]) -> list[str]:
    """Return the problems of the files: a pattern that the core config's list for the file's kind lacks, and a
    referring file that is not another file."""
    core = data["producer"]["config"]["content"]
    found: list[str] = []
    for index, file in enumerate(data["files"]):
        if "pattern" in file and file["pattern"] not in core[_PATTERN_LISTS[file["kind"]]]:
            found.append(
                f"/files/{index}/pattern: {file['pattern']!r} is not an element of the core config's "
                f"{_PATTERN_LISTS[file['kind']]}"
            )
        for position, path in enumerate(file.get("referenced_by", [])):
            if path == file["path"] or path not in paths:
                found.append(f"/files/{index}/referenced_by/{position}: {path!r} is not the path of another file")
    return found


def _reading_problems(data: Mapping[str, Any]) -> list[str]:
    """Return the problems of the readings: a reused id, a superseded id that is not of an earlier reading with a date
    no later, and an invalid expression."""
    found: list[str] = []
    earlier: dict[str, str] = {}
    for index, reading in enumerate(data["readings"]):
        where = f"/readings/{index}"
        if reading["id"] in earlier:
            found.append(f"{where}: a second reading with the id {reading['id']!r}")
        for old in reading["supersedes"]:
            if old not in earlier:
                found.append(f"{where}: supersedes {old!r}, which is not an earlier reading")
            elif earlier[old] > reading["date"]:
                found.append(f"{where}: supersedes {old!r}, which has a later date")
        if reading["kind"] == "declared":
            found.extend(_expression_problems(where, reading["expression"], reserved=False))
            found.extend(
                f"{where}: {name!r} names no text digest"
                for name in identifiers(reading["expression"])
                if name.startswith("LicenseRef-sha256-") and not _TEXT_NAME.fullmatch(name)
            )
        earlier[reading["id"]] = reading["date"]
    return found



def _reserved(name: str) -> bool:
    return name.lower().startswith(RESERVED_PREFIX)


def _expression_problems(where: str, expression: str, reserved: bool) -> list[str]:
    """Return why an expression is outside the grammar, or, when reserved names are forbidden, names one."""
    try:
        spdx.licenses(expression)
    except spdx.ExpressionSyntaxError as error:
        return [f"{where}: {error}"]
    if reserved:
        return [f"{where}: {name!r} is a reserved name" for name in identifiers(expression) if _reserved(name)]
    return []


def read(path: Path) -> Evidence:
    """Read an evidence file, checking it against its schema and for consistency."""
    data = schema.read(path, "license-evidence")
    found = consistency_problems(data)
    if found:
        raise schema.DocumentError(str(path), found)
    return Evidence.from_json(data)
