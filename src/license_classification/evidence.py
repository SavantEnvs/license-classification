"""The license evidence of a snapshot: its files, the tools' findings, and readers' readings."""

import datetime
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, TypeAlias, get_args

from license_classification import canonical, patterns, schema, spdx

SCHEMA_VERSION = 1

Role = Literal["project", "vendored", "build", "test", "docs", "example", "optional", "assets", "unclear"]
ROLES: tuple[Role, ...] = get_args(Role)
ReaderKind = Literal["person", "agent"]
Label = Literal["text", "notice", "reference", "tag", "intro", "clue"]
LABELS: tuple[Label, ...] = get_args(Label)
DeclarationBy = Literal["license_files", "declaring_files", "manifests", "reference"]
Score: TypeAlias = int | str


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
    """A program by name and version, as findings and file errors name it."""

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
class ToolRun:
    """A program that ran over the snapshot, with its version, the configuration it ran with, and the license it
    concluded the project declares, if it concludes one."""

    name: str
    version: str
    config: ConfigRecord
    declared_expression: str | None = None

    @property
    def tool(self) -> Tool:
        """Return the program by name and version, as findings and file errors name it."""
        return Tool(self.name, self.version)

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form, without a declared expression when there is none."""
        document: dict[str, Any] = {"name": self.name, "version": self.version, "config": self.config.to_json()}
        if self.declared_expression is not None:
            document["declared_expression"] = self.declared_expression
        return document

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "ToolRun":
        """Build from a schema-valid JSON form."""
        return cls(
            name=data["name"],
            version=data["version"],
            config=ConfigRecord.from_json(data["config"]),
            declared_expression=data.get("declared_expression"),
        )


@dataclass(frozen=True)
class FileError:
    """An error of a tool that could not read a file."""

    tool: Tool
    message: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"tool": self.tool.to_json(), "message": self.message}

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "FileError":
        """Build from a schema-valid JSON form."""
        return cls(tool=Tool.from_json(data["tool"]), message=data["message"])


@dataclass(frozen=True)
class Declaration:
    """Why a file declares the project's license: the member of the core config and the pattern that selected it, or
    the declaring files that name it."""

    by: DeclarationBy
    pattern: str | None = None
    referenced_by: tuple[str, ...] = ()

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        if self.by == "reference":
            return {"by": self.by, "referenced_by": list(self.referenced_by)}
        return {"by": self.by, "pattern": self.pattern}

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Declaration":
        """Build from a schema-valid JSON form."""
        return cls(by=data["by"], pattern=data.get("pattern"), referenced_by=tuple(data.get("referenced_by", ())))


@dataclass(frozen=True)
class File:
    """A declaring or discovered file, the role of the code it covers, why it declares the project's license if it
    does, and the errors of tools that could not read it."""

    path: str
    sha256: str
    role: Role
    role_reason: str
    errors: tuple[FileError, ...] = ()
    declaration: Declaration | None = None

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form, without errors when there are none and without a declaration on a discovered file."""
        document: dict[str, Any] = {
            "path": self.path,
            "sha256": self.sha256,
            "role": self.role,
            "role_reason": self.role_reason,
        }
        if self.declaration is not None:
            document["declaration"] = self.declaration.to_json()
        if self.errors:
            document["errors"] = [e.to_json() for e in self.errors]
        return document

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "File":
        """Build from a schema-valid JSON form."""
        declaration = data.get("declaration")
        return cls(
            path=data["path"],
            sha256=data["sha256"],
            role=data["role"],
            role_reason=data["role_reason"],
            errors=tuple(FileError.from_json(e) for e in data.get("errors", [])),
            declaration=None if declaration is None else Declaration.from_json(declaration),
        )


@dataclass(frozen=True)
class Match:
    """One match of a ScanCode detection: the rule it came from, the labels and the license expression of that rule,
    the lines the match spans, and, in a declaring file, the other regular files of the tree that the rule names."""

    rule: str
    labels: tuple[Label, ...]
    expression: str
    start_line: int
    end_line: int
    names: tuple[str, ...] = ()

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form, without names when the match names no file."""
        document: dict[str, Any] = {
            "rule": self.rule,
            "labels": list(self.labels),
            "expression": self.expression,
            "start_line": self.start_line,
            "end_line": self.end_line,
        }
        if self.names:
            document["names"] = list(self.names)
        return document

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Match":
        """Build from a schema-valid JSON form."""
        return cls(
            rule=data["rule"],
            labels=tuple(data["labels"]),
            expression=data["expression"],
            start_line=data["start_line"],
            end_line=data["end_line"],
            names=tuple(data.get("names", ())),
        )


def _with_matches(document: dict[str, Any], matches: tuple[Match, ...]) -> dict[str, Any]:
    if matches:
        document["matches"] = [m.to_json() for m in matches]
    return document


@dataclass(frozen=True)
class LicenseDetection:
    """Text a tool matched to published licenses, as an SPDX expression, with ScanCode's matches that make it up."""

    expression: str
    scores: Mapping[str, Score]
    matches: tuple[Match, ...] = ()

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form, without matches when there are none."""
        return _with_matches({"kind": "license", "expression": self.expression, "scores": dict(self.scores)}, self.matches)


@dataclass(frozen=True)
class UnknownDetection:
    """Text that looks like a license but matches no published one, named by its hash, with ScanCode's matches that
    make it up."""

    text_sha256: str
    scores: Mapping[str, Score]
    matches: tuple[Match, ...] = ()

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form, without matches when there are none."""
        return _with_matches(
            {"kind": "unknown", "text_sha256": self.text_sha256, "scores": dict(self.scores)}, self.matches
        )


Detection: TypeAlias = LicenseDetection | UnknownDetection


def detection_from_json(data: Mapping[str, Any]) -> Detection:
    """Build a detection from a schema-valid JSON form."""
    matches = tuple(Match.from_json(m) for m in data.get("matches", ()))
    if data["kind"] == "license":
        return LicenseDetection(expression=data["expression"], scores=dict(data["scores"]), matches=matches)
    return UnknownDetection(text_sha256=data["text_sha256"], scores=dict(data["scores"]), matches=matches)


@dataclass(frozen=True)
class Finding:
    """The raw output of one tool for one file."""

    path: str
    tool: Tool
    detections: tuple[Detection, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"path": self.path, "tool": self.tool.to_json(), "detections": [d.to_json() for d in self.detections]}

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Finding":
        """Build from a schema-valid JSON form."""
        return cls(
            path=data["path"],
            tool=Tool.from_json(data["tool"]),
            detections=tuple(detection_from_json(d) for d in data["detections"]),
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
    producer: ToolRun
    tools: tuple[ToolRun, ...]
    deep: bool
    roles_file: ConfigRecord | None
    files: tuple[File, ...]
    findings: tuple[Finding, ...]
    readings: tuple[Reading, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form, with files, findings, and tools sorted and readings in recorded order."""
        document: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "snapshot": self.snapshot.to_json(),
            "producer": self.producer.to_json(),
            "tools": [t.to_json() for t in sorted(self.tools, key=lambda t: t.name)],
            "deep": self.deep,
            "files": [f.to_json() for f in sorted(self.files, key=lambda f: f.path)],
            "findings": [f.to_json() for f in sorted(self.findings, key=lambda f: (f.path, f.tool.name))],
            "readings": [r.to_json() for r in self.readings],
        }
        if self.roles_file is not None:
            document["roles_file"] = self.roles_file.to_json()
        return document

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Evidence":
        """Build from a schema-valid JSON form."""
        roles_file = data.get("roles_file")
        return cls(
            snapshot=Snapshot.from_json(data["snapshot"]),
            producer=ToolRun.from_json(data["producer"]),
            tools=tuple(ToolRun.from_json(t) for t in data["tools"]),
            deep=data["deep"],
            roles_file=None if roles_file is None else ConfigRecord.from_json(roles_file),
            files=tuple(File.from_json(f) for f in data["files"]),
            findings=tuple(Finding.from_json(f) for f in data["findings"]),
            readings=tuple(reading_from_json(r) for r in data["readings"]),
        )

    @property
    def declaring_labels(self) -> frozenset[Label]:
        """Return the rule labels that make a match a declaration in a file declared by the declaring-file list, as
        the producer's core config states them."""
        return frozenset(self.producer.config.content["declaring_labels"])

    def sha256(self) -> str:
        """Return the SHA-256 digest of the evidence in canonical form."""
        return canonical.sha256(self.to_json())

    def write(self, path: Path) -> None:
        """Write the evidence to a file in canonical form."""
        canonical.write(path, self.to_json())


def consistency_problems(data: Mapping[str, Any]) -> list[str]:
    """Return the problems of a schema-valid evidence document that its schema cannot express."""
    found: list[str] = []
    paths: set[str] = set()
    for index, file in enumerate(data["files"]):
        if file["path"] in paths:
            found.append(f"/files/{index}: duplicate path {file['path']!r}")
        paths.add(file["path"])
    tools: set[tuple[str, str]] = set()
    for index, tool in enumerate(data["tools"]):
        if tool["name"] == data["producer"]["name"]:
            found.append(f"/tools/{index}: {tool['name']!r} is the producer of the evidence, not a scanning tool")
        if any(name == tool["name"] for name, _ in tools):
            found.append(f"/tools/{index}: a second entry for {tool['name']!r}")
        tools.add((tool["name"], tool["version"]))
    for index, file in enumerate(data["files"]):
        for position, error in enumerate(file.get("errors", [])):
            if (error["tool"]["name"], error["tool"]["version"]) not in tools:
                found.append(
                    f"/files/{index}/errors/{position}: tool {error['tool']['name']!r} at version "
                    f"{error['tool']['version']!r} is not in tools"
                )
    tools_per_file: set[tuple[str, str]] = set()
    for index, finding in enumerate(data["findings"]):
        key = (finding["path"], finding["tool"]["name"])
        if (finding["tool"]["name"], finding["tool"]["version"]) not in tools:
            found.append(f"/findings/{index}: tool {key[1]!r} at version {finding['tool']['version']!r} is not in tools")
        if finding["path"] not in paths:
            found.append(f"/findings/{index}: path {finding['path']!r} is not in files")
        if key in tools_per_file:
            found.append(f"/findings/{index}: a second finding of {key[1]!r} for {key[0]!r}")
        tools_per_file.add(key)
        for position, detection in enumerate(finding["detections"]):
            where = f"/findings/{index}/detections/{position}"
            if detection["kind"] == "license":
                found.extend(_expression_problems(where, detection["expression"]))
            for number, match in enumerate(detection.get("matches", [])):
                found.extend(_match_problems(f"{where}/matches/{number}", match))
                if finding["path"] in match.get("names", []):
                    found.append(f"{where}/matches/{number}: names the file it is in")
    found.extend(_record_problems(data))
    found.extend(_declaration_problems(data))
    earlier: dict[str, str] = {}
    for index, reading in enumerate(data["readings"]):
        where = f"/readings/{index}"
        if reading["id"] in earlier:
            found.append(f"{where}: duplicate reading id {reading['id']!r}")
        for old in reading["supersedes"]:
            if old not in earlier:
                found.append(f"{where}: supersedes {old!r}, which is not an earlier reading")
            elif earlier[old] > reading["date"]:
                found.append(f"{where}: supersedes {old!r}, which has a later date")
        if reading["kind"] == "declared":
            found.extend(_expression_problems(where, reading["expression"]))
        earlier[reading["id"]] = reading["date"]
    return found


def _match_problems(where: str, match: Mapping[str, Any]) -> list[str]:
    """Return the problems of a match: labels out of ScanCode's order, an expression outside the grammar, lines that
    end before they start, and names out of order."""
    found = _expression_problems(where, match["expression"])
    if match["labels"] != [label for label in LABELS if label in match["labels"]]:
        found.append(f"{where}: labels are not in ScanCode's order")
    if match["end_line"] < match["start_line"]:
        found.append(f"{where}: end_line is before start_line")
    if match.get("names", []) != sorted(match.get("names", [])):
        found.append(f"{where}: names are not in code-point order")
    return found


def _record_problems(data: Mapping[str, Any]) -> list[str]:
    """Return the problems of the config records: a digest that is not that of the content, and an invalid core config
    or roles file."""
    records = [("/producer/config", data["producer"]["config"])]
    if "roles_file" in data:
        records.append(("/roles_file", data["roles_file"]))
    records.extend((f"/tools/{i}/config", tool["config"]) for i, tool in enumerate(data["tools"]))
    found: list[str] = []
    for where, record in records:
        digest = canonical.sha256(record["content"])
        if record["sha256"] != digest:
            found.append(f"{where}/sha256: is not the digest of the content, which is {digest}")
    found.extend(f"/producer/config/content{p}" for p in patterns.core_problems(data["producer"]["config"]["content"]))
    if "roles_file" in data:
        found.extend(f"/roles_file/content{p}" for p in patterns.roles_problems(data["roles_file"]["content"]))
    return found


def _declaration_problems(data: Mapping[str, Any]) -> list[str]:
    """Return the problems of the scan's kind and of the declarations: a roles file without a deep scan or a deep scan
    without one, a file of a scan that is not deep without a declaration, a pattern that the core config lacks, a
    reference by a file that declares nothing, and a declared expression outside the grammar."""
    found: list[str] = []
    if data["deep"] != ("roles_file" in data):
        found.append("/roles_file: is missing, but the scan is deep" if data["deep"] else "/roles_file: is present, but the scan is not deep")
    core = data["producer"]["config"]["content"]
    declaring = {f["path"] for f in data["files"] if "declaration" in f}
    for index, file in enumerate(data["files"]):
        declaration = file.get("declaration")
        if declaration is None:
            if not data["deep"]:
                found.append(f"/files/{index}: has no declaration, but only a deep scan records a discovered file")
            continue
        if declaration["by"] == "reference":
            for position, path in enumerate(declaration["referenced_by"]):
                if path == file["path"] or path not in declaring:
                    found.append(
                        f"/files/{index}/declaration/referenced_by/{position}: {path!r} is not another declaring file"
                    )
        elif declaration["pattern"] not in core[declaration["by"]]:
            found.append(
                f"/files/{index}/declaration/pattern: {declaration['pattern']!r} is not a pattern of the core "
                f"config's {declaration['by']}"
            )
    for index, tool in enumerate(data["tools"]):
        if "declared_expression" in tool:
            found.extend(_expression_problems(f"/tools/{index}/declared_expression", tool["declared_expression"]))
    return found


def _expression_problems(where: str, expression: str) -> list[str]:
    try:
        spdx.licenses(expression)
    except spdx.ExpressionSyntaxError as error:
        return [f"{where}: {error}"]
    return []


def read(path: Path) -> Evidence:
    """Read an evidence file, checking it against its schema and for consistency."""
    data = schema.read(path, "license-evidence")
    found = consistency_problems(data)
    if found:
        raise schema.DocumentError(str(path), found)
    return Evidence.from_json(data)
