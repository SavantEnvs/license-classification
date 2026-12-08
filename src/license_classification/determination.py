"""A determination: the result of applying one ruleset to one license evidence document."""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, TypeAlias

from license_classification import canonical, schema
from license_classification.evidence import ROLES, Role, Snapshot
from license_classification.ruleset import Walk

SCHEMA_VERSION = 1

Status = Literal["determined", "undetermined"]
OpenItemKind = Literal["license", "text", "role", "file"]


@dataclass(frozen=True)
class RulesetRef:
    """The ruleset a determination was computed with."""

    name: str
    version: str
    sha256: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"name": self.name, "version": self.version, "sha256": self.sha256}

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "RulesetRef":
        """Build from a schema-valid JSON form."""
        return cls(name=data["name"], version=data["version"], sha256=data["sha256"])


@dataclass(frozen=True)
class EvidenceRef:
    """The evidence a determination was computed from."""

    sha256: str
    snapshot: Snapshot

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"sha256": self.sha256, "snapshot": self.snapshot.to_json()}

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "EvidenceRef":
        """Build from a schema-valid JSON form."""
        return cls(sha256=data["sha256"], snapshot=Snapshot.from_json(data["snapshot"]))


@dataclass(frozen=True)
class SourceDecision:
    """An answer given by a source: its version, the value it gave, and the mapping entry used."""

    source: str
    version: str
    value: str
    map_key: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {
            "kind": "source",
            "source": self.source,
            "version": self.version,
            "value": self.value,
            "map_key": self.map_key,
        }


@dataclass(frozen=True)
class DefaultDecision:
    """An answer given by a default, with the reference where the ruleset's owner stated it."""

    default: str
    reference: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"kind": "default", "default": self.default, "reference": self.reference}


Decision: TypeAlias = SourceDecision | DefaultDecision


def decision_from_json(data: Mapping[str, Any]) -> Decision:
    """Build a decision from a schema-valid JSON form."""
    if data["kind"] == "source":
        return SourceDecision(source=data["source"], version=data["version"], value=data["value"], map_key=data["map_key"])
    return DefaultDecision(default=data["default"], reference=data["reference"])


@dataclass(frozen=True)
class Dissent:
    """A later source whose answer differs from the decided one; its answer is None when its value is unmapped."""

    source: str
    version: str
    value: str
    answer: str | None

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"source": self.source, "version": self.version, "value": self.value, "answer": self.answer}

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Dissent":
        """Build from a schema-valid JSON form."""
        return cls(source=data["source"], version=data["version"], value=data["value"], answer=data["answer"])


@dataclass(frozen=True)
class Answer:
    """The answer to one question for one subject; answer and decided_by are both None when it is open. For a license
    with an exception, walk names the walk that produced the answer: 'pair' or 'base'."""

    answer: str | None
    decided_by: Decision | None
    dissent: tuple[Dissent, ...]
    walk: Walk | None = None

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form, with dissent in the authority's order."""
        data: dict[str, Any] = {
            "answer": self.answer,
            "decided_by": None if self.decided_by is None else self.decided_by.to_json(),
            "dissent": [d.to_json() for d in self.dissent],
        }
        if self.walk is not None:
            data["walk"] = self.walk
        return data

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Answer":
        """Build from a schema-valid JSON form."""
        decided_by = data["decided_by"]
        return cls(
            answer=data["answer"],
            decided_by=None if decided_by is None else decision_from_json(decided_by),
            dissent=tuple(Dissent.from_json(d) for d in data["dissent"]),
            walk=data.get("walk"),
        )


@dataclass(frozen=True)
class LicenseKey:
    """A license, or a license with an exception, as found in the evidence."""

    license: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"kind": "license", "license": self.license}

    def sort_key(self) -> tuple[str, str]:
        """Return the key that orders subjects in a determination."""
        return ("license", self.license)


@dataclass(frozen=True)
class TextKey:
    """A text that matches no published license, by its SHA-256 digest."""

    text_sha256: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"kind": "text", "text_sha256": self.text_sha256}

    def sort_key(self) -> tuple[str, str]:
        """Return the key that orders subjects in a determination."""
        return ("text", self.text_sha256)


SubjectKey: TypeAlias = LicenseKey | TextKey


def subject_key_from_json(data: Mapping[str, Any]) -> SubjectKey:
    """Build a subject key from a schema-valid JSON form."""
    if data["kind"] == "license":
        return LicenseKey(license=data["license"])
    return TextKey(text_sha256=data["text_sha256"])


@dataclass(frozen=True)
class SubjectResult:
    """The answers and class of one license or unknown text, and the paths it was found in."""

    subject: SubjectKey
    paths: tuple[str, ...]
    answers: Mapping[str, Answer]
    class_: str | None

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form, with paths sorted."""
        return {
            "subject": self.subject.to_json(),
            "paths": sorted(set(self.paths)),
            "answers": {q: a.to_json() for q, a in self.answers.items()},
            "class": self.class_,
        }

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "SubjectResult":
        """Build from a schema-valid JSON form."""
        return cls(
            subject=subject_key_from_json(data["subject"]),
            paths=tuple(data["paths"]),
            answers={q: Answer.from_json(a) for q, a in data["answers"].items()},
            class_=data["class"],
        )


@dataclass(frozen=True)
class ScanRole:
    """A role as the scan inferred it, with the scan's reason."""

    reason: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"kind": "scan", "reason": self.reason}


@dataclass(frozen=True)
class ReadingRole:
    """A role stated by a role reading."""

    reading: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"kind": "reading", "reading": self.reading}


@dataclass(frozen=True)
class DefaultRole:
    """A role given by a ruleset default, with the reference where the ruleset's owner stated it."""

    default: str
    reference: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"kind": "default", "default": self.default, "reference": self.reference}


RoleSettlement: TypeAlias = ScanRole | ReadingRole | DefaultRole


def role_settlement_from_json(data: Mapping[str, Any]) -> RoleSettlement:
    """Build a role settlement from a schema-valid JSON form."""
    if data["kind"] == "scan":
        return ScanRole(reason=data["reason"])
    if data["kind"] == "reading":
        return ReadingRole(reading=data["reading"])
    return DefaultRole(default=data["default"], reference=data["reference"])


@dataclass(frozen=True)
class RoleResult:
    """Whether a role counted toward the concluded license, and the paths that have it, each with where its role came
    from."""

    counted: bool
    settled_by: Mapping[str, RoleSettlement]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {
            "counted": self.counted,
            "settled_by": {p: s.to_json() for p, s in self.settled_by.items()},
        }

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "RoleResult":
        """Build from a schema-valid JSON form."""
        return cls(
            counted=data["counted"],
            settled_by={p: role_settlement_from_json(s) for p, s in data["settled_by"].items()},
        )


@dataclass(frozen=True)
class OpenItem:
    """Something the evidence and the ruleset leave open, phrased as a question that a reading or a default can
    answer."""

    kind: OpenItemKind
    subject: str
    topic: str
    paths: tuple[str, ...]
    question: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form, with paths sorted."""
        return {
            "kind": self.kind,
            "subject": self.subject,
            "topic": self.topic,
            "paths": sorted(set(self.paths)),
            "question": self.question,
        }

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "OpenItem":
        """Build from a schema-valid JSON form."""
        return cls(
            kind=data["kind"],
            subject=data["subject"],
            topic=data["topic"],
            paths=tuple(data["paths"]),
            question=data["question"],
        )


@dataclass(frozen=True)
class Determination:
    """The result of applying one ruleset to one license evidence document."""

    ruleset: RulesetRef
    evidence: EvidenceRef
    licenses: tuple[SubjectResult, ...]
    roles: Mapping[Role, RoleResult]
    concluded_class: str | None
    concluded_expression: str | None
    status: Status
    open_items: tuple[OpenItem, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form, with every unordered collection sorted so equal determinations serialize equally."""
        return {
            "schema_version": SCHEMA_VERSION,
            "ruleset": self.ruleset.to_json(),
            "evidence": self.evidence.to_json(),
            "licenses": [r.to_json() for r in sorted(self.licenses, key=lambda r: r.subject.sort_key())],
            "roles": {role: self.roles[role].to_json() for role in ROLES},
            "concluded": {"class": self.concluded_class, "expression": self.concluded_expression},
            "status": self.status,
            "open_items": [
                i.to_json() for i in sorted(self.open_items, key=lambda i: (i.kind, i.subject, i.topic, i.question))
            ],
        }

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Determination":
        """Build from a schema-valid JSON form."""
        return cls(
            ruleset=RulesetRef.from_json(data["ruleset"]),
            evidence=EvidenceRef.from_json(data["evidence"]),
            licenses=tuple(SubjectResult.from_json(r) for r in data["licenses"]),
            roles={role: RoleResult.from_json(data["roles"][role]) for role in ROLES},
            concluded_class=data["concluded"]["class"],
            concluded_expression=data["concluded"]["expression"],
            status=data["status"],
            open_items=tuple(OpenItem.from_json(i) for i in data["open_items"]),
        )

    def write(self, path: Path) -> None:
        """Write the determination to a file in canonical form."""
        canonical.write(path, self.to_json())


def read(path: Path) -> Determination:
    """Read a determination file, checking it against its schema."""
    return Determination.from_json(schema.read(path, "determination"))
