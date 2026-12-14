"""Carrying the readings of earlier evidence of a project to the evidence of another snapshot."""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, TypeAlias

from license_classification import determination as dt
from license_classification import evidence as ev
from license_classification import review, schema
from license_classification import ruleset as rs
from license_classification.sourcedata import SourceIndex

Condition: TypeAlias = Literal["unrecorded", "missing", "changed"]

CONDITIONS: Mapping[Condition, str] = {
    "unrecorded": "is not a declaring file of the stored evidence",
    "missing": "is not a declaring file of the evidence",
    "changed": "has neither the text nor the detections that it has in the stored evidence",
}

_POSITION = re.compile(r"^/(\d+)")


@dataclass(frozen=True)
class Stale:
    """A cited path that does not say the same in the evidence as in the stored evidence, with the reading that cites
    it and the condition that fails."""

    reading: str
    path: str
    condition: Condition

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"reading": self.reading, "path": self.path, "condition": self.condition}

    def render(self, owner: str) -> str:
        """Return the text form, naming the citing reading when it is not the reading reported."""
        cited = "" if self.reading == owner else f", cited by {self.reading}, which it supersedes,"
        return f"{self.path}{cited} {CONDITIONS[self.condition]}"


@dataclass(frozen=True)
class Outcome:
    """Whether a reading of the stored evidence is carried: an active reading with the cited paths that keep it from
    carrying, or a superseded reading with the active reading it goes with."""

    id: str
    carried: bool
    superseded_by: str | None
    stale: tuple[Stale, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        document: dict[str, Any] = {"id": self.id, "carried": self.carried}
        if self.superseded_by is not None:
            document["superseded_by"] = self.superseded_by
        else:
            document["stale"] = [s.to_json() for s in self.stale]
        return document

    def render(self) -> str:
        """Return the line of the text form."""
        if self.superseded_by is not None:
            verb = "carried" if self.carried else "not carried"
            return f"  {self.id}: {verb} with {self.superseded_by}, which supersedes it"
        if self.carried:
            return f"  {self.id}: carried"
        return f"  {self.id}: not carried: {'; '.join(s.render(self.id) for s in self.stale)}"


@dataclass(frozen=True)
class Carry:
    """Which readings of the stored evidence carry to the evidence of another snapshot, and the readings to append."""

    record: dt.EvidenceRef
    outcomes: tuple[Outcome, ...]
    readings: tuple[ev.Reading, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"record": self.record.to_json(), "readings": [o.to_json() for o in self.outcomes]}

    def render(self) -> str:
        """Return the text form."""
        lines = [f"Readings carried from the stored evidence: {len(self.readings)} of {len(self.outcomes)}"]
        lines.extend(o.render() for o in self.outcomes)
        return "\n".join(lines) + "\n"


def _contents(evidence: ev.Evidence) -> dict[str, tuple[str, frozenset[str]]]:
    """Return the text digest of every declaring file and the set of text digests of its detections, of every
    provider and every verdict."""
    digests: dict[str, set[str]] = {f.path: set() for f in evidence.files}
    for finding in evidence.findings:
        digests[finding.path].update(d.text_sha256 for d in finding.detections)
    return {f.path: (f.text_sha256, frozenset(digests[f.path])) for f in evidence.files}


Contents: TypeAlias = Mapping[str, tuple[str, frozenset[str]]]


def _condition(path: str, before: Contents, after: Contents) -> Condition | None:
    """Return the condition under which a cited path does not say the same after as before, or None when it does."""
    if path not in before:
        return "unrecorded"
    if path not in after:
        return "missing"
    (text, detections), (new_text, new_detections) = before[path], after[path]
    if text == new_text or (detections and detections == new_detections):
        return None
    return "changed"


def _closure(reading: ev.Reading, readings: Sequence[ev.Reading]) -> list[ev.Reading]:
    """Return a reading followed by every reading that it supersedes, directly or through others, in recorded
    order."""
    by_id = {r.id: r for r in readings}
    found: set[str] = set()
    pending = list(reading.supersedes)
    while pending:
        old = pending.pop()
        if old not in found:
            found.add(old)
            pending.extend(by_id[old].supersedes)
    return [reading, *(r for r in readings if r.id in found)]


def carry(record: ev.Evidence, evidence: ev.Evidence) -> Carry:
    """Return which readings of the stored evidence carry to the evidence: those whose cited files, and those of every
    reading they supersede, are declaring files at the same paths with the same text or the same detections."""
    before, after = _contents(record), _contents(evidence)
    active = [r for _, r in ev.active(record.readings)]
    closures = {a.id: _closure(a, record.readings) for a in active}
    stale = {
        a.id: tuple(
            Stale(r.id, path, condition)
            for r in closures[a.id]
            for path in r.files
            if (condition := _condition(path, before, after)) is not None
        )
        for a in active
    }
    carried = {r.id for a in active if not stale[a.id] for r in closures[a.id]}
    outcomes: list[Outcome] = []
    for reading in record.readings:
        if reading.id in stale:
            outcomes.append(Outcome(reading.id, not stale[reading.id], None, stale[reading.id]))
            continue
        owners = [a.id for a in active if any(r.id == reading.id for r in closures[a.id])]
        owner = next((a for a in owners if not stale[a]), owners[0])
        outcomes.append(Outcome(reading.id, reading.id in carried, owner, ()))
    return Carry(
        record=dt.EvidenceRef(record.sha256(), record.snapshot),
        outcomes=tuple(outcomes),
        readings=tuple(r for r in record.readings if r.id in carried),
    )


def add_carried(
    evidence: ev.Evidence, carried: Carry, source: str, ruleset: rs.Ruleset, index: SourceIndex
) -> ev.Evidence:
    """Return the evidence with the carried readings appended as one list, raising DocumentError, with each problem
    named by the reading it is about, when review --add-reading would refuse that list."""
    ids: Sequence[str] = [r.id for r in carried.readings]
    try:
        return review.add_readings(evidence, [r.to_json() for r in carried.readings], source, ruleset, index)
    except schema.DocumentError as error:
        problems = [_POSITION.sub(lambda m: f"reading {ids[int(m.group(1))]}", p) for p in error.problems]
        raise schema.DocumentError(source, problems) from None
