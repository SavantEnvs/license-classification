"""Listing what in license evidence needs a reader, and recording readings."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from license_classification import determination as dt
from license_classification import determine
from license_classification import evidence as ev
from license_classification import schema, spdx

READING_FOR: Mapping[dt.OpenItemKind, str] = {"role": "role", "file": "declared", "text": "declared"}


@dataclass(frozen=True)
class UnclearRole:
    """A file whose role the scan left unclear and no reading settles, with the scan's reason."""

    path: str
    reason: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"path": self.path, "reason": self.reason}


@dataclass(frozen=True)
class Unread:
    """A file one or more tools could not read."""

    path: str
    errors: tuple[ev.FileError, ...]

    def sorted_errors(self) -> list[ev.FileError]:
        """Return the errors sorted by tool and message."""
        return sorted(self.errors, key=lambda e: (e.tool.name, e.tool.version, e.message))

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form, with errors sorted by tool."""
        return {"path": self.path, "errors": [e.to_json() for e in self.sorted_errors()]}


@dataclass(frozen=True)
class UnknownText:
    """A text that matches no published license, and the files it was found in."""

    text_sha256: str
    paths: tuple[str, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"text_sha256": self.text_sha256, "paths": list(self.paths)}


@dataclass(frozen=True)
class ToolView:
    """What one tool found in a file: the expressions it detected and the unknown texts, each sorted."""

    tool: ev.Tool
    expressions: tuple[str, ...]
    texts: tuple[str, ...]

    def licenses(self) -> frozenset[str]:
        """Return the licenses the tool found, together with the unknown texts by digest."""
        found = {leaf for expression in self.expressions for leaf in spdx.leaves(spdx.parse(expression))}
        return frozenset(found | {f"text:{t}" for t in self.texts})

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"tool": self.tool.to_json(), "expressions": list(self.expressions), "texts": list(self.texts)}


@dataclass(frozen=True)
class Disagreement:
    """A file in which the tools found different licenses."""

    path: str
    views: tuple[ToolView, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"path": self.path, "tools": [v.to_json() for v in self.views]}


@dataclass(frozen=True)
class UnappliedReading:
    """A declared reading tried for a file it cites that does not apply, because it omits licenses a tool detected."""

    reading: str
    path: str
    omitted: tuple[str, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"reading": self.reading, "path": self.path, "omitted": list(self.omitted)}


@dataclass(frozen=True)
class ReaderItem:
    """An open item of a determination that a reading can settle, and the kind of reading that would."""

    item: dt.OpenItem
    reading: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {**self.item.to_json(), "reading": self.reading}


@dataclass(frozen=True)
class Open:
    """The open items of a determination, split by who can settle them."""

    ruleset: dt.RulesetRef
    for_readers: tuple[ReaderItem, ...]
    for_ruleset_owner: tuple[dt.OpenItem, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {
            "ruleset": self.ruleset.to_json(),
            "for_readers": [i.to_json() for i in self.for_readers],
            "for_ruleset_owner": [i.to_json() for i in self.for_ruleset_owner],
        }


@dataclass(frozen=True)
class Review:
    """What in one piece of evidence needs a reader, and, under a ruleset, which open items readings can settle."""

    evidence: dt.EvidenceRef
    unclear_roles: tuple[UnclearRole, ...]
    unread_files: tuple[Unread, ...]
    unknown_texts: tuple[UnknownText, ...]
    disagreements: tuple[Disagreement, ...]
    unapplied_readings: tuple[UnappliedReading, ...]
    open: Open | None

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {
            "evidence": self.evidence.to_json(),
            "unclear_roles": [u.to_json() for u in self.unclear_roles],
            "unread_files": [u.to_json() for u in self.unread_files],
            "unknown_texts": [u.to_json() for u in self.unknown_texts],
            "disagreements": [d.to_json() for d in self.disagreements],
            "unapplied_readings": [u.to_json() for u in self.unapplied_readings],
            "determination": None if self.open is None else self.open.to_json(),
        }

    def render(self) -> str:
        """Return the review as text for a person to read."""
        snapshot = self.evidence.snapshot
        lines = [f"Evidence of {snapshot.repository} at {snapshot.commit}", ""]
        lines.append(f"Paths whose role the scan left unclear: {len(self.unclear_roles)}")
        lines.extend(f"  {u.path}: {u.reason}" for u in self.unclear_roles)
        lines.append(f"Files a tool could not read: {len(self.unread_files)}")
        for unread in self.unread_files:
            lines.append(f"  {unread.path}")
            lines.extend(f"    {e.tool.name} {e.tool.version}: {e.message}" for e in unread.sorted_errors())
        lines.append(f"Texts that match no published license: {len(self.unknown_texts)}")
        lines.extend(f"  {u.text_sha256}: {', '.join(u.paths)}" for u in self.unknown_texts)
        lines.append(f"Files in which the tools found different licenses: {len(self.disagreements)}")
        for disagreement in self.disagreements:
            lines.append(f"  {disagreement.path}")
            for view in disagreement.views:
                found = [*view.expressions, *(f"unknown text {t}" for t in view.texts)]
                lines.append(f"    {view.tool.name} {view.tool.version}: {'; '.join(found) or 'nothing'}")
        lines.append(f"Declared readings that do not apply: {len(self.unapplied_readings)}")
        for unapplied in self.unapplied_readings:
            lines.append(
                f"  reading {unapplied.reading} on {unapplied.path} omits {', '.join(unapplied.omitted)}, "
                "which a tool detected there"
            )
        if self.open is not None:
            ruleset = f"{self.open.ruleset.name} {self.open.ruleset.version}"
            lines.append("")
            lines.append(
                f"Open items under the ruleset {ruleset} that a reading can settle: {len(self.open.for_readers)}"
            )
            for entry in self.open.for_readers:
                lines.append(f"  {entry.item.question}")
                lines.append(f"    read: {', '.join(entry.item.paths)}")
                hint = f"a {entry.reading} reading citing what the files say"
                if entry.reading == "declared":
                    hint = (
                        "a declared reading citing each of these files, whose expression names every license "
                        "found in them"
                    )
                if entry.item.kind == "text":
                    hint += ", or a default for the text in the ruleset"
                lines.append(f"    record: {hint}")
            owner = self.open.for_ruleset_owner
            lines.append(f"Open items only the ruleset's owner can settle: {len(owner)}")
            if owner:
                lines.append(
                    "  A reading cannot settle these: they ask how to classify a license that no authority of the "
                    "ruleset classifies, or what applies where no license was found. The ruleset's owner answers "
                    "them with entries under defaults in the ruleset."
                )
            for item in owner:
                lines.append(f"  {item.question}")
                lines.append(f"    found in: {', '.join(item.paths) or 'no file'}")
        return "\n".join(lines) + "\n"


def _cited(evidence: ev.Evidence) -> set[str]:
    return {path for _, reading in ev.active(evidence.readings) for path in reading.files}


def _views(evidence: ev.Evidence) -> dict[str, list[ToolView]]:
    views: dict[str, list[ToolView]] = {}
    for finding in evidence.findings:
        expressions = {d.expression for d in finding.detections if isinstance(d, ev.LicenseDetection)}
        texts = {d.text_sha256 for d in finding.detections if isinstance(d, ev.UnknownDetection)}
        view = ToolView(finding.tool, tuple(sorted(expressions)), tuple(sorted(texts)))
        views.setdefault(finding.path, []).append(view)
    return views


def _order(item: dt.OpenItem) -> tuple[str, str, str, str]:
    return (item.kind, item.subject, item.topic, item.question)


def _split(determination: dt.Determination) -> Open:
    readers: list[ReaderItem] = []
    owner: list[dt.OpenItem] = []
    for item in determination.open_items:
        reading = READING_FOR.get(item.kind)
        if reading is None:
            owner.append(item)
        else:
            readers.append(ReaderItem(item, reading))
    return Open(
        ruleset=determination.ruleset,
        for_readers=tuple(sorted(readers, key=lambda r: _order(r.item))),
        for_ruleset_owner=tuple(sorted(owner, key=_order)),
    )


def review(evidence: ev.Evidence, determination: dt.Determination | None = None) -> Review:
    """Return what in the evidence needs a reader, and, given its determination under a ruleset, the open items a
    reading can settle apart from those only the ruleset's owner can."""
    cited = _cited(evidence)
    unclear: list[UnclearRole] = []
    unread: list[Unread] = []
    for file in sorted(evidence.files, key=lambda f: f.path):
        reading = ev.role_reading(evidence.readings, file.path)
        if (file.role if reading is None else reading.role) == "unclear":
            reason = file.role_reason if reading is None else f"reading {reading.id} states the role is unclear"
            unclear.append(UnclearRole(file.path, reason))
        if file.errors and file.path not in cited:
            unread.append(Unread(file.path, file.errors))

    views = _views(evidence)
    texts: dict[str, set[str]] = {}
    disagreements: list[Disagreement] = []
    for path in sorted(views):
        if path in cited:
            continue
        found = sorted(views[path], key=lambda v: (v.tool.name, v.tool.version))
        for view in found:
            for text in view.texts:
                texts.setdefault(text, set()).add(path)
        if len({v.licenses() for v in found}) > 1:
            disagreements.append(Disagreement(path, tuple(found)))

    unapplied = [
        UnappliedReading(c.not_applied.reading, path, c.not_applied.omitted)
        for path, c in sorted(determine.file_contents(evidence).items())
        if c.not_applied is not None
    ]

    return Review(
        evidence=dt.EvidenceRef(evidence.sha256(), evidence.snapshot),
        unclear_roles=tuple(unclear),
        unread_files=tuple(unread),
        unknown_texts=tuple(UnknownText(t, tuple(sorted(texts[t]))) for t in sorted(texts)),
        disagreements=tuple(disagreements),
        unapplied_readings=tuple(unapplied),
        open=None if determination is None else _split(determination),
    )


def _reading_problems(evidence: ev.Evidence, data: Mapping[str, Any]) -> list[str]:
    """Return what makes a schema-valid reading unfit to add that the evidence's own checks do not catch."""
    found: list[str] = []
    paths = {f.path for f in evidence.files}
    for path in data["files"]:
        if path not in paths:
            found.append(f"cites {path!r}, which is not a file of the evidence")
    location: str | None = data.get("path", data.get("scope"))
    if location is not None and not any(ev.covers(location, p) for p in paths):
        found.append(f"{location!r} covers no file of the evidence")
    active = {r.id for _, r in ev.active(evidence.readings)}
    for old in data["supersedes"]:
        if old not in active and any(r.id == old for r in evidence.readings):
            found.append(f"supersedes {old!r}, which another reading already supersedes")
    return found


def add_reading(evidence: ev.Evidence, data: Any, source: str) -> ev.Evidence:
    """Return the evidence with a reading appended, raising DocumentError if the reading is not valid for it."""
    document = evidence.to_json()
    document["readings"].append(data)
    where = f"/readings/{len(evidence.readings)}"

    def relative(problems: Sequence[str]) -> list[str]:
        return [p[len(where) :].lstrip(":/ ") if p.startswith(where) else p for p in problems]

    found = relative(schema.problems("license-evidence", document))
    if found:
        raise schema.DocumentError(source, found)
    found = relative(ev.consistency_problems(document)) + _reading_problems(evidence, data)
    if found:
        raise schema.DocumentError(source, found)
    return ev.Evidence.from_json(document)
