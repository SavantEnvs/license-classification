"""Listing what in license evidence needs a reader, and recording readings."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, cast

from license_classification import determination as dt
from license_classification import determine as dm
from license_classification import evidence as ev
from license_classification import ruleset as rs
from license_classification import schema, spdx
from license_classification.sourcedata import SourceIndex

READING_FOR: Mapping[dt.OpenItemKind, str] = {
    "role": "role",
    "detection": "declared",
    "file": "declared",
    "text": "declared",
}
OWNER_NOTE = (
    "  These ask how to classify a license that no authoritative source classifies. The ruleset's owner settles them "
    "with entries under defaults in the ruleset. A reader can also settle one by a declared reading that reads the "
    "files it was found in differently."
)
NO_LICENSE_NOTE = (
    "  The project declares no license in its declaring files. A declared reading settles this when it applies to a "
    "counted file and gives it a license, and a role reading when it gives a declaring file that has a license a role "
    "that counts. Either needs a declaring file with something to restate; when none has, a new scan settles it."
)


@dataclass(frozen=True)
class ProviderAnswer:
    """What one provider answered about a declaring file: its detections, or None when it could not read the file."""

    provider: str
    detections: tuple[ev.Detection, ...] | None

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        if self.detections is None:
            return {"provider": self.provider, "error": True}
        return {
            "provider": self.provider,
            "detections": [
                {"expression": d.expression, "verdict": d.verdict, "rule_of_evidence": d.rule_of_evidence}
                for d in self.detections
            ],
        }

    def render(self) -> str:
        """Return the provider's line of the text form."""
        if self.detections is None:
            return f"    {self.provider}: could not read"
        found = [
            f"{d.expression}, {d.verdict} by {d.rule_of_evidence}"
            if d.rule_of_evidence is not None
            else f"{d.expression}, {d.verdict}, no rule applied"
            for d in self.detections
        ]
        return f"    {self.provider}: {'; '.join(found) or 'nothing'}"


@dataclass(frozen=True)
class DeclaringFile:
    """A declaring file, why it declares, its effective role, and what each provider answered about it."""

    file: ev.File
    role: ev.Role
    answers: tuple[ProviderAnswer, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        document: dict[str, Any] = {
            "path": self.file.path,
            "kind": self.file.kind,
            "role": self.role,
            "answers": [a.to_json() for a in self.answers],
        }
        if self.file.pattern is not None:
            document["pattern"] = self.file.pattern
        if self.file.referenced_by:
            document["referenced_by"] = list(self.file.referenced_by)
        return document

    def render(self) -> list[str]:
        """Return the file's lines of the text form."""
        if self.file.pattern is not None:
            why = f"{self.file.kind} '{self.file.pattern}'"
        else:
            why = f"{self.file.kind}, referenced by {', '.join(self.file.referenced_by)}"
        if self.role != "project":
            why += f", role {self.role}"
        return [f"  {self.file.path} ({why})", *(a.render() for a in self.answers)]


@dataclass(frozen=True)
class Unread:
    """A declaring file that no provider the ruleset hears read, with the errors the evidence records for it."""

    path: str
    errors: tuple[ev.FileError, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"path": self.path, "errors": [e.to_json() for e in self.errors]}


@dataclass(frozen=True)
class Contested:
    """A contested detection of a declaring file, with the lines it covers in the file."""

    path: str
    provider: str
    detection: ev.Detection
    lines: tuple[int, int] | None

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {
            "path": self.path,
            "provider": self.provider,
            "expression": self.detection.expression,
            "rule_of_evidence": self.detection.rule_of_evidence,
            "lines": None if self.lines is None else list(self.lines),
        }

    def render(self) -> str:
        """Return the line of the text form."""
        where = "" if self.lines is None else f", lines {self.lines[0]}-{self.lines[1]}"
        rule = self.detection.rule_of_evidence
        by = f"by {rule}" if rule is not None else "with no rule applied"
        return f"  {self.path}{where}: {self.provider}: {self.detection.expression}, contested {by}"


@dataclass(frozen=True)
class UnknownText:
    """A text that matches no published license, and the files it was found in."""

    text_sha256: str
    paths: tuple[str, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"text_sha256": self.text_sha256, "paths": list(self.paths)}


@dataclass(frozen=True)
class ProviderView:
    """What one provider admitted in a file: the expressions it admitted and the unknown texts among them."""

    provider: str
    expressions: tuple[str, ...]
    texts: tuple[str, ...]

    def licenses(self) -> frozenset[str]:
        """Return the licenses and the texts, prefixed with 'text:', that the provider admitted."""
        found = {leaf for e in self.expressions for leaf in spdx.leaves(spdx.parse(e))}
        return frozenset(found | {f"text:{t}" for t in self.texts})

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"provider": self.provider, "expressions": list(self.expressions), "texts": list(self.texts)}


@dataclass(frozen=True)
class Disagreement:
    """A declaring file in which the providers that read it admitted different licenses or texts."""

    path: str
    views: tuple[ProviderView, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"path": self.path, "providers": [v.to_json() for v in self.views]}


@dataclass(frozen=True)
class AppliedReading:
    """A declared reading that applies to a file, with the detected licenses and texts of the file that it replaces
    and does not name."""

    path: str
    reading: ev.DeclaredReading
    replaced: tuple[str, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {
            "path": self.path,
            "reading": self.reading.id,
            "expression": self.reading.expression,
            "replaced": list(self.replaced),
        }

    def render(self) -> str:
        """Return the line of the text form."""
        replaced = ", ".join(self.replaced) or "nothing"
        return f"  {self.path}: reading {self.reading.id}, {self.reading.expression}, replaces {replaced}"


@dataclass(frozen=True)
class ReaderItem:
    """An open item of a determination that a reading can settle, and the kind of reading that would."""

    item: dt.OpenItem
    reading: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {**self.item.to_json(), "reading": self.reading}

    def hint(self) -> str:
        """Return what a reader records to settle the item."""
        if self.item.kind == "role":
            return "a role reading of this file"
        if self.item.kind == "text":
            return (
                "a declared reading naming the license that the text turns out to be, or a default for the text in "
                "the ruleset"
            )
        if self.item.kind == "detection":
            return "a declared reading citing this file that says what its contested statements declare"
        if self.item.kind == "license":
            return "a declared reading of these files that names the license or the text that the identifier stands for"
        return "a declared reading citing this file"


@dataclass(frozen=True)
class Open:
    """The open items of a determination, split by who can settle them."""

    ruleset: dt.RulesetRef
    for_readers: tuple[ReaderItem, ...]
    for_ruleset_owner: tuple[dt.OpenItem, ...]
    no_license: tuple[dt.OpenItem, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {
            "ruleset": self.ruleset.to_json(),
            "for_readers": [i.to_json() for i in self.for_readers],
            "for_ruleset_owner": [i.to_json() for i in self.for_ruleset_owner],
            "no_license": [i.to_json() for i in self.no_license],
        }


@dataclass(frozen=True)
class Review:
    """What in one piece of evidence needs a reader, and which open items of its determination readings can settle."""

    evidence: dt.EvidenceRef
    declaring_files: tuple[DeclaringFile, ...]
    unread_files: tuple[Unread, ...]
    contested: tuple[Contested, ...]
    silent_files: tuple[ev.File, ...]
    unknown_texts: tuple[UnknownText, ...]
    disagreements: tuple[Disagreement, ...]
    applied_readings: tuple[AppliedReading, ...]
    open: Open

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {
            "evidence": self.evidence.to_json(),
            "declaring_files": [d.to_json() for d in self.declaring_files],
            "unread_files": [u.to_json() for u in self.unread_files],
            "contested": [c.to_json() for c in self.contested],
            "silent_files": [{"path": f.path, "text_sha256": f.text_sha256} for f in self.silent_files],
            "unknown_texts": [u.to_json() for u in self.unknown_texts],
            "disagreements": [d.to_json() for d in self.disagreements],
            "applied_readings": [a.to_json() for a in self.applied_readings],
            "determination": self.open.to_json(),
        }

    def render(self) -> str:
        """Return the review as text for a person to read."""
        snapshot = self.evidence.snapshot
        lines = [f"Evidence of {snapshot.repository} at {snapshot.commit}", ""]
        lines.append(f"Files that declare the license: {len(self.declaring_files)}")
        lines.extend(line for d in self.declaring_files for line in d.render())
        lines.append(f"Files no heard provider read: {len(self.unread_files)}")
        for unread in self.unread_files:
            lines.append(f"  {unread.path}")
            lines.extend(f"    {e.provider.name} {e.provider.version}: {e.message}" for e in unread.errors)
        lines.append(f"Contested detections: {len(self.contested)}")
        lines.extend(c.render() for c in self.contested)
        lines.append(f"License files in which nothing was found: {len(self.silent_files)}")
        lines.extend(f"  {f.path}: text {f.text_sha256}" for f in self.silent_files)
        lines.append(f"Texts that match no published license: {len(self.unknown_texts)}")
        lines.extend(f"  {u.text_sha256}: {', '.join(u.paths)}" for u in self.unknown_texts)
        lines.append(f"Files in which the providers found different licenses: {len(self.disagreements)}")
        for disagreement in self.disagreements:
            lines.append(f"  {disagreement.path}")
            for view in disagreement.views:
                found = [*view.expressions, *(f"unknown text {t}" for t in view.texts)]
                lines.append(f"    {view.provider}: {'; '.join(found) or 'nothing'}")
        lines.append(f"Declared readings that apply: {len(self.applied_readings)}")
        lines.extend(a.render() for a in self.applied_readings)
        ruleset = f"{self.open.ruleset.name} {self.open.ruleset.version}"
        lines.append("")
        lines.append(f"Open items under the ruleset {ruleset} that a reading can settle: {len(self.open.for_readers)}")
        for entry in self.open.for_readers:
            lines.append(f"  {entry.item.question}")
            lines.append(f"    read: {', '.join(entry.item.paths)}")
            lines.append(f"    record: {entry.hint()}")
        owner = self.open.for_ruleset_owner
        lines.append(f"Open items for the ruleset's owner: {len(owner)}")
        if owner:
            lines.append(OWNER_NOTE)
        for item in owner:
            lines.append(f"  {item.question}")
            lines.append(f"    found in: {', '.join(item.paths)}")
        none = self.open.no_license
        lines.append(f"Open items of a project that declares no license: {len(none)}")
        if none:
            lines.append(NO_LICENSE_NOTE)
        for item in none:
            lines.append(f"  {item.question}")
            lines.append(f"    counted files: {', '.join(item.paths) or 'none'}")
        return "\n".join(lines) + "\n"


def _order(item: dt.OpenItem) -> tuple[str, str, str, str]:
    return (item.kind, item.subject, item.topic, item.question)


def _split(determination: dt.Determination, index: SourceIndex) -> Open:
    readers: list[ReaderItem] = []
    owner: list[dt.OpenItem] = []
    none: list[dt.OpenItem] = []
    for item in determination.open_items:
        reading = READING_FOR.get(item.kind)
        if (item.kind, item.subject, item.topic) == ("license", dm.NO_LICENSE, dm.TOPIC_LICENSE):
            none.append(item)
        elif item.kind == "license" and any(index.is_unknown(n) for n in item.subject.split(" WITH ")):
            readers.append(ReaderItem(item, "declared"))
        elif reading is None:
            owner.append(item)
        else:
            readers.append(ReaderItem(item, reading))
    return Open(
        ruleset=determination.ruleset,
        for_readers=tuple(sorted(readers, key=lambda r: _order(r.item))),
        for_ruleset_owner=tuple(sorted(owner, key=_order)),
        no_license=tuple(sorted(none, key=_order)),
    )


def _lines(path: str, detection: ev.Detection) -> tuple[int, int] | None:
    """Return the first and last line that a detection covers in its own file, or None when it covers none there."""
    spans = [m.lines for m in detection.matches if m.from_file == path and m.lines is not None]
    if not spans:
        return None
    return min(s[0] for s in spans), max(s[1] for s in spans)


def _names(node: spdx.Node) -> set[str]:
    """Return the licenses of a tree and its texts, each named LicenseRef-sha256- with its digest."""
    return set(spdx.leaves(node)) | {spdx.TEXT_PREFIX + t for t in spdx.texts(node)}


def _applied(
    court: dm.Court, state: dm.FileState, reading: ev.DeclaredReading, providers: Sequence[str]
) -> AppliedReading:
    detections = [d for a in court.answers(state.file, providers).values() if isinstance(a, tuple) for d in a]
    detected = {name for d in detections if d.verdict != "excluded" for name in _names(court.tree(d))}
    named = _names(court.reading_tree(reading.expression))
    return AppliedReading(state.file.path, reading, tuple(sorted(detected - named)))


def _view(court: dm.Court, provider: str, detections: Sequence[ev.Detection]) -> ProviderView:
    admitted = [d for d in detections if d.verdict == "admitted"]
    texts = {t for d in admitted for t in spdx.texts(court.tree(d))}
    return ProviderView(provider, tuple(sorted({d.expression for d in admitted})), tuple(sorted(texts)))


def review(evidence: ev.Evidence, ruleset: rs.Ruleset, index: SourceIndex) -> Review:
    """Return what in the declaring files of the evidence needs a reader, as the providers that a ruleset hears
    answered, and the open items of its determination under the ruleset, split by who can settle them."""
    court = dm.Court(evidence, ruleset)
    states = court.files()
    cited = {path for _, reading in ev.active(evidence.readings) for path in reading.files}
    names = sorted(p.name for p in evidence.providers if p.name in ruleset.providers.order)
    declaring: list[DeclaringFile] = []
    unread: list[Unread] = []
    contested: list[Contested] = []
    silent: list[ev.File] = []
    texts: dict[str, set[str]] = {}
    disagreements: list[Disagreement] = []
    for path, state in states.items():
        file = state.file
        answers = court.answers(file, names)
        given = [ProviderAnswer(p, None if a == "fail" else a) for p, a in answers.items() if a is not None]
        declaring.append(DeclaringFile(file, state.role, tuple(given)))
        if path in cited:
            continue
        if not state.read:
            errors = sorted(
                (e for e in file.errors if e.provider.name in names),
                key=lambda e: (e.provider.name, e.provider.version, e.message),
            )
            unread.append(Unread(path, tuple(errors)))
        if state.silent:
            silent.append(file)
        read = {p: a for p, a in answers.items() if isinstance(a, tuple)}
        for provider, detections in read.items():
            contested.extend(
                Contested(path, provider, d, _lines(path, d)) for d in detections if d.verdict == "contested"
            )
        views = [_view(court, p, a) for p, a in read.items()]
        for view in views:
            for text in view.texts:
                texts.setdefault(text, set()).add(path)
        if len({v.licenses() for v in views}) > 1:
            disagreements.append(Disagreement(path, tuple(views)))
    contested.sort(key=lambda c: (c.path, c.provider, c.detection.expression, c.lines or (0, 0)))
    readings = {r.id: r for r in evidence.readings if isinstance(r, ev.DeclaredReading)}
    applied = [_applied(court, s, readings[s.declared], names) for s in states.values() if s.declared is not None]
    return Review(
        evidence=dt.EvidenceRef(evidence.sha256(), evidence.snapshot),
        declaring_files=tuple(declaring),
        unread_files=tuple(unread),
        contested=tuple(contested),
        silent_files=tuple(silent),
        unknown_texts=tuple(UnknownText(t, tuple(sorted(texts[t]))) for t in sorted(texts)),
        disagreements=tuple(disagreements),
        applied_readings=tuple(applied),
        open=_split(dm.determine(evidence, ruleset, index), index),
    )


def reading_problems(evidence: ev.Evidence, data: Mapping[str, Any]) -> list[str]:
    """Return what makes a reading that is valid in the evidence unfit to add: a cited path that is not a file of the
    evidence, a location that covers no file, and a superseded reading superseded again."""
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


def outcome(evidence: ev.Evidence, ruleset: rs.Ruleset, index: SourceIndex) -> dict[str, Any]:
    """Return what a determination of the evidence concludes: its JSON form without the evidence it cites and without
    the readings that settled each role, with the licenses of every counted file."""
    document = dm.determine(evidence, ruleset, index).to_json()
    del document["evidence"]
    for role in document["roles"].values():
        role["settled_by"] = sorted(role["settled_by"])
    document["files"] = {
        path: sorted(spdx.render(n) for n in state.licenses)
        for path, state in dm.Court(evidence, ruleset).files().items()
        if ruleset.combination.roles[state.role] == "count"
    }
    return document


def worsening(before: Mapping[str, Any], after: Mapping[str, Any], kinds: Sequence[str]) -> list[str]:
    """Return why readings of the given kinds, which together turn one outcome of a determination into another, are
    refused: they make a determined project undetermined, or, unless they are all notes, they change nothing."""
    if before["status"] == "determined" and after["status"] == "undetermined":
        return ["leaves the project undetermined, while without it the project is determined"]
    if any(k != "note" for k in kinds) and before == after:
        return ["changes nothing in the determination"]
    return []


def add_readings(evidence: ev.Evidence, data: Any, source: str, ruleset: rs.Ruleset, index: SourceIndex) -> ev.Evidence:
    """Return the evidence with one reading, or a list of readings in order, appended, raising DocumentError if a
    reading is not valid for the evidence before it or is unfit to add, or if the readings together make a determined
    project undetermined under the ruleset or change nothing in its determination."""
    batch = isinstance(data, list)
    items: list[Any] = list(cast(list[Any], data)) if batch else [data]
    if not items:
        raise schema.DocumentError(source, ["holds no reading"])
    current = evidence
    for position, item in enumerate(items):
        document = current.to_json()
        document["readings"].append(item)
        where = f"/readings/{len(current.readings)}"
        here = f"/{position}" if batch else ""

        def located(problems: Sequence[str]) -> list[str]:
            rests = [p[len(where) :] if p.startswith(where) else f": {p}" for p in problems]
            return [here + r for r in rests] if batch else [r.lstrip(":/ ") for r in rests]

        found = located(schema.problems("license-evidence", document))
        if found:
            raise schema.DocumentError(source, found)
        found = located(ev.consistency_problems(document) + reading_problems(current, item))
        if found:
            raise schema.DocumentError(source, found)
        current = ev.Evidence.from_json(document)
    found = worsening(outcome(evidence, ruleset, index), outcome(current, ruleset, index), [i["kind"] for i in items])
    if found:
        raise schema.DocumentError(source, found)
    return current
