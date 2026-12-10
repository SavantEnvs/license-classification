"""Listing what in license evidence needs a reader, and recording readings."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from license_classification import determination as dt
from license_classification import determine
from license_classification import evidence as ev
from license_classification import schema, spdx

READING_FOR: Mapping[dt.OpenItemKind, str] = {"role": "role", "file": "declared", "text": "declared"}
OWNER_NOTE = (
    "  A reading cannot settle these: they ask how to classify a license that no authoritative source classifies. "
    "The ruleset's owner answers them with entries under defaults in the ruleset."
)
NEW_SCAN_NOTE = (
    "  The project declares no license in its declaring files. A reading can settle this only when a declaring file is "
    "unread or has a detection that counts. Otherwise a new scan settles it: of a snapshot that declares a license, or "
    "under a core config that makes the file that declares the license a declaring file."
)


@dataclass(frozen=True)
class DeclaringFile:
    """A declaring file, why it declares, its effective role, and what the tools found in it, counted or not."""

    path: str
    declaration: ev.Declaration
    role: ev.Role
    counted: tuple[str, ...]
    not_counted: tuple[str, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {
            "path": self.path,
            "declaration": self.declaration.to_json(),
            "role": self.role,
            "counted": list(self.counted),
            "not_counted": list(self.not_counted),
        }

    def render(self) -> str:
        """Return the file's line of the text form."""
        declaration = self.declaration
        if declaration.by == "reference":
            why = f"referenced by {', '.join(declaration.referenced_by)}"
        else:
            why = f"{declaration.by} '{declaration.pattern}'"
        if self.role != "project":
            why += f", role {self.role}"
        line = f"  {self.path} ({why}): {'; '.join(self.counted) or 'nothing'}"
        if self.not_counted:
            line += f"; not counted: {'; '.join(self.not_counted)}"
        return line


@dataclass(frozen=True)
class RoledPath:
    """A discovered file and its effective role."""

    path: str
    role: ev.Role

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"path": self.path, "role": self.role}

    def render(self) -> str:
        """Return the file as the text form names it."""
        return f"{self.path} ({self.role})"


@dataclass(frozen=True)
class DiscoveredLicense:
    """A license or an unknown text found in discovered files of a deep scan, and the files it was found in."""

    license: str | None
    text_sha256: str | None
    paths: tuple[RoledPath, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        named = {"license": self.license} if self.license is not None else {"text_sha256": self.text_sha256}
        return {**named, "paths": [p.to_json() for p in self.paths]}

    def render(self) -> str:
        """Return the line of the text form."""
        name = self.license if self.license is not None else f"unknown text {self.text_sha256}"
        return f"  {name}: {', '.join(p.render() for p in self.paths)}"


@dataclass(frozen=True)
class Discovered:
    """What a deep scan found outside the declaring files, which never changes a determination."""

    files: int
    licenses: tuple[DiscoveredLicense, ...]
    unread: tuple[RoledPath, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {
            "files": self.files,
            "licenses": [d.to_json() for d in self.licenses],
            "unread": [u.to_json() for u in self.unread],
        }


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
    for_new_scan: tuple[dt.OpenItem, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {
            "ruleset": self.ruleset.to_json(),
            "for_readers": [i.to_json() for i in self.for_readers],
            "for_ruleset_owner": [i.to_json() for i in self.for_ruleset_owner],
            "for_new_scan": [i.to_json() for i in self.for_new_scan],
        }


@dataclass(frozen=True)
class Review:
    """What in one piece of evidence needs a reader, and, under a ruleset, which open items readings can settle."""

    evidence: dt.EvidenceRef
    declaring_files: tuple[DeclaringFile, ...]
    unread_files: tuple[Unread, ...]
    unknown_texts: tuple[UnknownText, ...]
    disagreements: tuple[Disagreement, ...]
    unapplied_readings: tuple[UnappliedReading, ...]
    discovered: Discovered | None
    open: Open | None

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {
            "evidence": self.evidence.to_json(),
            "declaring_files": [d.to_json() for d in self.declaring_files],
            "unread_files": [u.to_json() for u in self.unread_files],
            "unknown_texts": [u.to_json() for u in self.unknown_texts],
            "disagreements": [d.to_json() for d in self.disagreements],
            "unapplied_readings": [u.to_json() for u in self.unapplied_readings],
            "discovered": None if self.discovered is None else self.discovered.to_json(),
            "determination": None if self.open is None else self.open.to_json(),
        }

    def render(self) -> str:
        """Return the review as text for a person to read."""
        snapshot = self.evidence.snapshot
        lines = [f"Evidence of {snapshot.repository} at {snapshot.commit}", ""]
        lines.append(f"Files that declare the license: {len(self.declaring_files)}")
        lines.extend(d.render() for d in self.declaring_files)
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
        if self.discovered is None:
            lines.append("Discovered findings: none recorded, since the scan was not deep")
        else:
            discovered = self.discovered
            lines.append(f"Discovered findings, which do not change the determination: {discovered.files} files")
            lines.extend(d.render() for d in discovered.licenses)
            lines.extend(f"  could not read: {u.render()}" for u in discovered.unread)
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
                lines.append(OWNER_NOTE)
            for item in owner:
                lines.append(f"  {item.question}")
                lines.append(f"    found in: {', '.join(item.paths)}")
            scan = self.open.for_new_scan
            lines.append(f"Open items of a project that declares no license: {len(scan)}")
            if scan:
                lines.append(NEW_SCAN_NOTE)
            for item in scan:
                lines.append(f"  {item.question}")
                lines.append(f"    counted files: {', '.join(item.paths) or 'none'}")
        return "\n".join(lines) + "\n"


def _cited(evidence: ev.Evidence) -> set[str]:
    return {path for _, reading in ev.active(evidence.readings) for path in reading.files}


def _named(detection: ev.Detection) -> str:
    if isinstance(detection, ev.LicenseDetection):
        return detection.expression
    return f"unknown text {detection.text_sha256}"


def _views(evidence: ev.Evidence, paths: set[str]) -> dict[str, list[ToolView]]:
    views: dict[str, list[ToolView]] = {}
    for finding in evidence.findings:
        if finding.path not in paths:
            continue
        expressions = {d.expression for d in finding.detections if isinstance(d, ev.LicenseDetection)}
        texts = {d.text_sha256 for d in finding.detections if isinstance(d, ev.UnknownDetection)}
        view = ToolView(finding.tool, tuple(sorted(expressions)), tuple(sorted(texts)))
        views.setdefault(finding.path, []).append(view)
    return views


def _order(item: dt.OpenItem) -> tuple[str, str, str, str]:
    return (item.kind, item.subject, item.topic, item.question)


def _is_no_license(item: dt.OpenItem) -> bool:
    return (item.kind, item.subject, item.topic) == ("license", determine.NO_LICENSE, determine.TOPIC_LICENSE)


def _split(determination: dt.Determination) -> Open:
    readers: list[ReaderItem] = []
    owner: list[dt.OpenItem] = []
    scan: list[dt.OpenItem] = []
    for item in determination.open_items:
        reading = READING_FOR.get(item.kind)
        if _is_no_license(item):
            scan.append(item)
        elif reading is None:
            owner.append(item)
        else:
            readers.append(ReaderItem(item, reading))
    return Open(
        ruleset=determination.ruleset,
        for_readers=tuple(sorted(readers, key=lambda r: _order(r.item))),
        for_ruleset_owner=tuple(sorted(owner, key=_order)),
        for_new_scan=tuple(sorted(scan, key=_order)),
    )


def _role(evidence: ev.Evidence, file: ev.File) -> ev.Role:
    reading = ev.role_reading(evidence.readings, file.path)
    return file.role if reading is None else reading.role


def _declaring_file(evidence: ev.Evidence, file: ev.File, declaration: ev.Declaration) -> DeclaringFile:
    counted: set[str] = set()
    not_counted: set[str] = set()
    labels = evidence.declaring_labels
    for finding in evidence.findings:
        if finding.path != file.path:
            continue
        for detection in finding.detections:
            if isinstance(detection, ev.LicenseDetection) and not determine.judged_by_match(file):
                counted.add(detection.expression)
            elif isinstance(detection, ev.LicenseDetection):
                node = determine.counted_license(file, detection, labels)
                if node is not None:
                    counted.add(spdx.render(node))
                elif not detection.matches:
                    not_counted.add(detection.expression)
                not_counted.update(m.expression for m in determine.dropped_matches(file, detection, labels))
            else:
                (counted if determine.is_counted(file, detection, labels) else not_counted).add(_named(detection))
    return DeclaringFile(
        file.path, declaration, _role(evidence, file), tuple(sorted(counted)), tuple(sorted(not_counted - counted))
    )


def _discovered(evidence: ev.Evidence) -> Discovered:
    files = {f.path: f for f in evidence.files if f.declaration is None}
    licenses: dict[str, set[str]] = {}
    texts: dict[str, set[str]] = {}
    for finding in evidence.findings:
        if finding.path not in files:
            continue
        for detection in finding.detections:
            if isinstance(detection, ev.LicenseDetection):
                for leaf in spdx.leaves(spdx.parse(detection.expression)):
                    licenses.setdefault(leaf, set()).add(finding.path)
            else:
                texts.setdefault(detection.text_sha256, set()).add(finding.path)

    def roled(paths: set[str]) -> tuple[RoledPath, ...]:
        return tuple(RoledPath(p, _role(evidence, files[p])) for p in sorted(paths))

    found = [DiscoveredLicense(name, None, roled(paths)) for name, paths in sorted(licenses.items())]
    found.extend(DiscoveredLicense(None, text, roled(paths)) for text, paths in sorted(texts.items()))
    unread = roled({p for p, f in files.items() if f.errors})
    return Discovered(len(files), tuple(found), unread)


def review(evidence: ev.Evidence, determination: dt.Determination | None = None) -> Review:
    """Return what in the declaring files of the evidence needs a reader and, for a deep scan, what was discovered
    elsewhere, and, given its determination under a ruleset, the open items split by who can settle them."""
    cited = _cited(evidence)
    declaring: list[DeclaringFile] = []
    unread: list[Unread] = []
    for file in sorted(evidence.files, key=lambda f: f.path):
        if file.declaration is None:
            continue
        declaring.append(_declaring_file(evidence, file, file.declaration))
        if file.errors and file.path not in cited:
            unread.append(Unread(file.path, file.errors))
    paths = {d.path for d in declaring}

    views = _views(evidence, paths)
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
        if c.not_applied is not None and path in paths
    ]

    return Review(
        evidence=dt.EvidenceRef(evidence.sha256(), evidence.snapshot),
        declaring_files=tuple(declaring),
        unread_files=tuple(unread),
        unknown_texts=tuple(UnknownText(t, tuple(sorted(texts[t]))) for t in sorted(texts)),
        disagreements=tuple(disagreements),
        unapplied_readings=tuple(unapplied),
        discovered=_discovered(evidence) if evidence.deep else None,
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
    declaring = {f.path for f in evidence.files if f.declaration is not None}
    if data["kind"] == "declared" and declaring.isdisjoint(data["files"]):
        found.append("is a declared reading that cites no declaring file, so it can change no determination")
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
