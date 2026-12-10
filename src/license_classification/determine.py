"""Applying a ruleset to license evidence, which gives a determination."""

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field

from license_classification import determination as dt
from license_classification import evidence as ev
from license_classification import ruleset as rs
from license_classification import spdx
from license_classification.sourcedata import SourceIndex

CLASS = "class"
NO_LICENSE = "NONE"
TOPIC_LICENSE = "license"
TEXT_LICENSEREF = "LicenseRef-sha256-"

OpenKey = tuple[dt.OpenItemKind, str, str]


@dataclass(frozen=True)
class _Known:
    """A value that the evidence and the ruleset settle."""

    value: str


@dataclass(frozen=True)
class _NotAsked:
    """A question whose ask_when gate does not hold."""


@dataclass(frozen=True)
class _Unknown:
    """A value left open, with the open items that would settle it."""

    blockers: frozenset[OpenKey]


_State = _Known | _NotAsked | _Unknown


@dataclass
class _Items:
    """The open items found so far, by key."""

    items: dict[OpenKey, dt.OpenItem] = field(default_factory=dict[OpenKey, dt.OpenItem])

    def add(self, item: dt.OpenItem) -> OpenKey:
        key: OpenKey = (item.kind, item.subject, item.topic)
        self.items[key] = item
        return key


NO_LICENSE_QUESTION = "The project declares no license in the files that declare it; which license applies to it?"


def judged_by_match(file: ev.File) -> bool:
    """Return whether the detections of a file count match by match: whether the declaring-file list declares it."""
    return file.declaration is not None and file.declaration.by == "declaring_files"


def is_pointer(detection: ev.Detection, match: ev.Match) -> bool:
    """Return whether a match only points to other files of the tree: it names a file, and its license is one that the
    scan records as unknown text, as in "see COPYING"."""
    return isinstance(detection, ev.UnknownDetection) and bool(match.names)


def counts_whole(file: ev.File, detection: ev.Detection) -> bool:
    """Return whether a detection counts whole: outside a file that the declaring-file list declares, when none of its
    matches is a pointer."""
    return not judged_by_match(file) and not any(is_pointer(detection, m) for m in detection.matches)


def counting_matches(file: ev.File, detection: ev.Detection, labels: frozenset[ev.Label]) -> tuple[ev.Match, ...]:
    """Return the matches of a detection that count: those that are not pointers and, in a file that the
    declaring-file list declares, whose rules carry a declaring label."""
    judged = judged_by_match(file)
    return tuple(
        m
        for m in detection.matches
        if not is_pointer(detection, m) and (not judged or not labels.isdisjoint(m.labels))
    )


def counted_license(file: ev.File, detection: ev.LicenseDetection, labels: frozenset[ev.Label]) -> spdx.Node | None:
    """Return the license tree that a license detection counts for, or None when it does not count: its own expression
    when it counts whole, and otherwise the AND of the expressions of its counting matches."""
    if counts_whole(file, detection):
        return spdx.parse(detection.expression)
    counting = counting_matches(file, detection, labels)
    return spdx.combine("AND", [spdx.parse(m.expression) for m in counting]) if counting else None


def dropped_matches(file: ev.File, detection: ev.Detection, labels: frozenset[ev.Label]) -> tuple[ev.Match, ...]:
    """Return the matches of a detection that do not count: none when it counts whole, and otherwise those that are not
    counting matches."""
    if counts_whole(file, detection):
        return ()
    counting = counting_matches(file, detection, labels)
    return tuple(m for m in detection.matches if m not in counting)


def is_counted(file: ev.File, detection: ev.Detection, labels: frozenset[ev.Label]) -> bool:
    """Return whether a detection counts: whole, or by at least one counting match."""
    if isinstance(detection, ev.LicenseDetection):
        return counted_license(file, detection, labels) is not None
    return counts_whole(file, detection) or bool(counting_matches(file, detection, labels))


def effective_role(evidence: ev.Evidence, file: ev.File) -> tuple[ev.Role, dt.RoleSettlement]:
    """Return a file's effective role and where it came from: the scan, unless a role reading replaces it."""
    reading = ev.role_reading(evidence.readings, file.path)
    if reading is None:
        return file.role, dt.ScanRole(file.role_reason)
    return reading.role, dt.ReadingRole(reading.id)


def _roles(evidence: ev.Evidence) -> dict[str, tuple[ev.Role, dt.RoleSettlement]]:
    """Return the effective role of every declaring file and where it came from."""
    return {file.path: effective_role(evidence, file) for file in evidence.files if file.declaration is not None}


@dataclass(frozen=True)
class NotApplied:
    """The declared reading tried for a file that does not apply to it, and the detected licenses it omits."""

    reading: str
    omitted: tuple[str, ...]


@dataclass(frozen=True)
class Contents:
    """The licenses and unknown texts detected in one file, and the declared reading applied to it, if any."""

    licenses: tuple[spdx.Node, ...]
    texts: tuple[str, ...]
    declared: str | None = None
    not_applied: NotApplied | None = None


def file_contents(evidence: ev.Evidence) -> dict[str, Contents]:
    """Return the counted detections of each file, with declared readings applied to the files they cite, and the
    reading that was tried and did not apply, if any."""
    licenses: dict[str, set[spdx.Node]] = {f.path: set() for f in evidence.files}
    texts: dict[str, set[str]] = {f.path: set() for f in evidence.files}
    unread = {f.path for f in evidence.files if f.errors}
    files = {f.path: f for f in evidence.files}
    labels = evidence.declaring_labels
    for finding in evidence.findings:
        file = files[finding.path]
        for detection in finding.detections:
            if isinstance(detection, ev.LicenseDetection):
                node = counted_license(file, detection, labels)
                if node is not None:
                    licenses[finding.path].add(node)
            elif is_counted(file, detection, labels):
                texts[finding.path].add(detection.text_sha256)
    declared = [(r.date, i, r) for i, r in ev.active(evidence.readings) if isinstance(r, ev.DeclaredReading)]
    applied: dict[str, str] = {}
    not_applied: dict[str, NotApplied] = {}
    for path in licenses:
        applicable = [(d, i, r) for d, i, r in declared if path in r.files and ev.covers(r.scope, path)]
        if not applicable or not (licenses[path] or texts[path] or path in unread):
            continue
        reading = max(applicable, key=lambda entry: (entry[0], entry[1]))[2]
        stated = spdx.parse(reading.expression)
        found = {leaf for node in licenses[path] for leaf in spdx.leaves(node)}
        omitted = found - set(spdx.leaves(stated))
        if not omitted:
            licenses[path] = {stated}
            texts[path] = set()
            applied[path] = reading.id
        else:
            not_applied[path] = NotApplied(reading.id, tuple(sorted(omitted)))
    return {
        path: Contents(
            licenses=tuple(sorted(licenses[path], key=spdx.render)),
            texts=tuple(sorted(texts[path])),
            declared=applied.get(path),
            not_applied=not_applied.get(path),
        )
        for path in licenses
    }


@dataclass(frozen=True)
class _Walk:
    """One walk of a subject's questions: the license its authorities are asked about, if any, and the subject of the
    defaults consulted when they give no answer."""

    walk: rs.Walk | None
    asked: str | None
    defaults: rs.Subject


@dataclass(frozen=True)
class _Subject:
    """A license or an unknown text to classify, with how it is named and the walks that answer its questions."""

    key: dt.SubjectKey
    kind: dt.OpenItemKind
    name: str
    description: str
    walks: tuple[_Walk, ...]


def _license_subject(license_id: str, ruleset: rs.Ruleset) -> _Subject:
    return _Subject(
        key=dt.LicenseKey(license_id),
        kind="license",
        name=license_id,
        description=license_id,
        walks=tuple(
            _Walk(walk, asked, rs.LicenseSubject(asked)) for walk, asked in ruleset.combination.walks(license_id)
        ),
    )


def _text_subject(text_sha256: str) -> _Subject:
    return _Subject(
        key=dt.TextKey(text_sha256),
        kind="text",
        name=text_sha256,
        description=f"the license text with SHA-256 {text_sha256}",
        walks=(_Walk(None, None, rs.TextSubject(text_sha256)),),
    )


_Decided = tuple[str, dt.Decision, rs.Walk | None]


class _Classifier:
    """Answers the questions of one subject and gives its class."""

    def __init__(
        self, subject: _Subject, paths: Iterable[str], ruleset: rs.Ruleset, index: SourceIndex, items: _Items
    ) -> None:
        self.subject = subject
        self.paths = tuple(sorted(set(paths)))
        self.ruleset = ruleset
        self.index = index
        self.items = items
        self.states: dict[str, _State] = {}
        self.answers: dict[str, dt.Answer] = {}

    def state(self, question: str) -> _State:
        """Return the state of a question, asking it if its gate holds."""
        if question not in self.states:
            self.states[question] = self._ask(question)
        return self.states[question]

    def _gate(self, authority: rs.Authority) -> _NotAsked | _Unknown | None:
        """Return None when the question is asked, or why it is not."""
        if authority.ask_when is None:
            return None
        blockers: set[OpenKey] = set()
        for gate, allowed in authority.ask_when.items():
            state = self.state(gate)
            if isinstance(state, _Unknown):
                blockers.update(state.blockers)
            elif not isinstance(state, _Known) or state.value not in allowed:
                return _NotAsked()
        return _Unknown(frozenset(blockers)) if blockers else None

    def _ask(self, question: str) -> _State:
        authority = self.ruleset.authorities[question]
        gate = self._gate(authority)
        if gate is not None:
            return gate
        decided: _Decided | None = None
        for walk in self.subject.walks:
            if walk.asked is not None:
                decided = self._authorities(authority, walk.walk, walk.asked)
            if decided is None:
                decided = self._default(question, walk)
            if decided is not None:
                break
        if decided is None:
            self.answers[question] = dt.Answer(None, None)
            prompt = authority.prompt.replace("{subject}", self.subject.description)
            key = self.items.add(dt.OpenItem(self.subject.kind, self.subject.name, question, self.paths, prompt))
            return _Unknown(frozenset({key}))
        self.answers[question] = dt.Answer(decided[0], decided[1], decided[2])
        return _Known(decided[0])

    def _authorities(self, authority: rs.Authority, walk: rs.Walk | None, asked: str) -> _Decided | None:
        """Return the first-applicable answer of an authority's sources about a license."""
        for step in authority.order:
            value = self.index.lookup(step.source, asked)
            if value is None:
                continue
            mapped = step.answer(value)
            if mapped is not None:
                version = self.ruleset.sources[step.source].version
                return (mapped[1], dt.SourceDecision(step.source, version, value, mapped[0]), walk)
        return None

    def _default(self, question: str, walk: _Walk) -> _Decided | None:
        for default in self.ruleset.defaults:
            if default.applies_to == walk.defaults and default.question == question:
                return default.answer, dt.DefaultDecision(default.id, default.reference), walk.walk
        return None

    def classify(self) -> _State:
        """Return the subject's class by the first class rule whose conditions hold."""
        for rule in self.ruleset.combination.classes:
            blockers: set[OpenKey] = set()
            holds = True
            for question, allowed in rule.when.items():
                state = self.state(question)
                if isinstance(state, _Unknown):
                    blockers.update(state.blockers)
                elif not isinstance(state, _Known) or state.value not in allowed:
                    holds = False
                    break
            if not holds:
                continue
            if blockers:
                return _Unknown(frozenset(blockers))
            return _Known(rule.class_)
        question = f"No class rule of the ruleset matches the answers for {self.subject.description}; which class does it have?"
        key = self.items.add(dt.OpenItem(self.subject.kind, self.subject.name, CLASS, self.paths, question))
        return _Unknown(frozenset({key}))

    def result(self, class_state: _State) -> dt.SubjectResult:
        """Return the subject's answers and class as recorded in a determination."""
        for question in self.ruleset.authorities:
            self.state(question)
        return dt.SubjectResult(
            subject=self.subject.key,
            paths=self.paths,
            answers=dict(self.answers),
            class_=class_state.value if isinstance(class_state, _Known) else None,
        )


def _combine_classes(algorithm: rs.Combining, states: Iterable[_State], ranking: Sequence[str]) -> _State:
    known: list[str] = []
    blockers: set[OpenKey] = set()
    for state in states:
        if isinstance(state, _Unknown):
            blockers.update(state.blockers)
        elif isinstance(state, _Known):
            known.append(state.value)
    if blockers:
        return _Unknown(frozenset(blockers))
    ranks = [ranking.index(c) for c in known]
    return _Known(ranking[min(ranks) if algorithm == "most-restrictive" else max(ranks)])


def _class_of(node: spdx.Node, classes: Mapping[str, _State], combination: rs.Combination) -> _State:
    if isinstance(node, spdx.License):
        return classes[node.id]
    algorithm = combination.and_ if node.operator == "AND" else combination.or_
    return _combine_classes(algorithm, [_class_of(o, classes, combination) for o in node.operands], combination.ranking)


def _without_bare_exceptions(node: spdx.Node, is_exception: Callable[[str], bool]) -> spdx.Node | None:
    """Return a tree without its bare exceptions, the exception identifiers that are not the right operand of WITH, or
    None when nothing else remains."""
    if isinstance(node, spdx.License):
        return None if spdx.base_license(node.id) == node.id and is_exception(node.id) else node
    kept = [m for m in (_without_bare_exceptions(o, is_exception) for o in node.operands) if m is not None]
    return spdx.combine(node.operator, kept) if kept else None


def determine(evidence: ev.Evidence, ruleset: rs.Ruleset, index: SourceIndex) -> dt.Determination:
    """Apply a ruleset to license evidence, with the ruleset's source data read through an index."""
    combination = ruleset.combination
    items = _Items()
    roles = _roles(evidence)
    contents = file_contents(evidence)
    blockers: set[OpenKey] = set()

    errors = {f.path: f.errors for f in evidence.files if f.errors}
    counted: list[str] = []
    for path in sorted(roles):
        treatment = combination.roles[roles[path][0]]
        if treatment == "count":
            counted.append(path)
            if path in errors and contents[path].declared is None:
                tools = " and ".join(sorted({e.tool.name for e in errors[path]}))
                question = f"What license does {path} carry, since {tools} could not read it?"
                blockers.add(items.add(dt.OpenItem("file", path, TOPIC_LICENSE, (path,), question)))
        elif treatment == "undetermined":
            question = f"What is the role of the code that {path} covers?"
            blockers.add(items.add(dt.OpenItem("role", path, "role", (path,), question)))

    def is_exception(license_id: str) -> bool:
        return any(index.is_exception(source, license_id) for source in ruleset.sources)

    licenses: dict[str, list[spdx.Node]] = {
        path: [m for m in (_without_bare_exceptions(n, is_exception) for n in contents[path].licenses) if m is not None]
        for path in counted
    }
    license_paths: dict[str, set[str]] = {}
    text_paths: dict[str, set[str]] = {}
    for path in counted:
        for node in licenses[path]:
            for leaf in spdx.leaves(node):
                license_paths.setdefault(leaf, set()).add(path)
        for text in contents[path].texts:
            text_paths.setdefault(text, set()).add(path)

    results: list[dt.SubjectResult] = []
    classes: dict[str, _State] = {}
    text_classes: dict[str, _State] = {}
    for license_id in sorted(license_paths):
        classifier = _Classifier(_license_subject(license_id, ruleset), license_paths[license_id], ruleset, index, items)
        classes[license_id] = classifier.classify()
        results.append(classifier.result(classes[license_id]))
    for text in sorted(text_paths):
        classifier = _Classifier(_text_subject(text), text_paths[text], ruleset, index, items)
        text_classes[text] = classifier.classify()
        results.append(classifier.result(text_classes[text]))

    nodes = [node for path in counted for node in licenses[path]]
    states = [_class_of(node, classes, combination) for node in nodes] + [text_classes[t] for t in sorted(text_paths)]
    named = nodes + [spdx.License(TEXT_LICENSEREF + t) for t in sorted(text_paths)]
    expression = spdx.render(spdx.combine("AND", named)) if named else None
    if states:
        concluded = _combine_classes(combination.and_, states, combination.ranking)
        if isinstance(concluded, _Unknown):
            blockers.update(concluded.blockers)
    else:
        item = dt.OpenItem("license", NO_LICENSE, TOPIC_LICENSE, tuple(counted), NO_LICENSE_QUESTION)
        blockers.add(items.add(item))
        concluded = _Unknown(frozenset(blockers))

    determined = not blockers and isinstance(concluded, _Known)
    return dt.Determination(
        ruleset=dt.RulesetRef(ruleset.name, ruleset.version, ruleset.sha256()),
        evidence=dt.EvidenceRef(evidence.sha256(), evidence.snapshot),
        licenses=tuple(results),
        roles={
            role: dt.RoleResult(
                combination.roles[role], {p: settled for p, (r, settled) in roles.items() if r == role}
            )
            for role in ev.ROLES
        },
        concluded_class=concluded.value if determined and isinstance(concluded, _Known) else None,
        concluded_expression=expression if determined else None,
        status="determined" if determined else "undetermined",
        open_items=tuple(items.items[key] for key in sorted(blockers)),
    )
