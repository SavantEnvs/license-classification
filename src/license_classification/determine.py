"""Applying a ruleset to license evidence, which gives a determination."""

from collections.abc import Iterable, Mapping, Sequence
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


def _covers(location: str, path: str) -> bool:
    return location == "." or path == location or path.startswith(location + "/")


def _active(readings: Sequence[ev.Reading]) -> list[tuple[int, ev.Reading]]:
    superseded = {old for reading in readings for old in reading.supersedes}
    return [(i, r) for i, r in enumerate(readings) if r.id not in superseded]


def _roles(evidence: ev.Evidence, ruleset: rs.Ruleset) -> dict[str, tuple[ev.Role, dt.RoleSettlement]]:
    """Return the role of every file and where it came from: the scan, replaced by role readings, with unclear roles
    answered by defaults."""
    readings = [(i, r) for i, r in _active(evidence.readings) if isinstance(r, ev.RoleReading)]
    defaults = [
        d
        for d in ruleset.defaults
        if isinstance(d.applies_to, rs.PathSubject) and d.applies_to.repository == evidence.snapshot.repository
    ]
    roles: dict[str, tuple[ev.Role, dt.RoleSettlement]] = {}
    for file in evidence.files:
        role: ev.Role = file.role
        settlement: dt.RoleSettlement = dt.ScanRole(file.role_reason)
        covering = [(i, r) for i, r in readings if _covers(r.path, file.path)]
        if covering:
            newest = max(covering, key=lambda entry: (len(entry[1].path), entry[1].date, entry[0]))[1]
            role, settlement = newest.role, dt.ReadingRole(newest.id)
        if role == "unclear":
            settled = [
                (len(d.applies_to.path), d)
                for d in defaults
                if isinstance(d.applies_to, rs.PathSubject) and _covers(d.applies_to.path, file.path)
            ]
            if settled:
                chosen = max(settled, key=lambda entry: entry[0])[1]
                role, settlement = _role(chosen.answer), dt.DefaultRole(chosen.id, chosen.reference)
        roles[file.path] = (role, settlement)
    return roles


def _role(answer: str) -> ev.Role:
    for role in ev.ROLES:
        if role == answer:
            return role
    raise ValueError(f"{answer!r} is not a role")


@dataclass(frozen=True)
class _Contents:
    """The licenses and unknown texts detected in one file, and the declared reading applied to it, if any."""

    licenses: tuple[spdx.Node, ...]
    texts: tuple[str, ...]
    declared: str | None = None


def _contents(evidence: ev.Evidence) -> dict[str, _Contents]:
    """Return what was detected in each file, with declared readings applied to the files they cite.

    A reading replaces the unknown texts of a file it cites, and states the license of a file a tool could not read.
    """
    licenses: dict[str, set[spdx.Node]] = {f.path: set() for f in evidence.files}
    texts: dict[str, set[str]] = {f.path: set() for f in evidence.files}
    unread = {f.path for f in evidence.files if f.errors}
    for finding in evidence.findings:
        for detection in finding.detections:
            if isinstance(detection, ev.LicenseDetection):
                licenses[finding.path].add(spdx.parse(detection.expression))
            else:
                texts[finding.path].add(detection.text_sha256)
    declared = [(r.date, i, r) for i, r in _active(evidence.readings) if isinstance(r, ev.DeclaredReading)]
    applied: dict[str, str] = {}
    for path in licenses:
        applicable = [(d, i, r) for d, i, r in declared if path in r.files and _covers(r.scope, path)]
        if not applicable or not (licenses[path] or texts[path] or path in unread):
            continue
        reading = max(applicable, key=lambda entry: (entry[0], entry[1]))[2]
        stated = spdx.parse(reading.expression)
        found = {leaf for node in licenses[path] for leaf in spdx.leaves(node)}
        if found <= set(spdx.leaves(stated)):
            licenses[path] = {stated}
            texts[path] = set()
            applied[path] = reading.id
    return {
        path: _Contents(
            licenses=tuple(sorted(licenses[path], key=spdx.render)),
            texts=tuple(sorted(texts[path])),
            declared=applied.get(path),
        )
        for path in licenses
    }


@dataclass(frozen=True)
class _Subject:
    """A license or an unknown text to classify, with how it is named and looked up."""

    key: dt.SubjectKey
    kind: dt.OpenItemKind
    name: str
    description: str
    lookups: tuple[str, ...]
    defaults: tuple[rs.Subject, ...]


def _license_subject(license_id: str, ruleset: rs.Ruleset) -> _Subject:
    lookups = [license_id]
    base = spdx.base_license(license_id)
    if base != license_id and ruleset.combination.exception_rule == "class_of_base_license":
        lookups.append(base)
    return _Subject(
        key=dt.LicenseKey(license_id),
        kind="license",
        name=license_id,
        description=license_id,
        lookups=tuple(lookups),
        defaults=tuple(rs.LicenseSubject(k) for k in lookups),
    )


def _text_subject(text_sha256: str) -> _Subject:
    return _Subject(
        key=dt.TextKey(text_sha256),
        kind="text",
        name=text_sha256,
        description=f"the license text with SHA-256 {text_sha256}",
        lookups=(),
        defaults=(rs.TextSubject(text_sha256),),
    )


@dataclass(frozen=True)
class _Consulted:
    """What one source gives for a subject: its value and, if the step maps it, the entry used and the answer."""

    value: str
    mapped: tuple[str, str] | None


def _consult(step: rs.Step, subject: _Subject, index: SourceIndex) -> _Consulted | None:
    unmapped: _Consulted | None = None
    for key in subject.lookups:
        value = index.lookup(step.source, key)
        if value is None:
            continue
        mapped = step.answer(value)
        if mapped is not None:
            return _Consulted(value, mapped)
        if unmapped is None:
            unmapped = _Consulted(value, None)
    return unmapped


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
        decided: tuple[str, dt.Decision] | None = None
        dissent: list[dt.Dissent] = []
        for step in authority.order:
            consulted = _consult(step, self.subject, self.index)
            if consulted is None:
                continue
            version = self.ruleset.sources[step.source].version
            answer = None if consulted.mapped is None else consulted.mapped[1]
            if decided is None:
                if consulted.mapped is not None:
                    decided = (consulted.mapped[1], dt.SourceDecision(step.source, version, consulted.value, consulted.mapped[0]))
            elif answer != decided[0]:
                dissent.append(dt.Dissent(step.source, version, consulted.value, answer))
        if decided is None:
            decided = self._default(question)
        if decided is None:
            self.answers[question] = dt.Answer(None, None, ())
            prompt = authority.prompt.replace("{subject}", self.subject.description)
            key = self.items.add(dt.OpenItem(self.subject.kind, self.subject.name, question, self.paths, prompt))
            return _Unknown(frozenset({key}))
        self.answers[question] = dt.Answer(decided[0], decided[1], tuple(dissent))
        return _Known(decided[0])

    def _default(self, question: str) -> tuple[str, dt.Decision] | None:
        for subject in self.subject.defaults:
            for default in self.ruleset.defaults:
                if default.applies_to == subject and default.question == question:
                    return default.answer, dt.DefaultDecision(default.id, default.reference)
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


def determine(evidence: ev.Evidence, ruleset: rs.Ruleset, index: SourceIndex) -> dt.Determination:
    """Apply a ruleset to license evidence, with the ruleset's source data read through an index."""
    combination = ruleset.combination
    items = _Items()
    roles = _roles(evidence, ruleset)
    contents = _contents(evidence)
    blockers: set[OpenKey] = set()

    errors = {f.path: f.errors for f in evidence.files if f.errors}
    counted: list[str] = []
    for path in sorted(roles):
        role = roles[path][0]
        if role in combination.roles_counted:
            counted.append(path)
            if path in errors and contents[path].declared is None:
                tools = " and ".join(sorted({e.tool.name for e in errors[path]}))
                question = f"What license does {path} carry, since {tools} could not read it?"
                blockers.add(items.add(dt.OpenItem("file", path, TOPIC_LICENSE, (path,), question)))
        elif role == "unclear":
            question = f"What is the role of the code that {path} covers?"
            blockers.add(items.add(dt.OpenItem("role", path, "role", (path,), question)))

    license_paths: dict[str, set[str]] = {}
    text_paths: dict[str, set[str]] = {}
    for path in counted:
        for node in contents[path].licenses:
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

    nodes = [node for path in counted for node in contents[path].licenses]
    states = [_class_of(node, classes, combination) for node in nodes] + [text_classes[t] for t in sorted(text_paths)]
    named = nodes + [spdx.License(TEXT_LICENSEREF + t) for t in sorted(text_paths)]
    expression = spdx.render(spdx.combine("AND", named)) if named else None
    if states:
        concluded = _combine_classes(combination.and_, states, combination.ranking)
        if isinstance(concluded, _Unknown):
            blockers.update(concluded.blockers)
    else:
        question = "No license was found in the counted roles of the snapshot; which license applies to it?"
        blockers.add(items.add(dt.OpenItem("license", NO_LICENSE, TOPIC_LICENSE, tuple(counted), question)))
        concluded = _Unknown(frozenset(blockers))

    determined = not blockers and isinstance(concluded, _Known)
    return dt.Determination(
        ruleset=dt.RulesetRef(ruleset.name, ruleset.version, ruleset.sha256()),
        evidence=dt.EvidenceRef(evidence.sha256(), evidence.snapshot),
        licenses=tuple(results),
        roles={
            role: dt.RoleResult(
                role in combination.roles_counted, {p: settled for p, (r, settled) in roles.items() if r == role}
            )
            for role in ev.ROLES
        },
        concluded_class=concluded.value if determined and isinstance(concluded, _Known) else None,
        concluded_expression=expression if determined else None,
        status="determined" if determined else "undetermined",
        open_items=tuple(items.items[key] for key in sorted(blockers)),
    )
