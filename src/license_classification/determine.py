"""Applying a ruleset to license evidence, which gives a determination."""

import hashlib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Literal

from license_classification import determination as dt
from license_classification import evidence as ev
from license_classification import ruleset as rs
from license_classification import spdx
from license_classification.sourcedata import SourceIndex

CLASS = "class"
NO_LICENSE = "NONE"
TOPIC_LICENSE = "license"
LICENSEREF = "LicenseRef-"

NO_LICENSE_QUESTION = "The project declares no license in the files that declare it; which license applies to it?"

OpenKey = tuple[dt.OpenItemKind, str, str]
Answer = tuple[ev.Detection, ...] | Literal["fail"] | None
"""A provider's answer about a file: its detections, 'fail' when it could not read the file, or None when it did not
run or did not examine the file."""
Reason = Literal["deprecated", "unknown", "unrecorded-text", "unlisted"]


@dataclass(frozen=True)
class _Known:
    """A value that the evidence and the ruleset settle."""

    value: str


@dataclass(frozen=True)
class _NotAsked:
    """A question whose ask_when gate rules it out."""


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


def digest(digests: Sequence[str]) -> str:
    """Return the digest that stands for several text digests: their common digest when they are all equal, and
    otherwise the digest of the distinct ones, in order, joined by line feeds."""
    distinct = list(dict.fromkeys(digests))
    if len(distinct) == 1:
        return distinct[0]
    return hashlib.sha256("\n".join(distinct).encode("utf-8")).hexdigest()


def answer(file: ev.File, findings: Mapping[tuple[str, str], ev.Finding], provider: str) -> Answer:
    """Return a provider's answer about a declaring file, given the findings by path and provider name."""
    if any(error.provider.name == provider for error in file.errors):
        return "fail"
    finding = findings.get((file.path, provider))
    return None if finding is None else finding.detections


@dataclass(frozen=True)
class Unapplied:
    """A file's candidate declared reading that does not apply: the licenses it omits and the identifiers it may not
    write, each with the reason."""

    reading: str
    omitted: tuple[str, ...]
    not_nameable: tuple[tuple[str, Reason], ...]


@dataclass(frozen=True)
class FileState:
    """What a ruleset makes of one declaring file: its role, the detections it hears, whether a provider it hears read
    the file, its licenses after declared readings, and the candidate reading that does not apply, if any."""

    file: ev.File
    role: ev.Role
    settlement: dt.RoleSettlement
    heard: tuple[ev.Detection, ...]
    read: bool
    licenses: frozenset[spdx.Node]
    declared: str | None
    unapplied: Unapplied | None

    @property
    def admitted(self) -> tuple[ev.Detection, ...]:
        """Return the admitted detections heard in the file."""
        return tuple(d for d in self.heard if d.verdict == "admitted")

    @property
    def contested(self) -> tuple[ev.Detection, ...]:
        """Return the contested detections heard in the file."""
        return tuple(d for d in self.heard if d.verdict == "contested")

    @property
    def silent(self) -> bool:
        """Return whether the file is a license file that is read and in which nothing is admitted or contested."""
        return self.file.kind == "license" and self.read and not self.admitted and not self.contested


class Court:
    """The facts of one evidence document as a ruleset hears them."""

    def __init__(self, evidence: ev.Evidence, ruleset: rs.Ruleset, index: SourceIndex) -> None:
        self.evidence = evidence
        self.ruleset = ruleset
        self.index = index
        self.unknown = frozenset(name for provider in evidence.providers for name in provider.unknown)
        self.findings = {(f.path, f.provider.name): f for f in evidence.findings}
        detections = [d for finding in evidence.findings for d in finding.detections]
        matches = [m for d in detections for m in d.matches]
        self.texts = frozenset(
            [f.text_sha256 for f in evidence.files]
            + [d.text_sha256 for d in detections]
            + [m.text_sha256 for m in matches]
        )
        expressions = [d.expression for d in detections] + [m.expression for m in matches]
        self.detected = frozenset(name for expression in expressions for name in spdx.ids(expression))

    def is_unknown(self, license_id: str) -> bool:
        """Return whether a license is unknown: an identifier, or a part of a pair, that a provider marked unknown."""
        return not self.unknown.isdisjoint(license_id.split(" WITH "))

    def _text(self, detection: ev.Detection, license_id: str) -> str:
        """Return the digest of the text that an unknown license of a detection stands for."""
        names = spdx.ids(license_id) & self.unknown
        carrying = [m for m in detection.matches if not names.isdisjoint(spdx.ids(m.expression))]
        if not carrying:
            return detection.text_sha256
        carrying.sort(key=lambda m: (m.from_file, (0, 0, 0) if m.lines is None else (1, *m.lines)))
        return digest([m.text_sha256 for m in carrying])

    def tree(self, detection: ev.Detection) -> spdx.Node:
        """Return the tree of a detection, with each unknown license replaced by its text."""

        def leaf(license: spdx.License) -> spdx.Node:
            return spdx.Text(self._text(detection, license.id)) if self.is_unknown(license.id) else license

        return spdx.substitute(spdx.parse(detection.expression), leaf)

    def why_not_nameable(self, name: str) -> Reason | None:
        """Return why a declared reading may not write an identifier, or None when it may."""
        if self.index.is_deprecated(name):
            return "deprecated"
        if name in self.unknown or self.index.is_unknown(name):
            return "unknown"
        if name.startswith(spdx.TEXT_PREFIX):
            return None if name[len(spdx.TEXT_PREFIX) :] in self.texts else "unrecorded-text"
        if name in self.detected:
            return None
        listed = self.index.is_listed(name) if name.startswith(LICENSEREF) else self.index.is_spdx(name)
        return None if listed else "unlisted"

    @staticmethod
    def reading_tree(expression: str) -> spdx.Node:
        """Return the tree of a declared reading's expression, with each LicenseRef-sha256- name made a text."""

        def leaf(license: spdx.License) -> spdx.Node:
            if license.id.startswith(spdx.TEXT_PREFIX):
                return spdx.Text(license.id[len(spdx.TEXT_PREFIX) :])
            return license

        return spdx.substitute(spdx.parse(expression), leaf)

    def answers(self, file: ev.File, providers: Iterable[str]) -> dict[str, Answer]:
        """Return the answers of providers about a declaring file."""
        return {p: answer(file, self.findings, p) for p in providers}

    def heard(self, file: ev.File) -> tuple[ev.Detection, ...]:
        """Return the detections that the ruleset hears in a file."""
        providers = self.ruleset.providers
        answers = self.answers(file, providers.order)
        if providers.combining == "all":
            return tuple(d for a in answers.values() if isinstance(a, tuple) for d in a)
        for detections in answers.values():
            if isinstance(detections, tuple) and any(d.verdict != "excluded" for d in detections):
                return detections
        return ()

    def is_read(self, file: ev.File) -> bool:
        """Return whether some provider that the ruleset hears read a file."""
        return any(isinstance(a, tuple) for a in self.answers(file, self.ruleset.providers.order).values())

    def file(self, file: ev.File) -> FileState:
        """Return what the ruleset makes of a declaring file."""
        reading = ev.role_reading(self.evidence.readings, file.path)
        role: ev.Role = "project" if reading is None else reading.role
        settlement: dt.RoleSettlement = dt.ScanRole() if reading is None else dt.ReadingRole(reading.id)
        heard = self.heard(file)
        read = self.is_read(file)
        stated = [d for d in heard if d.verdict != "excluded"]
        licenses = frozenset(self.tree(d) for d in heard if d.verdict == "admitted")
        declared = [
            (r.date, position, r)
            for position, r in ev.active(self.evidence.readings)
            if isinstance(r, ev.DeclaredReading) and file.path in r.files and ev.covers(r.scope, file.path)
        ]
        unapplied: Unapplied | None = None
        applied: str | None = None
        if declared and (stated or not read or file.kind == "license"):
            candidate = max(declared, key=lambda entry: (entry[0], entry[1]))[2]
            restated = self.reading_tree(candidate.expression)
            required = {
                leaf for d in stated for leaf in spdx.leaves(spdx.parse(d.expression)) if not self.is_unknown(leaf)
            }
            omitted = tuple(sorted(required - set(spdx.leaves(restated))))
            not_nameable: list[tuple[str, Reason]] = []
            for name in sorted(spdx.ids(candidate.expression)):
                reason = self.why_not_nameable(name)
                if reason is not None:
                    not_nameable.append((name, reason))
            if omitted or not_nameable:
                unapplied = Unapplied(candidate.id, omitted, tuple(not_nameable))
            else:
                licenses, applied = frozenset({restated}), candidate.id
        return FileState(file, role, settlement, heard, read, licenses, applied, unapplied)

    def files(self) -> dict[str, FileState]:
        """Return what the ruleset makes of every declaring file, by path."""
        return {f.path: self.file(f) for f in sorted(self.evidence.files, key=lambda f: f.path)}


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
        question = (
            f"No class rule of the ruleset matches the answers for {self.subject.description}; which class does it have?"
        )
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
    """Return the class of operands combined strictly: open when any operand is open."""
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


def _choose(states: Sequence[_State], ranking: Sequence[str]) -> _State:
    """Return the class of a choice under least-restrictive: decided by its decided options, and open only when every
    option is open."""
    known = [s.value for s in states if isinstance(s, _Known)]
    if known:
        return _Known(ranking[max(ranking.index(c) for c in known)])
    return _combine_classes("least-restrictive", states, ranking)


def _class_of(node: spdx.Node, classes: Mapping[spdx.Node, _State], combination: rs.Combination) -> _State:
    if not isinstance(node, spdx.Operation):
        return classes[node]
    states = [_class_of(o, classes, combination) for o in node.operands]
    if node.operator == "OR" and combination.or_ == "least-restrictive":
        return _choose(states, combination.ranking)
    algorithm = combination.and_ if node.operator == "AND" else combination.or_
    return _combine_classes(algorithm, states, combination.ranking)


def _drop(node: spdx.Node, index: SourceIndex) -> spdx.Node | None:
    """Return a tree without its bare exceptions, the exception identifiers outside a pair, or None when nothing else
    remains."""
    if isinstance(node, spdx.Text):
        return node
    if isinstance(node, spdx.License):
        return None if " WITH " not in node.id and index.is_exception(node.id) else node
    kept = [m for m in (_drop(o, index) for o in node.operands) if m is not None]
    return spdx.combine(node.operator, kept) if kept else None


def _file_items(path: str, state: FileState, items: _Items) -> set[OpenKey]:
    """Return the keys of the open items that a counted file raises when no declared reading applies to it."""
    if state.declared is not None:
        return set()
    found: set[OpenKey] = set()
    if not state.read:
        question = f"What license does {path} carry, since no provider that the ruleset hears could read it?"
        found.add(items.add(dt.OpenItem("file", path, TOPIC_LICENSE, (path,), question)))
    elif state.silent:
        question = f"What license does {path} carry, since no provider that the ruleset hears found one in it?"
        found.add(items.add(dt.OpenItem("file", path, TOPIC_LICENSE, (path,), question)))
    if state.contested:
        listed = ", ".join(sorted({d.expression for d in state.contested}))
        question = f"What does {path} declare in its contested statements, which read as {listed}?"
        found.add(items.add(dt.OpenItem("detection", path, TOPIC_LICENSE, (path,), question)))
    return found


def version_skew(evidence: ev.Evidence, ruleset: rs.Ruleset) -> list[str]:
    """Return a warning for every ScanCode LicenseDB source of the ruleset whose version differs from that of the
    ScanCode Toolkit that wrote the evidence."""
    return [
        f"the evidence was scanned with ScanCode Toolkit {provider.version}, but the ruleset's source {name!r} pins "
        f"ScanCode LicenseDB {source.version}, so the identifiers that the evidence marks as unknown may differ from "
        "those that the ruleset's defaults were checked against"
        for provider in evidence.providers
        if provider.name == "scancode-toolkit"
        for name, source in sorted(ruleset.sources.items())
        if source.format == "scancode-licensedb" and source.version != provider.version
    ]


def determine(evidence: ev.Evidence, ruleset: rs.Ruleset, index: SourceIndex) -> dt.Determination:
    """Apply a ruleset to license evidence, with the ruleset's source data read through an index."""
    combination = ruleset.combination
    items = _Items()
    states = Court(evidence, ruleset, index).files()
    blockers: set[OpenKey] = set()
    counted: list[str] = []
    for path, state in states.items():
        treatment = combination.roles[state.role]
        if treatment == "count":
            counted.append(path)
            blockers.update(_file_items(path, state, items))
        elif treatment == "undetermined":
            question = f"What is the role of the code that {path} covers?"
            blockers.add(items.add(dt.OpenItem("role", path, "role", (path,), question)))

    licenses = {
        path: {m for m in (_drop(n, index) for n in states[path].licenses) if m is not None} for path in counted
    }
    license_paths: dict[str, set[str]] = {}
    text_paths: dict[str, set[str]] = {}
    for path in counted:
        for node in licenses[path]:
            for name in spdx.leaves(node):
                license_paths.setdefault(name, set()).add(path)
            for text in spdx.texts(node):
                text_paths.setdefault(text, set()).add(path)

    results: list[dt.SubjectResult] = []
    classes: dict[spdx.Node, _State] = {}
    subjects: list[tuple[spdx.Node, _Subject, set[str]]] = [
        (spdx.License(n), _license_subject(n, ruleset), p) for n, p in sorted(license_paths.items())
    ]
    subjects += [(spdx.Text(t), _text_subject(t), p) for t, p in sorted(text_paths.items())]
    for leaf, subject, paths in subjects:
        classifier = _Classifier(subject, paths, ruleset, index, items)
        classes[leaf] = classifier.classify()
        results.append(classifier.result(classes[leaf]))

    nodes = {node for path in counted for node in licenses[path]}
    expression: str | None = None
    concluded: _State | None = None
    if nodes:
        expression = spdx.render(spdx.combine("AND", nodes))
        concluded = _combine_classes(
            combination.and_, [_class_of(n, classes, combination) for n in nodes], combination.ranking
        )
        if isinstance(concluded, _Unknown):
            blockers.update(concluded.blockers)
    else:
        item = dt.OpenItem("license", NO_LICENSE, TOPIC_LICENSE, tuple(counted), NO_LICENSE_QUESTION)
        blockers.add(items.add(item))

    determined = not blockers and isinstance(concluded, _Known)
    return dt.Determination(
        ruleset=dt.RulesetRef(ruleset.name, ruleset.version, ruleset.sha256()),
        evidence=dt.EvidenceRef(evidence.sha256(), evidence.snapshot),
        licenses=tuple(results),
        roles={
            role: dt.RoleResult(combination.roles[role], {p: s.settlement for p, s in states.items() if s.role == role})
            for role in ev.ROLES
        },
        concluded_class=concluded.value if determined and isinstance(concluded, _Known) else None,
        concluded_expression=expression if determined else None,
        status="determined" if determined else "undetermined",
        open_items=tuple(items.items[key] for key in sorted(blockers)),
    )
