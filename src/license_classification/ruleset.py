"""A ruleset: the sources it consults, the authorities that answer each question, how answers combine, and the
defaults its owner gives where no authority answers."""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, TypeAlias

from license_classification import canonical, schema, spdx
from license_classification.evidence import Role

SCHEMA_VERSION = 1
AUTHORITIES = "authorities"
DEFAULTS = "defaults"
WILDCARD = "*"
SHIPPED = Path(__file__).parent / "rulesets"

Walk = Literal["pair", "base"]
SourceFormat = Literal[
    "spdx-license-list",
    "fsf-api",
    "fedora-license-data",
    "blue-oak-copyleft",
    "blue-oak-list",
    "osadl-copyleft",
    "scancode-licensedb",
]
Combining = Literal["most-restrictive", "least-restrictive"]


@dataclass(frozen=True)
class SourceFile:
    """One data file of a source, by URL and SHA-256 digest."""

    url: str
    sha256: str


@dataclass(frozen=True)
class Source:
    """An external source pinned to a version, with its data files and its vocabulary."""

    title: str
    format: SourceFormat
    version: str
    data_license: str
    files: tuple[SourceFile, ...]
    vocabulary: tuple[str, ...]
    homepage: str | None = None

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        data: dict[str, Any] = {
            "title": self.title,
            "format": self.format,
            "version": self.version,
            "data_license": self.data_license,
            "files": [{"url": f.url, "sha256": f.sha256} for f in self.files],
            "vocabulary": list(self.vocabulary),
        }
        if self.homepage is not None:
            data["homepage"] = self.homepage
        return data

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Source":
        """Build from a schema-valid JSON form."""
        return cls(
            title=data["title"],
            format=data["format"],
            version=data["version"],
            data_license=data["data_license"],
            files=tuple(SourceFile(url=f["url"], sha256=f["sha256"]) for f in data["files"]),
            vocabulary=tuple(data["vocabulary"]),
            homepage=data.get("homepage"),
        )


@dataclass(frozen=True)
class Step:
    """One source in an authority's order, and how its vocabulary maps onto the question's answers."""

    source: str
    map: Mapping[str, str]

    def answer(self, value: str) -> tuple[str, str] | None:
        """Return the mapping entry used for a source value and the answer it gives, or None if unmapped."""
        if value in self.map:
            return value, self.map[value]
        if WILDCARD in self.map:
            return WILDCARD, self.map[WILDCARD]
        return None

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"source": self.source, "map": dict(self.map)}


@dataclass(frozen=True)
class Authority:
    """A question asked of each license, its answers, and the sources that answer it, combined first-applicable."""

    prompt: str
    answers: tuple[str, ...]
    order: tuple[Step, ...]
    ask_when: Mapping[str, tuple[str, ...]] | None

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        data: dict[str, Any] = {
            "prompt": self.prompt,
            "answers": list(self.answers),
            "combining": "first-applicable",
            "order": [s.to_json() for s in self.order],
        }
        if self.ask_when is not None:
            data["ask_when"] = {q: list(a) for q, a in self.ask_when.items()}
        return data

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Authority":
        """Build from a schema-valid JSON form."""
        ask_when = data.get("ask_when")
        return cls(
            prompt=data["prompt"],
            answers=tuple(data["answers"]),
            order=tuple(Step(source=s["source"], map=dict(s["map"])) for s in data["order"]),
            ask_when=None if ask_when is None else {q: tuple(a) for q, a in ask_when.items()},
        )


@dataclass(frozen=True)
class ClassRule:
    """A rule giving a license's class when each named question has one of the listed answers."""

    when: Mapping[str, tuple[str, ...]]
    class_: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"when": {q: list(a) for q, a in self.when.items()}, "class": self.class_}


@dataclass(frozen=True)
class Combination:
    """How a license's answers give its class, and how classes combine into the concluded license."""

    classes: tuple[ClassRule, ...]
    ranking: tuple[str, ...]
    exception_walks: tuple[Walk, ...]
    exception_reason: str
    and_: Combining
    or_: Combining
    roles_counted: tuple[Role, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {
            "classes": [r.to_json() for r in self.classes],
            "ranking": list(self.ranking),
            "exceptions": {"walks": list(self.exception_walks), "reason": self.exception_reason},
            "and": self.and_,
            "or": self.or_,
            "roles_counted": list(self.roles_counted),
        }

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Combination":
        """Build from a schema-valid JSON form."""
        return cls(
            classes=tuple(
                ClassRule(when={q: tuple(a) for q, a in r["when"].items()}, class_=r["class"]) for r in data["classes"]
            ),
            ranking=tuple(data["ranking"]),
            exception_walks=tuple(data["exceptions"]["walks"]),
            exception_reason=data["exceptions"]["reason"],
            and_=data["and"],
            or_=data["or"],
            roles_counted=tuple(data["roles_counted"]),
        )

    def walks(self, license_id: str) -> tuple[tuple[Walk | None, str], ...]:
        """Return the licenses the authorities are asked about for a license, in order, each with the walk that asks it;
        a license without an exception is asked about itself, with no walk."""
        base = spdx.base_license(license_id)
        if base == license_id:
            return ((None, license_id),)
        return tuple((walk, license_id if walk == "pair" else base) for walk in self.exception_walks)


@dataclass(frozen=True)
class LicenseSubject:
    """A default's subject: a license, or a license with an exception."""

    license: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"license": self.license}


@dataclass(frozen=True)
class TextSubject:
    """A default's subject: a text that matches no published license, by its SHA-256 digest."""

    text_sha256: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"text_sha256": self.text_sha256}


@dataclass(frozen=True)
class PathSubject:
    """A default's subject: a location in one repository, for the role of the code there."""

    repository: str
    path: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {"repository": self.repository, "path": self.path}


Subject: TypeAlias = LicenseSubject | TextSubject | PathSubject


def subject_from_json(data: Mapping[str, Any]) -> Subject:
    """Build a default's subject from a schema-valid JSON form."""
    if "license" in data:
        return LicenseSubject(license=data["license"])
    if "text_sha256" in data:
        return TextSubject(text_sha256=data["text_sha256"])
    return PathSubject(repository=data["repository"], path=data["path"])


@dataclass(frozen=True)
class Default:
    """The ruleset owner's answer to one question for one subject that no authority answers, with its reason and
    reference."""

    id: str
    applies_to: Subject
    question: str
    answer: str
    reason: str
    reference: str

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {
            "id": self.id,
            "applies_to": self.applies_to.to_json(),
            "question": self.question,
            "answer": self.answer,
            "reason": self.reason,
            "reference": self.reference,
        }

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Default":
        """Build from a schema-valid JSON form."""
        return cls(
            id=data["id"],
            applies_to=subject_from_json(data["applies_to"]),
            question=data["question"],
            answer=data["answer"],
            reason=data["reason"],
            reference=data["reference"],
        )


@dataclass(frozen=True)
class Ruleset:
    """A complete ruleset."""

    name: str
    version: str
    sources: Mapping[str, Source]
    authorities: Mapping[str, Authority]
    combination: Combination
    defaults: tuple[Default, ...]

    def to_json(self) -> dict[str, Any]:
        """Return the JSON form."""
        return {
            "schema_version": SCHEMA_VERSION,
            "name": self.name,
            "version": self.version,
            "sources": {n: s.to_json() for n, s in self.sources.items()},
            AUTHORITIES: {n: a.to_json() for n, a in self.authorities.items()},
            "combination": self.combination.to_json(),
            DEFAULTS: [g.to_json() for g in self.defaults],
        }

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "Ruleset":
        """Build from a schema-valid JSON form."""
        return cls(
            name=data["name"],
            version=data["version"],
            sources={n: Source.from_json(s) for n, s in data["sources"].items()},
            authorities={n: Authority.from_json(a) for n, a in data[AUTHORITIES].items()},
            combination=Combination.from_json(data["combination"]),
            defaults=tuple(Default.from_json(g) for g in data[DEFAULTS]),
        )

    def sha256(self) -> str:
        """Return the SHA-256 digest of the ruleset in canonical form."""
        return canonical.sha256(self.to_json())

    def write(self, path: Path) -> None:
        """Write the ruleset to a file in canonical form."""
        canonical.write(path, self.to_json())


class RulesetError(Exception):
    """A ruleset that is not valid, with every problem found in it."""

    def __init__(self, source: str, problems: list[str]) -> None:
        self.source = source
        self.problems = tuple(problems)
        super().__init__(f"{source}: " + "; ".join(self.problems))


def _source_problems(ruleset: Ruleset) -> list[str]:
    found: list[str] = []
    for name, authority in ruleset.authorities.items():
        for index, step in enumerate(authority.order):
            where = f"/{AUTHORITIES}/{name}/order/{index}"
            source = ruleset.sources.get(step.source)
            if source is None:
                found.append(f"{where}: unknown source {step.source!r}")
                continue
            for value, answer in step.map.items():
                if value != WILDCARD and value not in source.vocabulary:
                    found.append(f"{where}: {value!r} is not in the vocabulary of {step.source!r}")
                if answer not in authority.answers:
                    found.append(f"{where}: {answer!r} is not an answer of {name!r}")
    return found


def _conditions_problems(where: str, ruleset: Ruleset, when: Mapping[str, tuple[str, ...]]) -> list[str]:
    found: list[str] = []
    for name, answers in when.items():
        authority = ruleset.authorities.get(name)
        if authority is None:
            found.append(f"{where}: unknown question {name!r}")
            continue
        found.extend(f"{where}: {a!r} is not an answer of {name!r}" for a in answers if a not in authority.answers)
    return found


def _depends_on(ruleset: Ruleset, question: str, target: str, seen: set[str]) -> bool:
    authority = ruleset.authorities.get(question)
    if authority is None or authority.ask_when is None:
        return False
    for gate in authority.ask_when:
        if gate == target:
            return True
        if gate not in seen:
            seen.add(gate)
            if _depends_on(ruleset, gate, target, seen):
                return True
    return False


def _combination_problems(ruleset: Ruleset) -> list[str]:
    found: list[str] = []
    combination = ruleset.combination
    for name, authority in ruleset.authorities.items():
        if authority.ask_when is not None:
            where = f"/{AUTHORITIES}/{name}/ask_when"
            if name in authority.ask_when:
                found.append(f"{where}: a question cannot depend on itself")
            elif _depends_on(ruleset, name, name, set()):
                found.append(f"{where}: {name!r} depends on itself through other questions")
            found.extend(_conditions_problems(where, ruleset, authority.ask_when))
    for index, rule in enumerate(combination.classes):
        where = f"/combination/classes/{index}"
        found.extend(_conditions_problems(where, ruleset, rule.when))
        if rule.class_ not in combination.ranking:
            found.append(f"{where}: class {rule.class_!r} is not in the ranking")
    return found


def _license_subject_problems(where: str, ruleset: Ruleset, license_id: str) -> list[str]:
    """Return why a default on a license is not well formed, or could never be consulted because no walk asks about
    it."""
    try:
        spdx.licenses(license_id)
    except spdx.ExpressionSyntaxError as error:
        return [f"{where}: {error}"]
    if spdx.base_license(license_id) != license_id and "pair" not in ruleset.combination.exception_walks:
        return [
            f"{where}: no walk asks about {license_id!r}, since combination.exceptions.walks has no 'pair' walk, "
            "so the default would never be consulted"
        ]
    return []


def _default_problems(ruleset: Ruleset) -> list[str]:
    found: list[str] = []
    ids: set[str] = set()
    subjects: set[tuple[Subject, str]] = set()
    for index, default in enumerate(ruleset.defaults):
        where = f"/{DEFAULTS}/{index}"
        if default.id in ids:
            found.append(f"{where}: duplicate id {default.id!r}")
        ids.add(default.id)
        if (default.applies_to, default.question) in subjects:
            found.append(f"{where}: a second answer to {default.question!r} for the same subject")
        subjects.add((default.applies_to, default.question))
        if isinstance(default.applies_to, PathSubject):
            continue
        authority = ruleset.authorities.get(default.question)
        if authority is None:
            found.append(f"{where}: unknown question {default.question!r}")
        elif default.answer not in authority.answers:
            found.append(f"{where}: {default.answer!r} is not an answer of {default.question!r}")
        if isinstance(default.applies_to, LicenseSubject):
            found.extend(_license_subject_problems(where, ruleset, default.applies_to.license))
    return found


def consistency_problems(ruleset: Ruleset) -> list[str]:
    """Return the problems of a schema-valid ruleset that its schema cannot express, other than the rule that defaults cover only what no authority answers."""
    return _source_problems(ruleset) + _combination_problems(ruleset) + _default_problems(ruleset)


def read(path: Path) -> Ruleset:
    """Read a ruleset file, checking it against its schema and for consistency."""
    ruleset = Ruleset.from_json(schema.read(path, "ruleset"))
    found = consistency_problems(ruleset)
    if found:
        raise RulesetError(str(path), found)
    return ruleset


def shipped() -> list[str]:
    """Return the names of the rulesets shipped with the package."""
    return sorted(path.stem for path in SHIPPED.glob("*.json"))


def locate(argument: str) -> Path:
    """Return the file a ruleset argument names: a shipped ruleset by its name, such as 'reference', or else a path."""
    if re.fullmatch(r"[a-z0-9][a-z0-9_-]*", argument) and (SHIPPED / f"{argument}.json").is_file():
        return SHIPPED / f"{argument}.json"
    return Path(argument)
