import copy
import hashlib
import json
import random
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

import pytest

from license_classification import canonical, cli, schema, sourcedata, spdx
from license_classification import determination as dt
from license_classification import evidence as ev
from license_classification import ruleset as rs
from license_classification.determine import Court, Unapplied, determine, digest, version_skew
from tests import helpers

REPOSITORY = "https://github.com/example/project"
TEXT = "c" * 64
UNKNOWN_REFERENCE = "LicenseRef-scancode-unknown-license-reference"
GPL_CLASSPATH = "GPL-2.0-only WITH Classpath-exception-2.0"
SCANCODE = {"name": "scancode-toolkit", "version": "33.0.0"}
LICENSEE = {"name": "licensee", "version": "10.1.0"}


class FakeIndex:
    """A source index over a fixed table of (source, license) entries and fixed sets of marked identifiers."""

    def __init__(
        self,
        entries: Mapping[tuple[str, str], str],
        exceptions: Collection[str] = (),
        unknown: Collection[str] = (),
        deprecated: Collection[str] = (),
    ) -> None:
        self.entries = dict(entries)
        self.exceptions = set(exceptions)
        self.unknown = set(unknown)
        self.deprecated = set(deprecated)

    def lookup(self, source: str, license_id: str) -> str | None:
        return self.entries.get((source, license_id))

    def is_listed(self, name: str) -> bool:
        return any(license_id == name for _, license_id in self.entries)

    def is_spdx(self, identifier: str) -> bool:
        return ("spdx", identifier) in self.entries

    def is_exception(self, identifier: str) -> bool:
        return identifier in self.exceptions

    def is_unknown(self, identifier: str) -> bool:
        return identifier in self.unknown

    def is_deprecated(self, identifier: str) -> bool:
        return identifier in self.deprecated


def opener(index: sourcedata.SourceIndex) -> Callable[[rs.Ruleset, Path | None], sourcedata.SourceIndex]:
    """Return a replacement for sourcedata.open_index that gives a fixed index."""

    def open_index(ruleset: rs.Ruleset, root: Path | None = None) -> sourcedata.SourceIndex:
        return index

    return open_index


ENTRIES: dict[tuple[str, str], str] = {
    ("spdx", "MIT"): "osi-approved",
    ("scancode", "MIT"): "Permissive",
    ("spdx", "Apache-2.0"): "osi-approved",
    ("scancode", "Apache-2.0"): "Permissive",
    ("spdx", "GPL-2.0-only"): "osi-approved",
    ("scancode", "GPL-2.0-only"): "Copyleft",
    ("spdx", "GPL-3.0-only"): "osi-approved",
    ("scancode", "GPL-3.0-only"): "Copyleft",
    ("spdx", "MPL-2.0"): "osi-approved",
    ("scancode", "MPL-2.0"): "Copyleft Limited",
    ("scancode", "LicenseRef-scancode-commercial-license"): "Commercial",
}


def _source(title: str, data_format: str, vocabulary: list[str]) -> dict[str, Any]:
    return {
        "title": title,
        "format": data_format,
        "version": f"{title.lower()}-1",
        "data_license": "NOASSERTION",
        "files": [{"url": f"https://example.org/{title.lower()}.json", "sha256": helpers.SHA_A}],
        "vocabulary": vocabulary,
    }


def ruleset() -> dict[str, Any]:
    """Return a ruleset that hears ScanCode and then licensee, and asks whether a license is open source and, if so,
    how strong its copyleft is."""
    return {
        "schema_version": 1,
        "name": "test",
        "version": "1.0.0",
        "providers": {"order": ["scancode-toolkit", "licensee"], "combining": "first-applicable"},
        "sources": {
            "spdx": _source("SPDX", "spdx-license-list", ["osi-approved", "listed"]),
            "fsf": _source("FSF", "fsf-api", ["libre", "nonfree"]),
            "scancode": _source(
                "ScanCode",
                "scancode-licensedb",
                ["Permissive", "Copyleft", "Copyleft Limited", "Public Domain", "Proprietary Free", "Commercial"],
            ),
        },
        "authorities": {
            "open-source": {
                "prompt": "Is {subject} an open-source license?",
                "answers": ["yes", "no"],
                "combining": "first-applicable",
                "order": [
                    {"source": "spdx", "map": {"osi-approved": "yes"}},
                    {"source": "fsf", "map": {"libre": "yes", "nonfree": "no"}},
                    {
                        "source": "scancode",
                        "map": {"Proprietary Free": "no", "Commercial": "no", "Permissive": "yes", "Copyleft": "yes"},
                    },
                ],
            },
            "copyleft": {
                "prompt": "How strong is the copyleft of {subject}?",
                "answers": ["strong", "weak", "none"],
                "combining": "first-applicable",
                "ask_when": {"open-source": ["yes"]},
                "order": [
                    {
                        "source": "scancode",
                        "map": {"Copyleft": "strong", "Copyleft Limited": "weak", "Permissive": "none", "Public Domain": "none"},
                    }
                ],
            },
        },
        "combination": {
            "classes": [
                {"when": {"open-source": ["no"]}, "class": "non-open-source"},
                {"when": {"copyleft": ["strong"]}, "class": "strong"},
                {"when": {"copyleft": ["weak"]}, "class": "weak"},
                {"when": {"copyleft": ["none"]}, "class": "permissive"},
            ],
            "ranking": ["non-open-source", "strong", "weak", "permissive"],
            "exceptions": {"walks": ["pair", "base"], "reason": "an exception grants additional permissions"},
            "and": "most-restrictive",
            "or": "least-restrictive",
            "roles": helpers.treatments(),
        },
        "defaults": [],
    }


def default(applies_to: dict[str, str], question: str, answer: str, id: str = "d1") -> dict[str, Any]:
    """Return a default of the ruleset's owner."""
    return {
        "id": id,
        "applies_to": applies_to,
        "question": question,
        "answer": answer,
        "reason": "the owner's contract says so",
        "reference": f"contract clause {id}",
    }


def text_of(path: str) -> str:
    """Return the text digest that the example evidence gives a file."""
    return hashlib.sha256(path.encode()).hexdigest()


def match(
    expression: str, from_file: str, text: str | None = None, lines: tuple[int, int] | None = (1, 1)
) -> dict[str, Any]:
    """Return a match of a detection, by default of the whole text of its file."""
    document: dict[str, Any] = {
        "expression": expression,
        "from_file": from_file,
        "text_sha256": text_of(from_file) if text is None else text,
        "raw": helpers.scancode_raw("rule_1.RULE", text=True),
    }
    if lines is not None:
        document["start_line"], document["end_line"] = lines
    return document


RULES_OF_EVIDENCE: Mapping[str, Mapping[str, str]] = {
    "scancode-toolkit": {"admitted": "S2", "excluded": "S4", "contested": "S6"},
    "licensee": {"admitted": "L1", "excluded": "L2"},
}


@dataclass(frozen=True)
class Det:
    """A detection to put in example evidence: its expression, verdict, and matches, which default to one match of
    the whole file with the same expression."""

    expression: str
    verdict: str = "admitted"
    matches: Sequence[dict[str, Any]] | None = None
    text: str | None = None

    def to_json(self, path: str, provider: str = "scancode-toolkit") -> dict[str, Any]:
        document: dict[str, Any] = {
            "expression": self.expression,
            "text_sha256": text_of(path) if self.text is None else self.text,
            "verdict": self.verdict,
            "matches": list(self.matches) if self.matches is not None else [match(self.expression, path)],
        }
        rules = RULES_OF_EVIDENCE[provider]
        if self.verdict in rules:
            document["rule_of_evidence"] = rules[self.verdict]
        return document


Found = str | Det | None
"""What ScanCode answered about a file: one admitted detection by its expression, a detection, or None when it could
not read the file."""


def evidence(
    files: Mapping[str, Sequence[Found] | None],
    readings: Sequence[dict[str, Any]] = (),
    kinds: Mapping[str, str] | None = None,
    licensee: Mapping[str, Sequence[str | Det] | None] | None = None,
    unknown: Sequence[str] = (UNKNOWN_REFERENCE,),
) -> dict[str, Any]:
    """Return an evidence document with the given declaring files, each with what ScanCode answered about it, a
    license file unless kinds say otherwise; with licensee's answers, when given; and readings. An answer of None is
    an error of the provider."""
    file_docs: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    providers = [helpers.provider(SCANCODE, unknown=sorted(unknown))]
    if licensee is not None:
        providers.append(helpers.provider(LICENSEE, helpers.LICENSEE_CONFIG))
    for path, found in files.items():
        kind = (kinds or {}).get(path, "license")
        entry: dict[str, Any] = {"path": path, "sha256": helpers.SHA_B, "text_sha256": text_of(path), "kind": kind}
        if kind != "reference":
            entry["pattern"] = "licen[cs]e" if kind == "license" else "/readme"
        errors: list[dict[str, Any]] = []
        answers: list[tuple[dict[str, str], Sequence[Found] | None]] = [(SCANCODE, found)]
        if licensee is not None and path in licensee:
            answers.append((LICENSEE, licensee[path]))
        for provider, detections in answers:
            if detections is None:
                errors.append({"provider": dict(provider), "message": "timeout"})
                continue
            parsed = [Det(d) if isinstance(d, str) else d for d in detections if d is not None]
            findings.append({"path": path, "provider": dict(provider), "detections": [d.to_json(path, provider["name"]) for d in parsed]})
        if errors:
            entry["errors"] = errors
        file_docs.append(entry)
    return {
        "schema_version": 1,
        "snapshot": {"repository": REPOSITORY, "commit": helpers.COMMIT, "tree": helpers.TREE},
        "producer": helpers.producer(),
        "providers": providers,
        "files": file_docs,
        "findings": findings,
        "readings": list(readings),
    }


def reading(id: str, kind: str, date: str, files: list[str], supersedes: Sequence[str] = (), **content: str) -> dict[str, Any]:
    """Return a reading of the given kind."""
    return {
        "id": id,
        "kind": kind,
        "statement": "what the project says about itself",
        "files": files,
        "reader": {"kind": "person", "id": "reader@example.com"},
        "date": date,
        "supersedes": list(supersedes),
        **content,
    }


def declared(id: str, files: list[str], expression: str, date: str = "2026-12-01", scope: str = ".") -> dict[str, Any]:
    """Return a declared reading."""
    return reading(id, "declared", date, files, scope=scope, expression=expression)


def role(id: str, path: str, role_name: str, date: str = "2026-12-01") -> dict[str, Any]:
    """Return a role reading of one path."""
    return reading(id, "role", date, [path], path=path, role=role_name)


def index(
    entries: Mapping[tuple[str, str], str] = ENTRIES, exceptions: Collection[str] = (), deprecated: Collection[str] = ()
) -> FakeIndex:
    """Return an index over source entries whose unknown identifier is ScanCode's unknown license reference."""
    return FakeIndex(entries, exceptions, {UNKNOWN_REFERENCE}, deprecated)


def run(evidence_doc: dict[str, Any], ruleset_doc: dict[str, Any], source: FakeIndex | None = None) -> dict[str, Any]:
    """Check the ruleset, apply it to the evidence, and return the determination's JSON form after checking it too."""
    schema.check("ruleset", ruleset_doc, "ruleset")
    parsed = rs.Ruleset.from_json(ruleset_doc)
    assert rs.consistency_problems(parsed) == []
    result = determine(ev.Evidence.from_json(evidence_doc), parsed, source or index()).to_json()
    schema.check("determination", result, "determination")
    return result


def subject(result: dict[str, Any], name: str) -> dict[str, Any]:
    """Return the entry of a license or text in a determination."""
    for entry in result["licenses"]:
        if entry["subject"].get("license", entry["subject"].get("text_sha256")) == name:
            return cast(dict[str, Any], entry)
    raise AssertionError(f"{name} is not in the determination")


def items(result: dict[str, Any]) -> list[tuple[str, str, str]]:
    """Return the keys of a determination's open items."""
    return [(i["kind"], i["subject"], i["topic"]) for i in result["open_items"]]


def concluded(result: dict[str, Any]) -> tuple[str | None, str | None]:
    """Return a determination's concluded class and expression."""
    return result["concluded"]["class"], result["concluded"]["expression"]


def by_source(source: str, value: str, map_key: str | None = None) -> dict[str, Any]:
    """Return the JSON form of a decision by a source."""
    return {"kind": "source", "source": source, "version": f"{source}-1", "value": value, "map_key": map_key or value}


def edit(*changes: tuple[str, Any]) -> Callable[[dict[str, Any]], None]:
    """Return a ruleset edit that sets values at '/'-separated paths."""

    def apply(document: dict[str, Any]) -> None:
        for path, value in changes:
            helpers.set_at(document, path, value)

    return apply


def with_defaults(*defaults: dict[str, Any]) -> Callable[[dict[str, Any]], None]:
    """Return a ruleset edit that adds defaults."""

    def apply(document: dict[str, Any]) -> None:
        document["defaults"].extend(defaults)

    return apply


@dataclass(frozen=True)
class Case:
    """One determination: its inputs, the concluded license expected, and any further checks."""

    files: Mapping[str, Sequence[Found] | None]
    concluded: tuple[str | None, str | None]
    open_items: Sequence[tuple[str, str, str]] = ()
    readings: Sequence[dict[str, Any]] = ()
    entries: Mapping[tuple[str, str], str] = field(default_factory=lambda: ENTRIES)
    edit: Callable[[dict[str, Any]], None] | None = None
    check: Callable[[dict[str, Any]], None] | None = None


def _first_applicable(result: dict[str, Any]) -> None:
    answer = subject(result, "Foo")["answers"]["open-source"]
    assert answer == {"answer": "yes", "decided_by": by_source("spdx", "osi-approved")}


def _unmapped_falls_through(result: dict[str, Any]) -> None:
    assert subject(result, "Foo")["answers"]["open-source"]["decided_by"] == by_source("fsf", "libre")


def _not_asked(result: dict[str, Any]) -> None:
    entry = subject(result, "Foo")
    assert set(entry["answers"]) == {"open-source"}
    assert entry["class"] == "non-open-source"


def _decided_by_defaults(result: dict[str, Any]) -> None:
    answers = subject(result, "LicenseRef-scancode-custom")["answers"]
    assert answers["open-source"]["decided_by"] == {"kind": "default", "default": "os", "reference": "contract clause os"}
    assert answers["copyleft"]["decided_by"] == {"kind": "default", "default": "cl", "reference": "contract clause cl"}


def _pair_takes_base_class(result: dict[str, Any]) -> None:
    entry = subject(result, GPL_CLASSPATH)
    assert entry["class"] == "strong"
    assert {q: a["walk"] for q, a in entry["answers"].items()} == {"open-source": "base", "copyleft": "base"}
    assert "walk" not in subject(result, "MIT")["answers"]["open-source"]


def _open_question(result: dict[str, Any]) -> None:
    assert result["open_items"] == [
        {
            "kind": "license",
            "subject": "LicenseRef-scancode-custom",
            "topic": "open-source",
            "paths": ["LICENSE"],
            "question": "Is LicenseRef-scancode-custom an open-source license?",
        }
    ]
    assert subject(result, "LicenseRef-scancode-custom")["answers"]["open-source"] == {"answer": None, "decided_by": None}


def _settled(expected: Mapping[str, tuple[str, dict[str, str]]]) -> Callable[[dict[str, Any]], None]:
    def check(result: dict[str, Any]) -> None:
        for path, (role_name, settlement) in expected.items():
            assert result["roles"][role_name]["settled_by"][path] == settlement

    return check


def _text_question(result: dict[str, Any]) -> None:
    [item] = result["open_items"]
    text = text_of("vendor/codec/LICENSE")
    assert item["question"] == f"Is the license text with SHA-256 {text} an open-source license?"
    assert item["paths"] == ["vendor/codec/LICENSE"]


CODEC = text_of("vendor/codec/LICENSE")

CASES: dict[str, Case] = {
    "first-applicable, where a later source that disagrees has no effect": Case(
        files={"LICENSE": ["Foo"]},
        entries={("spdx", "Foo"): "osi-approved", ("fsf", "Foo"): "nonfree", ("scancode", "Foo"): "Permissive"},
        concluded=("permissive", "Foo"),
        check=_first_applicable,
    ),
    "unmapped value falls through to the next source": Case(
        files={"LICENSE": ["Foo"]},
        entries={("spdx", "Foo"): "listed", ("fsf", "Foo"): "libre", ("scancode", "Foo"): "Public Domain"},
        concluded=("permissive", "Foo"),
        check=_unmapped_falls_through,
    ),
    "question gated by ask_when is not asked": Case(
        files={"LICENSE": ["Foo"]},
        entries={("fsf", "Foo"): "nonfree", ("scancode", "Foo"): "Copyleft"},
        concluded=("non-open-source", "Foo"),
        check=_not_asked,
    ),
    "defaults answer where no source does": Case(
        files={"LICENSE": ["LicenseRef-scancode-custom"]},
        edit=with_defaults(
            default({"license": "LicenseRef-scancode-custom"}, "open-source", "yes", id="os"),
            default({"license": "LicenseRef-scancode-custom"}, "copyleft", "none", id="cl"),
        ),
        concluded=("permissive", "LicenseRef-scancode-custom"),
        check=_decided_by_defaults,
    ),
    "a pair no source lists takes the answers for its base license": Case(
        files={"LICENSE": [GPL_CLASSPATH, "MIT"]},
        concluded=("strong", f"{GPL_CLASSPATH} AND MIT"),
        check=_pair_takes_base_class,
    ),
    "OR takes the least restrictive class": Case(
        files={"LICENSE": ["MIT OR GPL-2.0-only"]},
        concluded=("permissive", "GPL-2.0-only OR MIT"),
    ),
    "AND takes the most restrictive class": Case(
        files={"LICENSE": ["MPL-2.0 AND MIT"]},
        concluded=("weak", "MIT AND MPL-2.0"),
    ),
    "the ruleset chooses how OR combines": Case(
        files={"LICENSE": ["MIT OR GPL-2.0-only"]},
        edit=edit(("combination/or", "most-restrictive")),
        concluded=("strong", "GPL-2.0-only OR MIT"),
    ),
    "files combine with AND": Case(
        files={"LICENSE": ["MIT"], "src/LICENSE": ["MPL-2.0", "MIT"]},
        concluded=("weak", "MIT AND MPL-2.0"),
        check=_settled({"LICENSE": ("project", {"kind": "scan"}), "src/LICENSE": ("project", {"kind": "scan"})}),
    ),
    "a role reading with an ignored role sets a file aside": Case(
        files={"LICENSE": ["MIT"], "test/LICENSE": ["GPL-2.0-only"]},
        readings=[role("r1", "test", "test")],
        concluded=("permissive", "MIT"),
        check=_settled({"test/LICENSE": ("test", {"kind": "reading", "reading": "r1"})}),
    ),
    "the most specific role reading wins over a newer one": Case(
        files={"LICENSE": ["MIT"], "vendor/x/LICENSE": ["GPL-2.0-only"]},
        readings=[role("r1", "vendor/x", "vendored", "2026-12-01"), role("r2", "vendor", "test", "2026-12-02")],
        concluded=("strong", "GPL-2.0-only AND MIT"),
    ),
    "the newest role reading of one path wins": Case(
        files={"LICENSE": ["MIT"], "vendor/x/LICENSE": ["GPL-2.0-only"]},
        readings=[
            role("r1", "vendor/x", "vendored", "2026-12-02"),
            role("r2", "vendor/x", "build", "2026-12-01"),
            role("r3", "vendor/x", "test", "2026-12-03"),
        ],
        concluded=("permissive", "MIT"),
    ),
    "a superseded role reading does not count": Case(
        files={"LICENSE": ["MIT"], "vendor/x/LICENSE": ["GPL-2.0-only"]},
        readings=[
            role("r1", "vendor/x", "test"),
            reading("r2", "note", "2026-12-02", ["vendor/x/LICENSE"], supersedes=["r1"]),
        ],
        concluded=("strong", "GPL-2.0-only AND MIT"),
    ),
    "a role reading of unclear is an open item": Case(
        files={"LICENSE": ["MIT"], "third_party/LICENSE": ["GPL-2.0-only"]},
        readings=[role("r1", "third_party", "unclear")],
        concluded=(None, None),
        open_items=[("role", "third_party/LICENSE", "role")],
        check=_settled({"third_party/LICENSE": ("unclear", {"kind": "reading", "reading": "r1"})}),
    ),
    "an unknown text is an open item": Case(
        files={"LICENSE": ["MIT"], "vendor/codec/LICENSE": [UNKNOWN_REFERENCE]},
        concluded=(None, None),
        open_items=[("text", CODEC, "open-source")],
        check=_text_question,
    ),
    "a default answers for an unknown text": Case(
        files={"LICENSE": ["MIT"], "vendor/codec/LICENSE": [UNKNOWN_REFERENCE]},
        edit=with_defaults(
            default({"text_sha256": CODEC}, "open-source", "yes", id="os"),
            default({"text_sha256": CODEC}, "copyleft", "weak", id="cl"),
        ),
        concluded=("weak", f"LicenseRef-sha256-{CODEC} AND MIT"),
    ),
    "a license nothing answers leaves the determination undetermined": Case(
        files={"LICENSE": ["LicenseRef-scancode-custom"]},
        concluded=(None, None),
        open_items=[("license", "LicenseRef-scancode-custom", "open-source")],
        check=_open_question,
    ),
    "an open question of a file that is not counted does not count": Case(
        files={"LICENSE": ["MIT"], "docs/LICENSE": ["LicenseRef-scancode-custom"]},
        readings=[role("r1", "docs", "docs")],
        concluded=("permissive", "MIT"),
    ),
    "an open question a matching class rule never reaches does not count": Case(
        files={"LICENSE": ["Foo"]},
        entries={("fsf", "Foo"): "nonfree"},
        edit=edit(("authorities/copyleft/ask_when", {"open-source": ["yes", "no"]})),
        concluded=("non-open-source", "Foo"),
    ),
    "a choice with an open option is decided by its decided option": Case(
        files={"LICENSE": ["MIT OR LicenseRef-scancode-custom"]},
        concluded=("permissive", "LicenseRef-scancode-custom OR MIT"),
    ),
    "a choice with an open option stays open under most-restrictive": Case(
        files={"LICENSE": ["MIT OR LicenseRef-scancode-custom"]},
        edit=edit(("combination/or", "most-restrictive")),
        concluded=(None, None),
        open_items=[("license", "LicenseRef-scancode-custom", "open-source")],
    ),
    "a choice whose every option is open stays open": Case(
        files={"LICENSE": ["LicenseRef-scancode-a OR LicenseRef-scancode-b"]},
        concluded=(None, None),
        open_items=[
            ("license", "LicenseRef-scancode-a", "open-source"),
            ("license", "LicenseRef-scancode-b", "open-source"),
        ],
    ),
    "a conjunction with an open operand stays open": Case(
        files={"LICENSE": ["MIT AND LicenseRef-scancode-custom"]},
        concluded=(None, None),
        open_items=[("license", "LicenseRef-scancode-custom", "open-source")],
    ),
    "a declared reading states that license files are alternatives": Case(
        files={"LICENSE-MIT": ["MIT"], "LICENSE-GPL": ["GPL-2.0-only"]},
        readings=[declared("r1", ["LICENSE-MIT", "LICENSE-GPL"], "MIT OR GPL-2.0-only")],
        concluded=("permissive", "GPL-2.0-only OR MIT"),
    ),
    "a declared reading does not cover files it does not cite": Case(
        files={"LICENSE-MIT": ["MIT"], "LICENSE-GPL": ["GPL-2.0-only"], "vendor/x/COPYING": ["GPL-2.0-only"]},
        readings=[declared("r1", ["LICENSE-MIT", "LICENSE-GPL"], "MIT OR GPL-2.0-only")],
        concluded=("strong", "GPL-2.0-only AND (GPL-2.0-only OR MIT)"),
    ),
    "a declared reading does not apply outside its scope": Case(
        files={"LICENSE-MIT": ["MIT"], "LICENSE-GPL": ["GPL-2.0-only"]},
        readings=[declared("r1", ["LICENSE-MIT", "LICENSE-GPL"], "MIT OR GPL-2.0-only", scope="LICENSE-MIT")],
        concluded=("strong", "GPL-2.0-only AND (GPL-2.0-only OR MIT)"),
    ),
    "a declared reading does not drop a license it does not name": Case(
        files={"LICENSE": ["MIT AND GPL-2.0-only"]},
        readings=[declared("r1", ["LICENSE"], "MIT")],
        concluded=("strong", "GPL-2.0-only AND MIT"),
    ),
    "the newest declared reading is the only candidate": Case(
        files={"LICENSE": ["MIT AND GPL-2.0-only"]},
        readings=[declared("r1", ["LICENSE"], "MIT AND GPL-2.0-only AND Apache-2.0", "2026-12-01"),
                  declared("r2", ["LICENSE"], "MIT", "2026-12-02")],
        concluded=("strong", "GPL-2.0-only AND MIT"),
    ),
    "a declared reading replaces an unknown text it need not name": Case(
        files={"COPYING": [f"MIT AND {UNKNOWN_REFERENCE}"]},
        readings=[declared("r1", ["COPYING"], "MIT AND Apache-2.0")],
        concluded=("permissive", "Apache-2.0 AND MIT"),
    ),
    "a declared reading may name a file's text by its digest": Case(
        files={"NOTICE": []},
        readings=[declared("r1", ["NOTICE"], f"LicenseRef-sha256-{text_of('NOTICE')}")],
        edit=with_defaults(default({"text_sha256": text_of("NOTICE")}, "open-source", "no", id="harbor")),
        concluded=("non-open-source", f"LicenseRef-sha256-{text_of('NOTICE')}"),
    ),
}


def _treat(**treatments: str) -> Callable[[dict[str, Any]], None]:
    def apply(document: dict[str, Any]) -> None:
        document["combination"]["roles"].update(treatments)

    return apply


TREATMENT_CASES: dict[str, Case] = {
    "a counted role joins its licenses": Case(
        files={"LICENSE": ["MIT"], "tests/LICENSE": ["GPL-2.0-only"]},
        readings=[role("r1", "tests", "test")],
        edit=_treat(test="count"),
        concluded=("strong", "GPL-2.0-only AND MIT"),
    ),
    "an undetermined treatment raises a role item whatever the role's name": Case(
        files={"LICENSE": ["MIT"], "tests/LICENSE": ["GPL-2.0-only"]},
        readings=[role("r1", "tests", "test")],
        edit=_treat(test="undetermined"),
        concluded=(None, None),
        open_items=[("role", "tests/LICENSE", "role")],
    ),
    "a role reading to an ignored role settles an undetermined file": Case(
        files={"LICENSE": ["MIT"], "third_party/LICENSE": ["GPL-2.0-only"]},
        readings=[role("r1", "third_party", "unclear", "2026-12-01"), role("r2", "third_party", "optional", "2026-12-02")],
        concluded=("permissive", "MIT"),
        check=_settled({"third_party/LICENSE": ("optional", {"kind": "reading", "reading": "r2"})}),
    ),
    "with every file undetermined, the no-license item has no paths": Case(
        files={"LICENSE": ["MIT"]},
        edit=_treat(project="undetermined"),
        concluded=(None, None),
        open_items=[("license", "NONE", "license"), ("role", "LICENSE", "role")],
    ),
}


@pytest.mark.parametrize("case", [*CASES.values(), *TREATMENT_CASES.values()], ids=[*CASES, *TREATMENT_CASES])
def test_determination(case: Case) -> None:
    document = ruleset()
    if case.edit is not None:
        case.edit(document)
    result = run(evidence(case.files, case.readings), document, index(case.entries))
    assert concluded(result) == case.concluded
    assert items(result) == list(case.open_items)
    assert result["status"] == ("undetermined" if case.open_items else "determined")
    if case.check is not None:
        case.check(result)


def test_every_role_is_listed_with_its_treatment() -> None:
    result = run(evidence({"LICENSE": ["MIT"]}), ruleset())
    assert {r: v["treatment"] for r, v in result["roles"].items()} == helpers.treatments()
    assert result["roles"]["project"]["settled_by"] == {"LICENSE": {"kind": "scan"}}


# The providers heard.


def test_first_applicable_hears_scancode_and_licensee_only_where_scancode_finds_nothing() -> None:
    document = evidence(
        {"LICENSE": ["BSD-3-Clause"], "COPYING": []},
        licensee={"LICENSE": ["BSD-3-Clause-Clear"], "COPYING": ["MIT"]},
    )
    entries = {**ENTRIES, ("spdx", "BSD-3-Clause"): "osi-approved", ("scancode", "BSD-3-Clause"): "Permissive"}
    result = run(document, ruleset(), index(entries))
    assert concluded(result) == ("permissive", "BSD-3-Clause AND MIT")


def test_first_applicable_passes_over_a_provider_whose_detections_are_all_excluded() -> None:
    document = evidence({"LICENSE": [Det("GPL-2.0-only", "excluded")]}, licensee={"LICENSE": ["MIT"]})
    assert concluded(run(document, ruleset())) == ("permissive", "MIT")


def test_a_contested_detection_makes_its_provider_testify() -> None:
    document = evidence({"LICENSE": [Det("GPL-2.0-only", "contested")]}, licensee={"LICENSE": ["MIT"]})
    result = run(document, ruleset())
    assert items(result) == [("detection", "LICENSE", "license"), ("license", "NONE", "license")]


def test_all_hears_the_admitted_detections_of_every_provider() -> None:
    document = evidence({"LICENSE": ["MIT"]}, licensee={"LICENSE": ["GPL-3.0"]})
    ruleset_doc = ruleset()
    ruleset_doc["providers"]["combining"] = "all"
    entries = {**ENTRIES, ("spdx", "GPL-3.0"): "osi-approved", ("scancode", "GPL-3.0"): "Copyleft"}
    assert concluded(run(document, ruleset_doc, index(entries))) == ("strong", "GPL-3.0 AND MIT")


def test_a_provider_that_is_not_heard_takes_no_part() -> None:
    document = evidence({"LICENSE": []}, licensee={"LICENSE": ["MIT"]})
    ruleset_doc = ruleset()
    ruleset_doc["providers"]["order"] = ["scancode-toolkit"]
    result = run(document, ruleset_doc)
    assert items(result) == [("file", "LICENSE", "license"), ("license", "NONE", "license")]
    assert result["licenses"] == []


def test_the_order_of_the_providers_decides_who_is_heard_first() -> None:
    document = evidence({"LICENSE": ["MIT"]}, licensee={"LICENSE": ["Apache-2.0"]})
    ruleset_doc = ruleset()
    ruleset_doc["providers"]["order"] = ["licensee", "scancode-toolkit"]
    assert concluded(run(document, ruleset_doc)) == ("permissive", "Apache-2.0")


# Verdicts and the items about files.


def test_only_admitted_detections_give_licenses() -> None:
    document = evidence(
        {"README.md": [Det("Apache-2.0"), Det("GPL-2.0-only", "excluded")]}, kinds={"README.md": "readme"}
    )
    result = run(document, ruleset())
    assert concluded(result) == ("permissive", "Apache-2.0")
    assert [e["subject"]["license"] for e in result["licenses"]] == ["Apache-2.0"]


def test_a_contested_detection_raises_a_detection_item_and_the_admitted_ones_still_count() -> None:
    contested = "Apache-2.0 AND LicenseRef-scancode-proprietary-license"
    document = evidence(
        {"LICENSE": ["MIT"], "README.md": [Det("MIT"), Det(contested, "contested"), Det(contested, "contested")]},
        kinds={"README.md": "readme"},
    )
    result = run(document, ruleset())
    assert result["open_items"] == [
        {
            "kind": "detection",
            "subject": "README.md",
            "topic": "license",
            "paths": ["README.md"],
            "question": f"What does README.md declare in its contested statements, which read as {contested}?",
        }
    ]
    assert [e["subject"]["license"] for e in result["licenses"]] == ["MIT"]


def test_a_declared_reading_settles_a_contested_detection_only_when_it_names_its_licenses() -> None:
    contested = Det("Apache-2.0 AND LicenseRef-scancode-proprietary-license", "contested")
    files: dict[str, Sequence[Found] | None] = {"README.md": [contested]}
    omitting = run(evidence(files, [declared("r1", ["README.md"], "Apache-2.0")], {"README.md": "readme"}), ruleset())
    assert items(omitting) == [("detection", "README.md", "license"), ("license", "NONE", "license")]
    naming = "Apache-2.0 AND LicenseRef-scancode-proprietary-license"
    entries = {**ENTRIES, ("scancode", "LicenseRef-scancode-proprietary-license"): "Proprietary Free"}
    result = run(
        evidence(files, [declared("r1", ["README.md"], naming)], {"README.md": "readme"}), ruleset(), index(entries)
    )
    assert concluded(result) == ("non-open-source", naming)


def test_a_file_no_heard_provider_could_read_raises_a_file_item() -> None:
    result = run(evidence({"LICENSE": ["MIT"], "LICENSE.pdf": None}), ruleset())
    assert result["open_items"] == [
        {
            "kind": "file",
            "subject": "LICENSE.pdf",
            "topic": "license",
            "paths": ["LICENSE.pdf"],
            "question": "What license does LICENSE.pdf carry, since no provider that the ruleset hears could read it?",
        }
    ]


def test_a_file_that_licensee_read_after_scancode_failed_is_read() -> None:
    document = evidence({"LICENSE": None}, licensee={"LICENSE": ["MIT"]})
    assert concluded(run(document, ruleset())) == ("permissive", "MIT")


def test_a_declared_reading_of_an_unread_file_closes_it() -> None:
    document = evidence({"LICENSE": ["MIT"], "LICENSE.pdf": None}, [declared("r1", ["LICENSE.pdf"], "Apache-2.0")])
    result = run(document, ruleset())
    assert (result["status"], concluded(result)) == ("determined", ("permissive", "Apache-2.0 AND MIT"))


def test_a_file_that_is_not_counted_raises_no_file_item() -> None:
    document = evidence({"LICENSE": ["MIT"], "docs/LICENSE.pdf": None}, [role("r1", "docs", "docs")])
    assert run(document, ruleset())["open_items"] == []


def test_a_silent_license_file_raises_a_silent_file_item() -> None:
    result = run(evidence({"LICENSE": ["MIT"], "NOTICE": []}), ruleset())
    assert result["open_items"] == [
        {
            "kind": "file",
            "subject": "NOTICE",
            "topic": "license",
            "paths": ["NOTICE"],
            "question": "What license does NOTICE carry, since no provider that the ruleset hears found one in it?",
        }
    ]


def test_a_silent_license_file_alone_also_raises_the_no_license_item() -> None:
    result = run(evidence({"LICENSE": []}), ruleset())
    assert items(result) == [("file", "LICENSE", "license"), ("license", "NONE", "license")]
    assert result["open_items"][1]["paths"] == ["LICENSE"]


def test_a_readme_with_only_excluded_detections_is_not_silent_and_has_no_candidate() -> None:
    document = evidence(
        {"README.md": [Det("MIT", "excluded")]},
        [declared("r1", ["README.md"], "MIT")],
        kinds={"README.md": "readme"},
    )
    result = run(document, ruleset())
    assert result["open_items"] == [
        {
            "kind": "license",
            "subject": "NONE",
            "topic": "license",
            "paths": ["README.md"],
            "question": "The project declares no license in the files that declare it; which license applies to it?",
        }
    ]


def test_no_declaring_file_raises_the_no_license_item_with_no_paths() -> None:
    result = run(evidence({}), ruleset())
    assert items(result) == [("license", "NONE", "license")]
    assert result["open_items"][0]["paths"] == []


# Unknown texts.


def test_an_unknown_license_is_the_text_of_the_match_that_carries_it() -> None:
    notice = "d" * 64
    detection = Det(
        f"MIT AND {UNKNOWN_REFERENCE}",
        matches=[match("MIT", "README.md", "e" * 64, (1, 1)), match(UNKNOWN_REFERENCE, "README.md", notice, (3, 3))],
    )
    result = run(evidence({"README.md": [detection]}, kinds={"README.md": "readme"}), ruleset())
    assert [e["subject"] for e in result["licenses"]] == [
        {"kind": "license", "license": "MIT"},
        {"kind": "text", "text_sha256": notice},
    ]
    assert items(result) == [("text", notice, "open-source")]


def test_an_unknown_license_carried_by_several_matches_is_one_digest_of_their_texts() -> None:
    first, second = "1" * 64, "2" * 64
    detection = Det(
        UNKNOWN_REFERENCE,
        matches=[match(UNKNOWN_REFERENCE, "README.md", second, (9, 9)), match(UNKNOWN_REFERENCE, "README.md", first, (2, 2))],
    )
    result = run(evidence({"README.md": [detection]}, kinds={"README.md": "readme"}), ruleset())
    assert [e["subject"]["text_sha256"] for e in result["licenses"]] == [digest([first, second])]


def test_an_unknown_license_no_match_carries_is_the_text_of_the_detection() -> None:
    detection = Det(UNKNOWN_REFERENCE, matches=[match("Apache-2.0", "COPYING")], text="f" * 64)
    result = run(evidence({"LICENSE": [detection], "COPYING": ["Apache-2.0"]}), ruleset())
    assert {e["subject"].get("text_sha256") for e in result["licenses"]} == {None, "f" * 64}


def test_only_the_identifiers_that_the_evidence_marks_are_unknown() -> None:
    result = run(evidence({"LICENSE": [UNKNOWN_REFERENCE]}, unknown=()), ruleset())
    assert [e["subject"] for e in result["licenses"]] == [{"kind": "license", "license": UNKNOWN_REFERENCE}]


def test_a_pair_with_an_unknown_part_is_a_text() -> None:
    result = run(evidence({"LICENSE": [f"GPL-2.0-only WITH {UNKNOWN_REFERENCE}"]}), ruleset())
    assert [e["subject"] for e in result["licenses"]] == [{"kind": "text", "text_sha256": text_of("LICENSE")}]


def test_digest_of_digests() -> None:
    assert digest(["a" * 64]) == digest(["a" * 64, "a" * 64]) == "a" * 64
    assert digest(["a" * 64, "b" * 64, "a" * 64]) == hashlib.sha256(("a" * 64 + "\n" + "b" * 64).encode()).hexdigest()


def test_a_choice_with_an_open_text_is_decided_and_the_text_is_not_listed() -> None:
    result = run(evidence({"LICENSE": [f"GPL-2.0-only OR {UNKNOWN_REFERENCE}"]}), ruleset())
    text = text_of("LICENSE")
    assert concluded(result) == ("strong", f"GPL-2.0-only OR LicenseRef-sha256-{text}")
    assert result["open_items"] == []
    assert subject(result, text)["answers"]["open-source"] == {"answer": None, "decided_by": None}


# Nameability.


@pytest.mark.parametrize(
    ("expression", "deprecated", "not_nameable"),
    [
        ("MIT", (), False),
        ("GPL-3.0", ("GPL-3.0",), True),
        ("LicenseRef-scancode-commercial-license", (), False),
        ("LicenseRef-Harbor", (), True),
        ("Unlisted-1.0", (), True),
        (f"LicenseRef-sha256-{'9' * 64}", (), True),
        (f"LicenseRef-sha256-{text_of('LICENSE')}", (), False),
        ("LicenseRef-scancode-only-detected", (), False),
    ],
)
def test_a_reading_that_writes_a_name_it_may_not_write_does_not_apply(
    expression: str, deprecated: tuple[str, ...], not_nameable: bool
) -> None:
    entries = {**ENTRIES, ("spdx", "GPL-3.0"): "osi-approved", ("scancode", "GPL-3.0"): "Copyleft"}
    files: dict[str, Sequence[Found] | None] = {"LICENSE": None, "NOTICE": ["LicenseRef-scancode-only-detected"]}
    ruleset_doc = ruleset()
    ruleset_doc["combination"]["roles"]["docs"] = "ignore"
    readings = [declared("r1", ["LICENSE"], expression), role("r2", "NOTICE", "docs")]
    result = run(evidence(files, readings), ruleset_doc, index(entries, deprecated=deprecated))
    assert (("file", "LICENSE", "license") in items(result)) == not_nameable


@pytest.mark.parametrize(
    ("name", "marked_by_evidence", "reason"),
    [
        (UNKNOWN_REFERENCE, True, "unknown"),
        (UNKNOWN_REFERENCE, False, "unknown"),
        ("LicenseRef-scancode-only-detected", True, "unknown"),
        ("LicenseRef-scancode-only-detected", False, None),
    ],
)
def test_an_unknown_identifier_is_not_nameable_even_where_a_provider_reported_it(
    name: str, marked_by_evidence: bool, reason: str | None
) -> None:
    document = evidence({"LICENSE": [name]}, unknown=(name,) if marked_by_evidence else ())
    court = Court(ev.Evidence.from_json(document), rs.Ruleset.from_json(ruleset()), index())
    assert court.why_not_nameable(name) == reason


def test_a_reading_that_writes_an_unknown_identifier_does_not_apply() -> None:
    document = evidence({"LICENSE": [UNKNOWN_REFERENCE]}, [declared("r1", ["LICENSE"], UNKNOWN_REFERENCE)])
    court = Court(ev.Evidence.from_json(document), rs.Ruleset.from_json(ruleset()), index())
    [state] = court.files().values()
    assert state.declared is None and state.unapplied == Unapplied("r1", (), ((UNKNOWN_REFERENCE, "unknown"),))
    assert state.licenses == {spdx.Text(text_of("LICENSE"))}


def test_a_deprecated_identifier_that_a_provider_reported_is_classified_like_any_other() -> None:
    entries = {**ENTRIES, ("spdx", "GPL-3.0"): "osi-approved", ("scancode", "GPL-3.0"): "Copyleft"}
    document = evidence({"LICENSE": []}, licensee={"LICENSE": ["GPL-3.0"]})
    assert concluded(run(document, ruleset(), index(entries, deprecated={"GPL-3.0"}))) == ("strong", "GPL-3.0")


def test_without_an_spdx_source_a_reading_writes_only_the_spdx_identifiers_detected() -> None:
    entries = {k: v for k, v in ENTRIES.items() if k[0] != "spdx"}
    document = evidence({"LICENSE": None, "COPYING": ["Apache-2.0"]}, [declared("r1", ["LICENSE"], "MIT")])
    assert ("file", "LICENSE", "license") in items(run(document, ruleset(), index(entries)))
    document = evidence({"LICENSE": None, "COPYING": ["Apache-2.0"]}, [declared("r1", ["LICENSE"], "Apache-2.0")])
    assert ("file", "LICENSE", "license") not in items(run(document, ruleset(), index(entries)))


# Exceptions and walks.

GCC_RUNTIME = "GPL-3.0-only WITH GCC-exception-3.1"
WALK_ENTRIES: dict[tuple[str, str], str] = {
    ("spdx", "GPL-2.0-only"): "osi-approved",
    ("scancode", "GPL-2.0-only"): "Copyleft",
    ("scancode", GPL_CLASSPATH): "Copyleft Limited",
    ("spdx", "GPL-3.0-only"): "osi-approved",
    ("scancode", GCC_RUNTIME): "Copyleft Limited",
}
Answers = dict[str, tuple[str | None, str | None]]
WALK_POLICIES: dict[str, tuple[list[str], Answers, Answers]] = {
    "pair": (["pair"], {"open-source": (None, None)}, {"open-source": (None, None)}),
    "base": (
        ["base"],
        {"open-source": ("yes", "base"), "copyleft": ("strong", "base")},
        {"open-source": ("yes", "base"), "copyleft": (None, None)},
    ),
    "pair then base": (
        ["pair", "base"],
        {"open-source": ("yes", "base"), "copyleft": ("weak", "pair")},
        {"open-source": ("yes", "base"), "copyleft": ("weak", "pair")},
    ),
    "base then pair": (
        ["base", "pair"],
        {"open-source": ("yes", "base"), "copyleft": ("strong", "base")},
        {"open-source": ("yes", "base"), "copyleft": ("weak", "pair")},
    ),
}


def _answers(result: dict[str, Any], name: str) -> Answers:
    return {q: (a["answer"], a.get("walk")) for q, a in subject(result, name)["answers"].items()}


@pytest.mark.parametrize(("walks", "classpath", "gcc"), WALK_POLICIES.values(), ids=WALK_POLICIES.keys())
def test_exception_walks(walks: list[str], classpath: Answers, gcc: Answers) -> None:
    document = ruleset()
    document["combination"]["exceptions"]["walks"] = walks
    result = run(evidence({"LICENSE": [GPL_CLASSPATH, GCC_RUNTIME]}), document, index(WALK_ENTRIES))
    assert _answers(result, GPL_CLASSPATH) == classpath
    assert _answers(result, GCC_RUNTIME) == gcc


CLASSPATH = "Classpath-exception-2.0"


@pytest.mark.parametrize(
    "files",
    [
        {"LICENSE": [f"MIT AND {CLASSPATH}"]},
        {"LICENSE": [f"MIT OR {CLASSPATH}"]},
        {"LICENSE": ["MIT"], "NOTICE": [CLASSPATH]},
    ],
)
def test_a_bare_exception_is_dropped(files: Mapping[str, Sequence[Found] | None]) -> None:
    result = run(evidence(files), ruleset(), index(exceptions={CLASSPATH}))
    assert [entry["subject"] for entry in result["licenses"]] == [{"kind": "license", "license": "MIT"}]
    assert concluded(result) == ("permissive", "MIT")


def test_a_bare_exception_alone_leaves_no_license() -> None:
    result = run(evidence({"LICENSE": [CLASSPATH]}), ruleset(), index(exceptions={CLASSPATH}))
    assert result["licenses"] == []
    assert items(result) == [("license", "NONE", "license")]


def test_a_declared_reading_names_a_bare_exception_which_is_dropped_after_it() -> None:
    files: dict[str, Sequence[Found] | None] = {"LICENSE": [CLASSPATH]}
    omitting = run(evidence(files, [declared("r1", ["LICENSE"], "MIT")]), ruleset(), index(exceptions={CLASSPATH}))
    assert concluded(omitting) == (None, None)
    naming = evidence(files, [declared("r1", ["LICENSE"], f"{CLASSPATH} AND MIT")])
    assert concluded(run(naming, ruleset(), index(exceptions={CLASSPATH}))) == ("permissive", "MIT")


def test_an_exception_after_with_stays_in_its_pair() -> None:
    result = run(evidence({"LICENSE": [GPL_CLASSPATH]}), ruleset(), index(WALK_ENTRIES, exceptions={CLASSPATH}))
    assert [entry["subject"]["license"] for entry in result["licenses"]] == [GPL_CLASSPATH]
    assert concluded(result) == ("weak", GPL_CLASSPATH)


# Order independence, the command line, and warnings.


def _reordered(value: object, rng: random.Random) -> object:
    """Return a copy of a JSON value with the keys of every object in random order and every array kept in order."""
    if isinstance(value, dict):
        entries = list(cast(dict[str, object], value).items())
        rng.shuffle(entries)
        return {k: _reordered(v, rng) for k, v in entries}
    if isinstance(value, list):
        return [_reordered(v, rng) for v in cast(list[object], value)]
    return value


def test_the_determination_does_not_depend_on_the_order_of_files_findings_and_providers() -> None:
    document = evidence(
        {"LICENSE-MIT": ["MIT"], "LICENSE-APACHE": ["Apache-2.0"], "vendor/LICENSE": [UNKNOWN_REFERENCE, GPL_CLASSPATH]},
        [declared("r1", ["LICENSE-MIT", "LICENSE-APACHE"], "MIT OR Apache-2.0")],
        licensee={"LICENSE-MIT": ["MIT"]},
    )
    outputs: set[bytes] = set()
    for seed in range(5):
        rng = random.Random(seed)
        shuffled = copy.deepcopy(document)
        for member in ("files", "findings", "providers"):
            rng.shuffle(shuffled[member])
        outputs.add(canonical.dumps(run(cast(dict[str, Any], _reordered(shuffled, rng)), ruleset())))
    assert len(outputs) == 1


def test_warns_when_the_scancode_versions_of_evidence_and_ruleset_differ() -> None:
    document = ev.Evidence.from_json(evidence({"LICENSE": ["MIT"]}))
    ruleset_doc = ruleset()
    assert version_skew(document, rs.Ruleset.from_json(ruleset_doc)) != []
    ruleset_doc["sources"]["scancode"]["version"] = "33.0.0"
    assert version_skew(document, rs.Ruleset.from_json(ruleset_doc)) == []
    del ruleset_doc["sources"]["scancode"]
    ruleset_doc["authorities"]["open-source"]["order"] = ruleset_doc["authorities"]["open-source"]["order"][:2]
    ruleset_doc["authorities"]["copyleft"]["order"] = []
    assert version_skew(document, rs.Ruleset.from_json(ruleset_doc)) == []


def test_the_determination_cites_the_digests_of_its_inputs() -> None:
    document = evidence({"LICENSE": ["MIT"]})
    result = run(document, ruleset())
    assert result["evidence"]["sha256"] == canonical.sha256(ev.Evidence.from_json(document).to_json())
    assert result["ruleset"]["sha256"] == canonical.sha256(ruleset())


def test_cli_writes_to_standard_output_and_warns_on_a_version_skew(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsysbinary: pytest.CaptureFixture[bytes]
) -> None:
    canonical.write(tmp_path / "evidence.json", evidence({"LICENSE": ["MIT"]}))
    canonical.write(tmp_path / "ruleset.json", ruleset())
    monkeypatch.setattr(sourcedata, "open_index", opener(index()))
    assert cli.main(["determine", str(tmp_path / "evidence.json"), "--ruleset", str(tmp_path / "ruleset.json")]) == cli.EXIT_OK
    captured = capsysbinary.readouterr()
    determination = dt.Determination.from_json(canonical.loads(captured.out))
    assert (determination.status, determination.concluded_class) == ("determined", "permissive")
    assert b"warning" in captured.err


def test_cli_exit_status(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    evidence_path = tmp_path / "evidence.json"
    ruleset_path = tmp_path / "ruleset.json"
    canonical.write(evidence_path, evidence({"LICENSE": ["MIT"]}))
    canonical.write(ruleset_path, ruleset())
    argv = ["determine", str(evidence_path), "--ruleset", str(ruleset_path)]

    assert cli.main(argv) == cli.EXIT_UNAVAILABLE
    assert "cannot read the data" in capsys.readouterr().err

    monkeypatch.setattr(sourcedata, "open_index", opener(index()))
    covering = ruleset()
    covering["defaults"].append(default({"license": "MIT"}, "copyleft", "weak"))
    canonical.write(ruleset_path, covering)
    assert cli.main(argv) == cli.EXIT_INVALID
    assert "covers what an authority answers" in capsys.readouterr().err

    canonical.write(ruleset_path, {**ruleset(), "name": "Not A Name"})
    assert cli.main(argv) == cli.EXIT_INVALID
    assert "/name" in capsys.readouterr().err


def test_the_reference_ruleset_digest_is_the_one_the_specification_gives() -> None:
    reference = Path(__file__).parent.parent / "src" / "license_classification" / "configs" / "ruleset.json"
    assert canonical.sha256(json.loads(reference.read_bytes())) == (
        "04ac7b419d85453d1f266a9b0c63d3c2609a32d5fa29722ff2a7921ce0d96aef"
    )
