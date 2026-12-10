import copy
import json
import os
import random
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

import pytest

from license_classification import canonical, cli, configs, schema, sourcedata
from license_classification import determination as dt
from license_classification import evidence as ev
from license_classification import ruleset as rs
from license_classification.determine import determine
from tests import helpers

REPOSITORY = "https://github.com/example/project"
TEXT = "c" * 64
GPL_CLASSPATH = "GPL-2.0-only WITH Classpath-exception-2.0"
WIDGET_EVIDENCE = Path(__file__).parent / "fixtures" / "determine" / "evidence.json"


class FakeIndex:
    """A source index over a fixed table of (source, license) entries."""

    def __init__(self, entries: Mapping[tuple[str, str], str], exceptions: Collection[tuple[str, str]] = ()) -> None:
        self.entries = dict(entries)
        self.exceptions = set(exceptions)

    def lookup(self, source: str, license_id: str) -> str | None:
        return self.entries.get((source, license_id))

    def is_exception(self, source: str, license_id: str) -> bool:
        return (source, license_id) in self.exceptions


def _opener(entries: Mapping[tuple[str, str], str]) -> Callable[[rs.Ruleset, Path | None], sourcedata.SourceIndex]:
    def open_index(ruleset: rs.Ruleset, root: Path | None = None) -> sourcedata.SourceIndex:
        return FakeIndex(entries)

    return open_index


ENTRIES: dict[tuple[str, str], str] = {
    ("spdx", "MIT"): "osi-approved",
    ("scancode", "MIT"): "Permissive",
    ("spdx", "Apache-2.0"): "osi-approved",
    ("scancode", "Apache-2.0"): "Permissive",
    ("spdx", "GPL-2.0-only"): "osi-approved",
    ("scancode", "GPL-2.0-only"): "Copyleft",
    ("spdx", "MPL-2.0"): "osi-approved",
    ("scancode", "MPL-2.0"): "Copyleft Limited",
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
    """Return a ruleset that asks whether a license is open source and, if so, how strong its copyleft is."""
    return {
        "schema_version": 1,
        "name": "test",
        "version": "1.0.0",
        "sources": {
            "spdx": _source("SPDX", "spdx-license-list", ["osi-approved", "listed"]),
            "fsf": _source("FSF", "fsf-api", ["libre", "nonfree"]),
            "scancode": _source(
                "ScanCode", "scancode-licensedb", ["Permissive", "Copyleft", "Copyleft Limited", "Public Domain", "Proprietary Free"]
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
                    {"source": "scancode", "map": {"Proprietary Free": "no", "Permissive": "yes", "Copyleft": "yes"}},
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


Detection = str | tuple[str, str]


def unknown(text_sha256: str) -> Detection:
    """Return an unknown-text detection for evidence()."""
    return ("unknown", text_sha256)


def evidence(
    files: Mapping[str, tuple[str, Sequence[Detection]]],
    readings: Sequence[dict[str, Any]] = (),
    discovered: Mapping[str, tuple[str, Sequence[Detection]]] | None = None,
    declarations: Mapping[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Return an evidence document with the given declaring files, each with its role and detections, and readings;
    with discovered files, the evidence of a deep scan. A declaring file is a license file unless declarations say
    otherwise."""
    file_docs: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    declared = dict(declarations or {})
    for path, (role, detections) in [*files.items(), *(discovered or {}).items()]:
        entry: dict[str, Any] = {"path": path, "sha256": helpers.SHA_B, "role": role, "role_reason": "from its location"}
        if path in files:
            entry["declaration"] = declared.get(path, helpers.DECLARED_BY_LICENSE)
        file_docs.append(entry)
        found: list[dict[str, Any]] = []
        for detection in detections:
            if isinstance(detection, str):
                found.append({"kind": "license", "expression": detection, "scores": {"score": "100.0"}})
            else:
                found.append({"kind": "unknown", "text_sha256": detection[1], "scores": {"score": "40.0"}})
        findings.append({"path": path, "tool": {"name": "scancode-toolkit", "version": "33.0.0"}, "detections": found})
    document: dict[str, Any] = {
        "schema_version": 1,
        "snapshot": {"repository": REPOSITORY, "commit": helpers.COMMIT, "tree": helpers.TREE},
        "producer": helpers.producer(),
        "tools": [helpers.tool_run(helpers.SCANCODE)],
        "deep": discovered is not None,
        "files": file_docs,
        "findings": findings,
        "readings": list(readings),
    }
    if discovered is not None:
        document["roles_file"] = helpers.record(helpers.ROLES)
    return document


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


def run(
    evidence_doc: dict[str, Any],
    ruleset_doc: dict[str, Any],
    entries: Mapping[tuple[str, str], str] = ENTRIES,
    exceptions: Collection[tuple[str, str]] = (),
) -> dict[str, Any]:
    """Check both documents, apply the ruleset, and return the determination's JSON form after checking it too."""
    schema.check("license-evidence", evidence_doc, "evidence")
    assert ev.consistency_problems(evidence_doc) == []
    schema.check("ruleset", ruleset_doc, "ruleset")
    parsed = rs.Ruleset.from_json(ruleset_doc)
    assert rs.consistency_problems(parsed) == []
    result = determine(ev.Evidence.from_json(evidence_doc), parsed, FakeIndex(entries, exceptions)).to_json()
    schema.check("determination", result, "determination")
    return result


def subject(result: dict[str, Any], name: str) -> dict[str, Any]:
    """Return the entry of a license or text in a determination."""
    for entry in result["licenses"]:
        if entry["subject"].get("license", entry["subject"].get("text_sha256")) == name:
            return cast(dict[str, Any], entry)
    raise AssertionError(f"{name} is not in the determination")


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

    files: Mapping[str, tuple[str, Sequence[Detection]]]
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
    answer = subject(result, "Foo")["answers"]["open-source"]
    assert answer["decided_by"] == by_source("fsf", "libre")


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
    assert entry["answers"]["open-source"]["decided_by"] == by_source("spdx", "osi-approved")
    assert {q: a["walk"] for q, a in entry["answers"].items()} == {"open-source": "base", "copyleft": "base"}
    assert "walk" not in subject(result, "MIT")["answers"]["open-source"]


def _open_question(result: dict[str, Any]) -> None:
    [item] = result["open_items"]
    assert item == {
        "kind": "license",
        "subject": "LicenseRef-scancode-custom",
        "topic": "open-source",
        "paths": ["LICENSE"],
        "question": "Is LicenseRef-scancode-custom an open-source license?",
    }
    assert subject(result, "LicenseRef-scancode-custom")["answers"]["open-source"] == {
        "answer": None,
        "decided_by": None,
    }


def _roles(expected: Mapping[str, list[str]]) -> Callable[[dict[str, Any]], None]:
    def check(result: dict[str, Any]) -> None:
        for role, paths in expected.items():
            assert result["roles"][role]["treatment"] == helpers.treatments()[role]
            assert sorted(result["roles"][role]["settled_by"]) == paths

    return check


def _settled(expected: Mapping[str, tuple[str, dict[str, str]]]) -> Callable[[dict[str, Any]], None]:
    def check(result: dict[str, Any]) -> None:
        for path, (role, settlement) in expected.items():
            assert result["roles"][role]["settled_by"][path] == settlement

    return check


def _excluded_role(result: dict[str, Any]) -> None:
    _roles({"project": ["LICENSE"], "test": ["test/LICENSE"]})(result)
    assert [e["subject"]["license"] for e in result["licenses"]] == ["MIT"]


def _text_question(result: dict[str, Any]) -> None:
    [item] = result["open_items"]
    assert item["question"] == f"Is the license text with SHA-256 {TEXT} an open-source license?"
    assert item["paths"] == ["vendor/codec/LICENSE"]


CASES: dict[str, Case] = {
    "first-applicable, where a later source that disagrees has no effect": Case(
        files={"LICENSE": ("project", ["Foo"])},
        entries={("spdx", "Foo"): "osi-approved", ("fsf", "Foo"): "nonfree", ("scancode", "Foo"): "Permissive"},
        concluded=("permissive", "Foo"),
        check=_first_applicable,
    ),
    "unmapped value falls through to the next source": Case(
        files={"LICENSE": ("project", ["Foo"])},
        entries={("spdx", "Foo"): "listed", ("fsf", "Foo"): "libre", ("scancode", "Foo"): "Public Domain"},
        concluded=("permissive", "Foo"),
        check=_unmapped_falls_through,
    ),
    "question gated by ask_when is not asked": Case(
        files={"LICENSE": ("project", ["Foo"])},
        entries={("fsf", "Foo"): "nonfree", ("scancode", "Foo"): "Copyleft"},
        concluded=("non-open-source", "Foo"),
        check=_not_asked,
    ),
    "defaults answer where no source does": Case(
        files={"LICENSE": ("project", ["LicenseRef-scancode-custom"])},
        edit=with_defaults(
            default({"license": "LicenseRef-scancode-custom"}, "open-source", "yes", id="os"),
            default({"license": "LicenseRef-scancode-custom"}, "copyleft", "none", id="cl"),
        ),
        concluded=("permissive", "LicenseRef-scancode-custom"),
        check=_decided_by_defaults,
    ),
    "a pair no source lists takes the answers for its base license": Case(
        files={"LICENSE": ("project", [GPL_CLASSPATH, "MIT"])},
        concluded=("strong", f"{GPL_CLASSPATH} AND MIT"),
        check=_pair_takes_base_class,
    ),
    "OR takes the least restrictive class": Case(
        files={"LICENSE": ("project", ["MIT OR GPL-2.0-only"])},
        concluded=("permissive", "GPL-2.0-only OR MIT"),
    ),
    "AND takes the most restrictive class": Case(
        files={"LICENSE": ("project", ["MPL-2.0 AND MIT"])},
        concluded=("weak", "MIT AND MPL-2.0"),
    ),
    "the ruleset chooses how OR combines": Case(
        files={"LICENSE": ("project", ["MIT OR GPL-2.0-only"])},
        edit=edit(("combination/or", "most-restrictive")),
        concluded=("strong", "GPL-2.0-only OR MIT"),
    ),
    "files combine with AND": Case(
        files={"LICENSE": ("project", ["MIT"]), "src/LICENSE": ("project", ["MPL-2.0", "MIT"])},
        concluded=("weak", "MIT AND MPL-2.0"),
        check=_roles({"project": ["LICENSE", "src/LICENSE"]}),
    ),
    "an excluded role does not count": Case(
        files={"LICENSE": ("project", ["MIT"]), "test/LICENSE": ("test", ["GPL-2.0-only"])},
        concluded=("permissive", "MIT"),
        check=_excluded_role,
    ),
    "a role reading replaces the scan's role": Case(
        files={"LICENSE": ("project", ["MIT"]), "vendor/x/LICENSE": ("test", ["GPL-2.0-only"])},
        readings=[reading("r1", "role", "2026-12-01", ["vendor/x/LICENSE"], path="vendor/x", role="vendored")],
        concluded=("strong", "GPL-2.0-only AND MIT"),
        check=_settled(
            {
                "vendor/x/LICENSE": ("vendored", {"kind": "reading", "reading": "r1"}),
                "LICENSE": ("project", {"kind": "scan", "reason": "from its location"}),
            }
        ),
    ),
    "the newest role reading wins": Case(
        files={"LICENSE": ("project", ["MIT"]), "vendor/x/LICENSE": ("vendored", ["GPL-2.0-only"])},
        readings=[
            reading("r1", "role", "2026-12-02", ["vendor/x/LICENSE"], path="vendor/x", role="vendored"),
            reading("r2", "role", "2026-12-01", ["vendor/x/LICENSE"], path="vendor/x", role="build"),
            reading("r3", "role", "2026-12-03", ["vendor/x/LICENSE"], path="vendor/x", role="test"),
        ],
        concluded=("permissive", "MIT"),
        check=_roles({"test": ["vendor/x/LICENSE"]}),
    ),
    "a superseded role reading does not count": Case(
        files={"LICENSE": ("project", ["MIT"]), "vendor/x/LICENSE": ("test", ["GPL-2.0-only"])},
        readings=[
            reading("r1", "role", "2026-12-01", ["vendor/x/LICENSE"], path="vendor/x", role="vendored"),
            reading("r2", "note", "2026-12-02", ["vendor/x/LICENSE"], supersedes=["r1"]),
        ],
        concluded=("permissive", "MIT"),
    ),
    "an unclear role is an open item": Case(
        files={"LICENSE": ("project", ["MIT"]), "third_party/LICENSE": ("unclear", ["GPL-2.0-only"])},
        concluded=(None, None),
        open_items=[("role", "third_party/LICENSE", "role")],
        check=_settled({"third_party/LICENSE": ("unclear", {"kind": "scan", "reason": "from its location"})}),
    ),
    "a role reading of unclear is an open item": Case(
        files={"LICENSE": ("project", ["MIT"]), "third_party/LICENSE": ("vendored", ["GPL-2.0-only"])},
        readings=[reading("r1", "role", "2026-12-01", ["third_party/LICENSE"], path="third_party", role="unclear")],
        concluded=(None, None),
        open_items=[("role", "third_party/LICENSE", "role")],
        check=_settled({"third_party/LICENSE": ("unclear", {"kind": "reading", "reading": "r1"})}),
    ),
    "an unknown text is an open item": Case(
        files={"LICENSE": ("project", ["MIT"]), "vendor/codec/LICENSE": ("vendored", [unknown(TEXT)])},
        concluded=(None, None),
        open_items=[("text", TEXT, "open-source")],
        check=_text_question,
    ),
    "a default answers for an unknown text": Case(
        files={"LICENSE": ("project", ["MIT"]), "vendor/codec/LICENSE": ("vendored", [unknown(TEXT)])},
        edit=with_defaults(
            default({"text_sha256": TEXT}, "open-source", "yes", id="os"),
            default({"text_sha256": TEXT}, "copyleft", "weak", id="cl"),
        ),
        concluded=("weak", f"LicenseRef-sha256-{TEXT} AND MIT"),
    ),
    "an unknown text alone is named by its digest": Case(
        files={"LICENSE": ("project", [unknown(TEXT)])},
        edit=with_defaults(default({"text_sha256": TEXT}, "open-source", "no", id="os")),
        concluded=("non-open-source", f"LicenseRef-sha256-{TEXT}"),
    ),
    "a license nothing answers leaves the determination undetermined": Case(
        files={"LICENSE": ("project", ["LicenseRef-scancode-custom"])},
        concluded=(None, None),
        open_items=[("license", "LicenseRef-scancode-custom", "open-source")],
        check=_open_question,
    ),
    "an open question in an excluded role does not count": Case(
        files={"LICENSE": ("project", ["MIT"]), "docs/LICENSE": ("docs", ["LicenseRef-scancode-custom"])},
        concluded=("permissive", "MIT"),
    ),
    "an open question a matching class rule never reaches does not count": Case(
        files={"LICENSE": ("project", ["Foo"])},
        entries={("fsf", "Foo"): "nonfree"},
        edit=edit(("authorities/copyleft/ask_when", {"open-source": ["yes", "no"]})),
        concluded=("non-open-source", "Foo"),
    ),
    "a declared reading states that license files are alternatives": Case(
        files={"LICENSE-MIT": ("project", ["MIT"]), "LICENSE-GPL": ("project", ["GPL-2.0-only"])},
        readings=[
            reading(
                "r1",
                "declared",
                "2026-12-01",
                ["LICENSE-MIT", "LICENSE-GPL"],
                scope=".",
                expression="MIT OR GPL-2.0-only",
            )
        ],
        concluded=("permissive", "GPL-2.0-only OR MIT"),
    ),
    "a declared reading does not cover files it does not cite": Case(
        files={
            "LICENSE-MIT": ("project", ["MIT"]),
            "LICENSE-GPL": ("project", ["GPL-2.0-only"]),
            "vendor/x/COPYING": ("vendored", ["GPL-2.0-only"]),
        },
        readings=[
            reading(
                "r1",
                "declared",
                "2026-12-01",
                ["LICENSE-MIT", "LICENSE-GPL"],
                scope=".",
                expression="MIT OR GPL-2.0-only",
            )
        ],
        concluded=("strong", "GPL-2.0-only AND (GPL-2.0-only OR MIT)"),
    ),
    "a declared reading does not drop a license it does not name": Case(
        files={"LICENSE": ("project", ["MIT AND GPL-2.0-only"])},
        readings=[reading("r1", "declared", "2026-12-01", ["LICENSE"], scope=".", expression="MIT")],
        concluded=("strong", "GPL-2.0-only AND MIT"),
    ),
    "a declared reading citing a file replaces its unknown text": Case(
        files={"COPYING": ("project", ["MIT", unknown(TEXT)])},
        readings=[reading("r1", "declared", "2026-12-01", ["COPYING"], scope=".", expression="MIT AND Apache-2.0")],
        concluded=("permissive", "Apache-2.0 AND MIT"),
    ),
    "a declared reading replacing an unknown text does not drop a detected license": Case(
        files={"COPYING": ("project", ["GPL-2.0-only", unknown(TEXT)])},
        readings=[reading("r1", "declared", "2026-12-01", ["COPYING"], scope=".", expression="MIT")],
        concluded=(None, None),
        open_items=[("text", TEXT, "open-source")],
    ),
    "no license in the counted roles is an open item": Case(
        files={"test/LICENSE": ("test", ["MIT"])},
        concluded=(None, None),
        open_items=[("license", "NONE", "license")],
    ),
}


def _treat(**treatments: str) -> Callable[[dict[str, Any]], None]:
    def edit(document: dict[str, Any]) -> None:
        document["combination"]["roles"].update(treatments)

    return edit


def _treatments(expected: Mapping[str, str]) -> Callable[[dict[str, Any]], None]:
    def check(result: dict[str, Any]) -> None:
        assert {r: result["roles"][r]["treatment"] for r in expected} == dict(expected)

    return check


TREATMENT_CASES: dict[str, Case] = {
    "an ignored role leaves its licenses out": Case(
        files={"LICENSE": ("project", ["MIT"]), "tests/helper.c": ("test", ["GPL-2.0-only"])},
        concluded=("permissive", "MIT"),
        check=_treatments({"test": "ignore", "project": "count"}),
    ),
    "a counted role joins its licenses": Case(
        files={"LICENSE": ("project", ["MIT"]), "tests/helper.c": ("test", ["GPL-2.0-only"])},
        edit=_treat(test="count"),
        concluded=("strong", "GPL-2.0-only AND MIT"),
        check=_treatments({"test": "count"}),
    ),
    "an undetermined treatment raises a role item whatever the role's name": Case(
        files={"LICENSE": ("project", ["MIT"]), "tests/helper.c": ("test", ["GPL-2.0-only"])},
        edit=_treat(test="undetermined"),
        concluded=(None, None),
        open_items=[("role", "tests/helper.c", "role")],
        check=_treatments({"test": "undetermined"}),
    ),
    "a counted unclear role raises no role item": Case(
        files={"LICENSE": ("project", ["MIT"]), "third_party/LICENSE": ("unclear", ["GPL-2.0-only"])},
        edit=_treat(unclear="count"),
        concluded=("strong", "GPL-2.0-only AND MIT"),
    ),
    "an ignored unclear role raises no role item": Case(
        files={"LICENSE": ("project", ["MIT"]), "third_party/LICENSE": ("unclear", ["GPL-2.0-only"])},
        edit=_treat(unclear="ignore"),
        concluded=("permissive", "MIT"),
    ),
    "a role reading to an ignored role settles an undetermined file": Case(
        files={"LICENSE": ("project", ["MIT"]), "third_party/LICENSE": ("unclear", ["GPL-2.0-only"])},
        readings=[reading("r1", "role", "2026-12-01", ["third_party/LICENSE"], path="third_party", role="optional")],
        concluded=("permissive", "MIT"),
        check=_settled({"third_party/LICENSE": ("optional", {"kind": "reading", "reading": "r1"})}),
    ),
    "with every file undetermined, the no-license item has no paths": Case(
        files={"LICENSE": ("project", ["MIT"])},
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
    result = run(evidence(case.files, case.readings), document, case.entries)
    assert (result["concluded"]["class"], result["concluded"]["expression"]) == case.concluded
    assert [(i["kind"], i["subject"], i["topic"]) for i in result["open_items"]] == list(case.open_items)
    assert result["status"] == ("undetermined" if case.open_items else "determined")
    if case.check is not None:
        case.check(result)


def _unreadable(path: str, files: Mapping[str, tuple[str, Sequence[Detection]]]) -> dict[str, Any]:
    document = evidence(files)
    [entry] = [f for f in document["files"] if f["path"] == path]
    entry["errors"] = [{"tool": {"name": "scancode-toolkit", "version": "33.0.0"}, "message": "timeout"}]
    return document


def test_a_counted_file_a_tool_could_not_read_is_an_open_item() -> None:
    result = run(_unreadable("src/big.c", {"LICENSE": ("project", ["MIT"]), "src/big.c": ("project", [])}), ruleset())
    assert result["status"] == "undetermined"
    assert result["concluded"] == {"class": None, "expression": None}
    assert result["open_items"] == [
        {
            "kind": "file",
            "subject": "src/big.c",
            "topic": "license",
            "paths": ["src/big.c"],
            "question": "What license does src/big.c carry, since scancode-toolkit could not read it?",
        }
    ]
    assert [e["subject"]["license"] for e in result["licenses"]] == ["MIT"]


def test_only_a_counted_file_a_tool_could_not_read_raises_a_file_item() -> None:
    files: dict[str, tuple[str, Sequence[Detection]]] = {
        "LICENSE": ("project", ["MIT"]),
        "x/big.c": ("unclear", []),
        "t/big.c": ("test", []),
    }
    document = _unreadable("x/big.c", files)
    [entry] = [f for f in document["files"] if f["path"] == "t/big.c"]
    entry["errors"] = [{"tool": {"name": "scancode-toolkit", "version": "33.0.0"}, "message": "timeout"}]
    result = run(document, ruleset())
    assert [(i["kind"], i["subject"]) for i in result["open_items"]] == [("role", "x/big.c")]


def test_a_declared_reading_of_a_file_a_tool_could_not_read_closes_it() -> None:
    document = _unreadable("src/big.c", {"LICENSE": ("project", ["MIT"]), "src/big.c": ("project", [])})
    document["readings"] = [
        reading("r1", "declared", "2026-12-01", ["src/big.c"], scope="src/big.c", expression="Apache-2.0")
    ]
    result = run(document, ruleset())
    assert result["open_items"] == []
    assert (result["status"], result["concluded"]) == (
        "determined",
        {"class": "permissive", "expression": "Apache-2.0 AND MIT"},
    )


def test_a_declared_reading_contradicting_what_a_tool_found_leaves_an_unread_file_open() -> None:
    document = _unreadable("src/big.c", {"LICENSE": ("project", ["MIT"]), "src/big.c": ("project", ["GPL-2.0-only"])})
    document["readings"] = [reading("r1", "declared", "2026-12-01", ["src/big.c"], scope="src/big.c", expression="MIT")]
    result = run(document, ruleset())
    assert result["status"] == "undetermined"
    assert ("file", "src/big.c") in [(item["kind"], item["subject"]) for item in result["open_items"]]


def test_a_declared_reading_not_citing_an_unread_file_leaves_it_open() -> None:
    document = _unreadable("src/big.c", {"LICENSE": ("project", ["MIT"]), "src/big.c": ("project", [])})
    document["readings"] = [reading("r1", "declared", "2026-12-01", ["LICENSE"], scope=".", expression="MIT")]
    result = run(document, ruleset())
    assert result["status"] == "undetermined"
    assert [(item["kind"], item["subject"]) for item in result["open_items"]] == [("file", "src/big.c")]


def test_an_excluded_file_a_tool_could_not_read_does_not_count() -> None:
    result = run(_unreadable("test/big.c", {"LICENSE": ("project", ["MIT"]), "test/big.c": ("test", [])}), ruleset())
    assert (result["status"], result["concluded"]) == ("determined", {"class": "permissive", "expression": "MIT"})
    assert result["open_items"] == []


def test_same_evidence_reinterpreted_under_another_authority_order() -> None:
    files = evidence({"LICENSE": ("project", ["Foo"])})
    entries = {("spdx", "Foo"): "osi-approved", ("fsf", "Foo"): "nonfree", ("scancode", "Foo"): "Permissive"}
    osi_first = ruleset()
    fsf_first = ruleset()
    order = fsf_first["authorities"]["open-source"]["order"]
    order[0], order[1] = order[1], order[0]
    assert run(files, osi_first, entries)["concluded"]["class"] == "permissive"
    assert run(files, fsf_first, entries)["concluded"]["class"] == "non-open-source"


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
    result = run(evidence({"LICENSE": ("project", [GPL_CLASSPATH, GCC_RUNTIME])}), document, WALK_ENTRIES)
    assert _answers(result, GPL_CLASSPATH) == classpath
    assert _answers(result, GCC_RUNTIME) == gcc


def test_the_answering_walk_records_the_source_that_decided() -> None:
    entries = {**WALK_ENTRIES, ("spdx", GPL_CLASSPATH): "listed", ("fsf", GPL_CLASSPATH): "libre"}
    result = run(evidence({"LICENSE": ("project", [GPL_CLASSPATH])}), ruleset(), entries)
    answer = subject(result, GPL_CLASSPATH)["answers"]["open-source"]
    assert answer == {"answer": "yes", "walk": "pair", "decided_by": by_source("fsf", "libre")}


CLASSPATH = "Classpath-exception-2.0"
BARE_ENTRIES = {**ENTRIES, ("spdx", "MIT"): "osi-approved", ("scancode", "MIT"): "Permissive"}


def _concluded(result: dict[str, Any]) -> tuple[str | None, str | None]:
    return result["concluded"]["class"], result["concluded"]["expression"]


@pytest.mark.parametrize(
    "files",
    [
        {"LICENSE": ("project", [f"MIT AND {CLASSPATH}"])},
        {"LICENSE": ("project", [f"MIT OR {CLASSPATH}"])},
        {"LICENSE": ("project", [f"({CLASSPATH} OR {CLASSPATH}) AND MIT"])},
        {"LICENSE": ("project", ["MIT"]), "NOTICE": ("project", [CLASSPATH])},
    ],
)
def test_a_bare_exception_is_dropped(files: Mapping[str, tuple[str, Sequence[Detection]]]) -> None:
    result = run(evidence(files), ruleset(), BARE_ENTRIES, {("spdx", CLASSPATH)})
    assert [entry["subject"] for entry in result["licenses"]] == [{"kind": "license", "license": "MIT"}]
    assert _concluded(result) == ("permissive", "MIT")


def test_a_bare_exception_alone_leaves_no_license() -> None:
    result = run(evidence({"LICENSE": ("project", [CLASSPATH])}), ruleset(), BARE_ENTRIES, {("scancode", CLASSPATH)})
    assert result["licenses"] == []
    assert [(item["kind"], item["subject"]) for item in result["open_items"]] == [("license", "NONE")]


def test_an_exception_no_source_names_is_classified_as_a_license() -> None:
    result = run(evidence({"LICENSE": ("project", [f"MIT AND {CLASSPATH}"])}), ruleset(), BARE_ENTRIES)
    assert {"kind": "license", "license": CLASSPATH} in [entry["subject"] for entry in result["licenses"]]


def test_an_exception_after_with_stays_in_its_pair() -> None:
    result = run(evidence({"LICENSE": ("project", [GPL_CLASSPATH])}), ruleset(), WALK_ENTRIES, {("spdx", CLASSPATH)})
    assert [entry["subject"]["license"] for entry in result["licenses"]] == [GPL_CLASSPATH]
    assert _concluded(result) == ("weak", GPL_CLASSPATH)


ON_PAIR = default({"license": GPL_CLASSPATH}, "open-source", "no", id="on-pair")
ON_BASE = default({"license": "GPL-2.0-only"}, "open-source", "no", id="on-base")
BASE_ANSWERS = {("spdx", "GPL-2.0-only"): "osi-approved"}
PAIR_ANSWERS = {("scancode", GPL_CLASSPATH): "Permissive"}
WalkDefaults = tuple[list[str], dict[tuple[str, str], str], list[dict[str, Any]], tuple[str | None, ...]]
DEFAULTS_IN_WALKS: dict[str, WalkDefaults] = {
    "a default on the pair decides before the base walk": (
        ["pair", "base"], BASE_ANSWERS, [ON_PAIR], ("no", "pair", "on-pair")
    ),
    "the base walk decides before a default on the pair": (
        ["base", "pair"], BASE_ANSWERS, [ON_PAIR], ("yes", "base", "spdx")
    ),
    "a default on the base license decides after the pair walk": (
        ["pair", "base"], {}, [ON_BASE], ("no", "base", "on-base")
    ),
    "a default on the base license decides before the pair walk": (
        ["base", "pair"], PAIR_ANSWERS, [ON_BASE], ("no", "base", "on-base")
    ),
    "the pair walk decides before a default on the base license": (
        ["pair", "base"], PAIR_ANSWERS, [ON_BASE], ("yes", "pair", "scancode")
    ),
    "a default on the base license is not consulted without a base walk": (
        ["pair"], {}, [ON_BASE], (None, None, None)
    ),
    "of two defaults the first walk's decides": (
        ["base", "pair"], {}, [ON_PAIR, {**ON_BASE, "answer": "yes"}], ("yes", "base", "on-base")
    ),
}


@pytest.mark.parametrize(
    ("walks", "entries", "defaults", "expected"), DEFAULTS_IN_WALKS.values(), ids=DEFAULTS_IN_WALKS.keys()
)
def test_defaults_follow_the_walk_of_their_subject(
    walks: list[str],
    entries: dict[tuple[str, str], str],
    defaults: list[dict[str, Any]],
    expected: tuple[str | None, ...],
) -> None:
    document = ruleset()
    document["combination"]["exceptions"]["walks"] = walks
    document["defaults"] = defaults
    result = run(evidence({"LICENSE": ("project", [GPL_CLASSPATH])}), document, entries)
    answer = subject(result, GPL_CLASSPATH)["answers"]["open-source"]
    decided_by: dict[str, Any] = answer["decided_by"] or {}
    assert (answer["answer"], answer.get("walk"), decided_by.get("default", decided_by.get("source"))) == expected


def _reordered(value: object, rng: random.Random) -> object:
    """Return a copy of a JSON value with the keys of every object in random order and every array kept in order."""
    if isinstance(value, dict):
        items = list(cast(dict[str, object], value).items())
        rng.shuffle(items)
        return {k: _reordered(v, rng) for k, v in items}
    if isinstance(value, list):
        return [_reordered(v, rng) for v in cast(list[object], value)]
    return value


def _rich_inputs() -> tuple[dict[str, Any], dict[str, Any]]:
    files: dict[str, tuple[str, Sequence[Detection]]] = {
        "LICENSE-MIT": ("project", ["MIT"]),
        "LICENSE-APACHE": ("project", ["Apache-2.0"]),
        "src/a/LICENSE": ("project", ["MPL-2.0 AND MIT", "MIT"]),
        "vendor/codec/LICENSE": ("vendored", [unknown(TEXT), GPL_CLASSPATH]),
        "third_party/LICENSE": ("unclear", ["LicenseRef-scancode-custom"]),
        "docs/LICENSE": ("docs", ["Foo"]),
    }
    readings = [
        reading("r1", "declared", "2026-12-01", ["LICENSE-MIT", "LICENSE-APACHE"], scope=".", expression="MIT OR Apache-2.0"),
        reading("r2", "role", "2026-12-02", ["docs/LICENSE"], path="docs", role="assets"),
    ]
    entries_ruleset = ruleset()
    entries_ruleset["defaults"].append(default({"text_sha256": TEXT}, "open-source", "yes", id="text-os"))
    return evidence(files, readings), entries_ruleset


def test_byte_identical_for_shuffled_files_and_reordered_keys(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    evidence_doc, ruleset_doc = _rich_inputs()
    entries = {**ENTRIES, ("fsf", "Foo"): "libre"}
    monkeypatch.setattr(sourcedata, "open_index", _opener(entries))
    outputs: list[bytes] = []
    for seed in range(5):
        rng = random.Random(seed)
        shuffled = copy.deepcopy(evidence_doc)
        rng.shuffle(shuffled["files"])
        rng.shuffle(shuffled["findings"])
        directory = tmp_path / str(seed)
        directory.mkdir()
        (directory / "evidence.json").write_text(json.dumps(_reordered(shuffled, rng)))
        (directory / "ruleset.json").write_text(json.dumps(_reordered(ruleset_doc, rng)))
        output = directory / "determination.json"
        argv = ["determine", str(directory / "evidence.json"), "--ruleset", str(directory / "ruleset.json"), "-o", str(output)]
        assert cli.main(argv) == cli.EXIT_OK
        outputs.append(output.read_bytes())
    assert len(set(outputs)) == 1
    assert canonical.is_canonical(outputs[0])
    result = canonical.loads(outputs[0])
    schema.check("determination", result, "determination")
    assert result["status"] == "undetermined"
    assert result["evidence"]["sha256"] == canonical.sha256(ev.Evidence.from_json(evidence_doc).to_json())
    assert result["ruleset"]["sha256"] == canonical.sha256(ruleset_doc)


def test_cli_writes_to_standard_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsysbinary: pytest.CaptureFixture[bytes]
) -> None:
    canonical.write(tmp_path / "evidence.json", evidence({"LICENSE": ("project", ["MIT"])}))
    canonical.write(tmp_path / "ruleset.json", ruleset())
    monkeypatch.setattr(sourcedata, "open_index", _opener(ENTRIES))
    assert cli.main(["determine", str(tmp_path / "evidence.json"), "--ruleset", str(tmp_path / "ruleset.json")]) == cli.EXIT_OK
    determination = dt.Determination.from_json(canonical.loads(capsysbinary.readouterr().out))
    assert (determination.status, determination.concluded_class) == ("determined", "permissive")


def test_cli_exit_status(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    evidence_path = tmp_path / "evidence.json"
    ruleset_path = tmp_path / "ruleset.json"
    canonical.write(evidence_path, evidence({"LICENSE": ("project", ["MIT"])}))
    canonical.write(ruleset_path, ruleset())
    argv = ["determine", str(evidence_path), "--ruleset", str(ruleset_path)]

    assert cli.main(argv) == cli.EXIT_UNAVAILABLE
    assert "cannot read the data" in capsys.readouterr().err

    monkeypatch.setattr(sourcedata, "open_index", _opener(ENTRIES))
    covering = ruleset()
    covering["defaults"].append(default({"license": "MIT"}, "copyleft", "weak"))
    canonical.write(ruleset_path, covering)
    assert cli.main(argv) == cli.EXIT_INVALID
    assert "covers what an authority answers" in capsys.readouterr().err

    canonical.write(ruleset_path, {**ruleset(), "name": "Not A Name"})
    assert cli.main(argv) == cli.EXIT_INVALID
    assert "/name" in capsys.readouterr().err

    assert cli.main(["determine", str(tmp_path / "missing.json"), "--ruleset", str(ruleset_path)]) == cli.EXIT_INVALID
    assert "missing.json: cannot be read" in capsys.readouterr().err


def test_only_the_concluded_expression_names_texts_by_digest() -> None:
    named = f"LicenseRef-sha256-{TEXT} AND MIT"
    document = helpers.determination()
    document["concluded"]["expression"] = named
    assert schema.problems("determination", document) == []
    for wrong in ["LicenseRef-custom AND MIT", f"LicenseRef-sha256-{TEXT[:-1]} AND MIT"]:
        document["concluded"]["expression"] = wrong
        assert schema.problems("determination", document) != [], wrong
    finding = evidence({"LICENSE": ("project", [named])})
    assert schema.problems("license-evidence", finding) != []


network = pytest.mark.skipif(
    os.environ.get("LICENSE_CLASSIFICATION_NETWORK_TESTS") != "1",
    reason="downloads the reference ruleset's data; set LICENSE_CLASSIFICATION_NETWORK_TESTS=1",
)


@pytest.fixture(scope="module")
def reference_cache(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Return a cache directory holding the data of the reference ruleset's sources."""
    cache = tmp_path_factory.mktemp("cache")
    assert cli.main(["--cache-dir", str(cache), "fetch", "--ruleset", str(configs.reference("ruleset"))]) == cli.EXIT_OK
    return cache


@pytest.mark.network
@network
def test_reference_ruleset_determines_and_reinterprets_evidence(tmp_path: Path, reference_cache: Path) -> None:
    cache = reference_cache

    def concluded(ruleset_argument: str) -> tuple[str | None, str | None]:
        output = tmp_path / "determination.json"
        argv = ["--cache-dir", str(cache), "determine", str(WIDGET_EVIDENCE), "--ruleset", ruleset_argument]
        assert cli.main([*argv, "-o", str(output)]) == cli.EXIT_OK
        determination = dt.Determination.from_json(canonical.loads(output.read_bytes()))
        assert determination.status == "determined"
        return determination.concluded_class, determination.concluded_expression

    expression = "Apache-2.0 WITH LLVM-exception AND BSD-3-Clause AND EPL-1.0 AND MIT"
    assert concluded(str(configs.reference("ruleset"))) == ("weak", expression)

    osadl_first = rs.read(configs.reference("ruleset")).to_json()
    order = osadl_first["authorities"]["copyleft"]["order"]
    sources = [step["source"] for step in order]
    blue_oak, osadl = sources.index("blue-oak-copyleft"), sources.index("osadl")
    order[blue_oak], order[osadl] = order[osadl], order[blue_oak]
    canonical.write(tmp_path / "osadl-first.json", osadl_first)
    assert concluded(str(tmp_path / "osadl-first.json")) == ("strong", expression)


@pytest.mark.network
@network
@pytest.mark.parametrize(
    ("license_id", "expected"),
    [
        ("GPL-2.0-only WITH Classpath-exception-2.0", ("weak", "pair", "osadl", "Yes (restricted)")),
        ("GPL-2.0-or-later WITH Classpath-exception-2.0", ("strong", "base", "blue-oak-copyleft", "strong")),
    ],
)
def test_reference_ruleset_classifies_a_pair_by_its_own_entry_before_its_base_license(
    tmp_path: Path, reference_cache: Path, license_id: str, expected: tuple[str, str, str, str]
) -> None:
    path = tmp_path / "evidence.json"
    canonical.write(path, evidence({"LICENSE": ("project", [license_id])}))
    output = tmp_path / "determination.json"
    argv = ["--cache-dir", str(reference_cache), "determine", str(path), "--ruleset", str(configs.reference("ruleset")), "-o", str(output)]
    assert cli.main(argv) == cli.EXIT_OK
    entry = subject(json.loads(output.read_text()), license_id)
    copyleft = entry["answers"]["copyleft"]
    decided_by = copyleft["decided_by"]
    assert (copyleft["answer"], copyleft["walk"], decided_by["source"], decided_by["value"]) == expected
    assert entry["class"] == expected[0]


@pytest.mark.network
@network
def test_reference_ruleset_default_on_a_pair_decides_before_the_base_license(tmp_path: Path, reference_cache: Path) -> None:
    pair = "GPL-2.0-or-later WITH Classpath-exception-2.0"
    document = rs.read(configs.reference("ruleset")).to_json()
    document["defaults"].append(default({"license": pair}, "copyleft", "weak", id="classpath"))
    ruleset_path = tmp_path / "ruleset.json"
    canonical.write(ruleset_path, document)
    assert cli.main(["--cache-dir", str(reference_cache), "validate", "--ruleset", str(ruleset_path)]) == cli.EXIT_OK
    evidence_path = tmp_path / "evidence.json"
    canonical.write(evidence_path, evidence({"LICENSE": ("project", [pair])}))
    output = tmp_path / "determination.json"
    argv = ["--cache-dir", str(reference_cache), "determine", str(evidence_path), "--ruleset", str(ruleset_path)]
    assert cli.main([*argv, "-o", str(output)]) == cli.EXIT_OK
    copyleft = subject(json.loads(output.read_text()), pair)["answers"]["copyleft"]
    assert (copyleft["answer"], copyleft["walk"], copyleft["decided_by"]["default"]) == ("weak", "pair", "classpath")


@pytest.mark.network
@network
@pytest.mark.parametrize("exception", ["Classpath-exception-2.0", "LicenseRef-scancode-avisynth-c-exception"])
def test_reference_ruleset_drops_a_bare_exception(tmp_path: Path, reference_cache: Path, exception: str) -> None:
    path = tmp_path / "evidence.json"
    canonical.write(path, evidence({"LICENSE": ("project", [f"MIT AND {exception}"])}))
    output = tmp_path / "determination.json"
    argv = ["--cache-dir", str(reference_cache), "determine", str(path), "--ruleset", str(configs.reference("ruleset")), "-o", str(output)]
    assert cli.main(argv) == cli.EXIT_OK
    result = json.loads(output.read_text())
    assert [entry["subject"] for entry in result["licenses"]] == [{"kind": "license", "license": "MIT"}]
    assert result["concluded"] == {"class": "permissive", "expression": "MIT"}


README_DECLARATION = {"by": "declaring_files", "pattern": "/readme.*"}
NO_LICENSE_QUESTION = "The project declares no license in the files that declare it; which license applies to it?"


def match(expression: str, labels: Sequence[str], rule: str = "rule_1.RULE", line: int = 1) -> dict[str, Any]:
    """Return a ScanCode match of a rule with the given labels and expression."""
    ordered = [label for label in ev.LABELS if label in labels]
    return {"rule": rule, "labels": ordered, "expression": expression, "start_line": line, "end_line": line}


def _labeled(document: dict[str, Any], path: str, *labels: str) -> dict[str, Any]:
    """Make every ScanCode detection of a file one match of a rule with the given labels."""
    for finding in document["findings"]:
        if finding["path"] == path:
            for detection in finding["detections"]:
                detection["matches"] = [match(detection.get("expression", "LicenseRef-scancode-unknown"), labels)]
    return document


def _matched(document: dict[str, Any], path: str, expression: str, *matches: dict[str, Any]) -> dict[str, Any]:
    """Give a file one ScanCode license detection with the given expression and matches."""
    for finding in document["findings"]:
        if finding["path"] == path:
            finding["detections"] = [
                {"kind": "license", "expression": expression, "scores": {"score": "100.0"}, "matches": list(matches)}
            ]
    return document


def _readme(labels: Sequence[str], licensee: Sequence[str] = ()) -> dict[str, Any]:
    document = evidence(
        {"LICENSE": ("project", ["MIT"]), "README.md": ("project", ["GPL-2.0-only"])},
        declarations={"README.md": README_DECLARATION},
    )
    _labeled(document, "README.md", *labels)
    if licensee:
        document["tools"].append(helpers.tool_run({"name": "licensee", "version": "10.1.0"}, helpers.LICENSEE_CONFIG))
        document["findings"].append(
            {
                "path": "README.md",
                "tool": {"name": "licensee", "version": "10.1.0"},
                "detections": [{"kind": "license", "expression": e, "scores": {"confidence": 100}} for e in licensee],
            }
        )
    return document


def _readme_only(expression: str, *matches: dict[str, Any]) -> dict[str, Any]:
    document = evidence({"README.md": ("project", [expression])}, declarations={"README.md": README_DECLARATION})
    return _matched(document, "README.md", expression, *matches)


@pytest.mark.parametrize(
    ("labels", "expression"),
    [
        (["text"], "GPL-2.0-only AND MIT"),
        (["notice"], "GPL-2.0-only AND MIT"),
        (["tag"], "GPL-2.0-only AND MIT"),
        (["reference", "notice"], "GPL-2.0-only AND MIT"),
        (["reference"], "MIT"),
        (["intro"], "MIT"),
        (["clue"], "MIT"),
        ([], "MIT"),
    ],
)
def test_a_readme_match_counts_only_when_its_rule_is_a_text_a_notice_or_a_tag(labels: list[str], expression: str) -> None:
    assert run(_readme(labels), ruleset())["concluded"]["expression"] == expression


def test_a_reference_merged_into_a_readme_notice_drops_out_and_the_notice_stays() -> None:
    proprietary = "LicenseRef-scancode-proprietary-license"
    document = _readme_only(
        f"Apache-2.0 AND {proprietary}",
        match("Apache-2.0", ["notice"], "apache-2.0_7.RULE", 3),
        match(proprietary, ["reference"], "proprietary-license_544.RULE", 9),
    )
    result = run(document, ruleset(), {**ENTRIES, ("scancode", proprietary): "Proprietary Free"})
    assert result["concluded"] == {"class": "permissive", "expression": "Apache-2.0"}
    assert [entry["subject"]["license"] for entry in result["licenses"]] == ["Apache-2.0"]


def test_a_readme_tag_alone_declares_the_license() -> None:
    document = _readme_only("MIT", match("MIT", ["tag"], "mit_1279.RULE"))
    result = run(document, ruleset())
    assert result["status"] == "determined"
    assert result["concluded"] == {"class": "permissive", "expression": "MIT"}


def test_an_or_inside_one_kept_rule_stays_a_choice() -> None:
    document = _readme_only(
        "(GPL-2.0-only OR MIT) AND GPL-2.0-only",
        match("GPL-2.0-only OR MIT", ["notice"], "mit_or_gpl-2.0_3.RULE", 2),
        match("GPL-2.0-only", ["reference"], "gpl-2.0_bare_single_word.RULE", 7),
    )
    assert run(document, ruleset())["concluded"] == {"class": "permissive", "expression": "GPL-2.0-only OR MIT"}


def test_the_kept_matches_of_a_readme_detection_are_joined_with_and() -> None:
    document = _readme_only(
        "Apache-2.0 AND MIT AND GPL-2.0-only",
        match("MIT", ["text"], "mit.LICENSE", 1),
        match("GPL-2.0-only", ["intro"], "gpl_intro.RULE", 20),
        match("Apache-2.0", ["notice"], "apache-2.0_7.RULE", 30),
        match("MIT", ["tag"], "mit_1279.RULE", 40),
    )
    assert run(document, ruleset())["concluded"]["expression"] == "Apache-2.0 AND MIT"


def test_unknown_text_in_a_readme_counts_only_with_a_kept_match() -> None:
    files: dict[str, tuple[str, Sequence[Detection]]] = {"LICENSE": ("project", ["MIT"]), "README.md": ("project", [unknown(TEXT)])}
    document = evidence(files, declarations={"README.md": README_DECLARATION})
    _labeled(document, "README.md", "reference")
    assert run(document, ruleset())["concluded"]["expression"] == "MIT"
    _labeled(document, "README.md", "notice")
    result = run(document, ruleset())
    assert result["status"] == "undetermined"
    assert {entry["subject"]["kind"] for entry in result["licenses"]} == {"license", "text"}


def test_the_declaring_labels_are_those_of_the_core_config_in_the_evidence() -> None:
    document = _readme(["reference"])
    document["producer"]["config"] = helpers.record({**helpers.CORE, "declaring_labels": ["reference"]})
    assert run(document, ruleset())["concluded"]["expression"] == "GPL-2.0-only AND MIT"
    document = _readme(["notice"])
    document["producer"]["config"] = helpers.record({**helpers.CORE, "declaring_labels": []})
    assert run(document, ruleset())["concluded"]["expression"] == "MIT"


def test_a_license_file_detection_counts_whole_whatever_its_matches() -> None:
    document = evidence({"LICENSE": ("project", ["GPL-2.0-only AND MIT"])})
    _matched(document, "LICENSE", "GPL-2.0-only AND MIT", match("GPL-2.0-only", ["reference"]), match("MIT", ["clue"], line=2))
    assert run(document, ruleset())["concluded"]["expression"] == "GPL-2.0-only AND MIT"


def test_licensees_readme_findings_do_not_count_but_its_license_file_findings_do() -> None:
    result = run(_readme(["reference"], licensee=["Apache-2.0"]), ruleset())
    assert result["concluded"]["expression"] == "MIT"
    document = _readme(["reference"], licensee=["Apache-2.0"])
    document["findings"][-1]["path"] = "LICENSE"
    assert run(document, ruleset())["concluded"]["expression"] == "Apache-2.0 AND MIT"


def test_a_project_that_declares_only_by_a_readme_reference_declares_no_license() -> None:
    document = _readme_only("MIT", match("MIT", ["reference"], "mit_bare_word.RULE"))
    result = run(document, ruleset())
    assert result["status"] == "undetermined"
    assert result["licenses"] == []
    assert result["open_items"] == [
        {"kind": "license", "subject": "NONE", "topic": "license", "paths": ["README.md"], "question": NO_LICENSE_QUESTION}
    ]


def test_a_project_without_a_declaring_file_declares_no_license_whatever_the_deep_scan_found() -> None:
    result = run(evidence({}, discovered={"src/main.c": ("project", ["MIT"])}), ruleset())
    assert result["status"] == "undetermined"
    assert result["open_items"] == [
        {"kind": "license", "subject": "NONE", "topic": "license", "paths": [], "question": NO_LICENSE_QUESTION}
    ]


def test_discovered_files_never_change_a_determination() -> None:
    declared = {"LICENSE": ("project", ["MIT"])}
    discovered: dict[str, tuple[str, Sequence[Detection]]] = {
        "tests/helper.c": ("test", ["GPL-2.0-only"]),
        "src/vendor.c": ("project", ["MPL-2.0", unknown(TEXT)]),
        "contrib/x/LICENSE": ("unclear", ["Apache-2.0"]),
        "src/big.c": ("project", []),
    }
    deep = evidence(declared, discovered=discovered)
    [big] = [f for f in deep["files"] if f["path"] == "src/big.c"]
    big["errors"] = [{"tool": {"name": "scancode-toolkit", "version": "33.0.0"}, "message": "timeout"}]
    shallow = run(evidence(declared), ruleset())
    result = run(deep, ruleset())
    assert result["evidence"]["sha256"] != shallow["evidence"]["sha256"]
    assert {k: v for k, v in result.items() if k != "evidence"} == {k: v for k, v in shallow.items() if k != "evidence"}
    assert result["roles"]["unclear"]["settled_by"] == {}
    assert result["roles"]["project"]["settled_by"] == {"LICENSE": {"kind": "scan", "reason": "from its location"}}


def test_every_declaration_is_joined_with_and_until_a_reading_states_the_choice() -> None:
    files = {"LICENSE-GPL": ("project", ["GPL-2.0-only"]), "LICENSE-MIT": ("project", ["MIT"])}
    result = run(evidence(files), ruleset())
    assert result["concluded"] == {"class": "strong", "expression": "GPL-2.0-only AND MIT"}
    choice = reading(
        "r1", "declared", "2026-12-08", ["LICENSE-GPL", "LICENSE-MIT"], scope=".", expression="GPL-2.0-only OR MIT"
    )
    result = run(evidence(files, [choice]), ruleset())
    assert result["concluded"] == {"class": "permissive", "expression": "GPL-2.0-only OR MIT"}


def test_a_manifest_and_a_license_file_are_both_declarations() -> None:
    files = {"LICENSE": ("project", ["MIT"]), "package.json": ("project", ["Apache-2.0"])}
    document = evidence(files, declarations={"package.json": {"by": "manifests", "pattern": "/package.json"}})
    assert run(document, ruleset())["concluded"]["expression"] == "Apache-2.0 AND MIT"


def test_a_role_reading_sets_a_declaring_file_aside_or_leaves_its_role_open() -> None:
    files = {"LICENSE": ("project", ["MIT"]), "README.md": ("project", ["GPL-2.0-only"])}
    docs = reading("r1", "role", "2026-12-08", ["README.md"], path="README.md", role="docs")
    document = _labeled(evidence(files, [docs], declarations={"README.md": README_DECLARATION}), "README.md", "notice")
    result = run(document, ruleset())
    assert result["concluded"] == {"class": "permissive", "expression": "MIT"}
    assert result["roles"]["docs"]["settled_by"] == {"README.md": {"kind": "reading", "reading": "r1"}}
    unclear = reading("r2", "role", "2026-12-09", ["README.md"], ["r1"], path="README.md", role="unclear")
    document["readings"].append(unclear)
    result = run(document, ruleset())
    assert result["status"] == "undetermined"
    assert [(i["kind"], i["subject"]) for i in result["open_items"]] == [("role", "README.md")]


def test_a_role_reading_on_a_discovered_file_changes_no_determination() -> None:
    reading_ = reading("r1", "role", "2026-12-08", ["src/x.c"], path="src", role="unclear")
    document = evidence({"LICENSE": ("project", ["MIT"])}, [reading_], discovered={"src/x.c": ("project", ["GPL-2.0-only"])})
    result = run(document, ruleset())
    assert result["status"] == "determined"
    assert result["roles"]["unclear"]["settled_by"] == {}
