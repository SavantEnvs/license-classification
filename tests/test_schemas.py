import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import pytest
from jsonschema import Draft202012Validator

from license_classification import canonical, determination, evidence, ruleset, schema
from tests import helpers

Mutation = Callable[[dict[str, Any]], None]


@pytest.mark.parametrize("name", schema.SCHEMA_NAMES)
def test_schema_is_a_valid_draft_2020_12_schema(name: schema.SchemaName) -> None:
    Draft202012Validator.check_schema(schema.schema(name))
    assert schema.schema(name)["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema.schema(name)["properties"]["schema_version"] == {"const": 1}


def test_shared_definitions_are_identical_across_schemas() -> None:
    seen: dict[str, Any] = {}
    for name in schema.SCHEMA_NAMES:
        for key, definition in schema.schema(name).get("$defs", {}).items():
            assert seen.setdefault(key, definition) == definition, key


VALID_PATHS = ["a", "a/b", "a.b", ".a", "..a", "a..", "a/.b/c", "a b", "foo/\n", ".\n", "..\n", "a\nb", "\n"]
INVALID_PATHS = [
    "",
    "/a",
    "a/",
    "a//b",
    ".",
    "..",
    "./a",
    "a/./b",
    "a/..",
    "a\u0000b",
    "a\n/../b",
    "a\n//b",
    "x\n/.",
    "a\n/",
    "\n/a/..",
]


@pytest.mark.parametrize("name", [n for n in schema.SCHEMA_NAMES if "path" in schema.schema(n).get("$defs", {})])
def test_path_pattern_follows_the_path_rule_across_newlines(name: schema.SchemaName) -> None:
    validator = Draft202012Validator(schema.schema(name)["$defs"]["path"])

    def valid(path: str) -> bool:
        return not any(validator.iter_errors(path))  # pyright: ignore[reportUnknownMemberType]

    assert [p for p in VALID_PATHS if not valid(p)] == []
    assert [p for p in INVALID_PATHS if valid(p)] == []


def _patterns(node: object, pointer: str = "") -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if isinstance(node, dict):
        members = cast(dict[str, object], node)
        pattern = members.get("pattern")
        if isinstance(pattern, str):
            found.append((pointer, pattern))
        for key, value in members.items():
            found += _patterns(value, f"{pointer}/{key}")
    elif isinstance(node, list):
        for index, value in enumerate(cast(list[object], node)):
            found += _patterns(value, f"{pointer}/{index}")
    return found


@pytest.mark.parametrize("name", schema.SCHEMA_NAMES)
def test_no_pattern_uses_a_dollar_anchor(name: schema.SchemaName) -> None:
    assert [(pointer, p) for pointer, p in _patterns(schema.schema(name)) if "$" in p] == []


def _newline(path: str) -> Mutation:
    def mutate(document: dict[str, Any]) -> None:
        value: Any = document
        for part in path.split("/"):
            value = helpers.child(value, part)
        helpers.set_at(document, path, value + "\n")

    return mutate


def _newline_key(path: str, key: str) -> Mutation:
    def mutate(document: dict[str, Any]) -> None:
        target: Any = document
        for part in path.split("/"):
            target = helpers.child(target, part)
        target[key + "\n"] = target.pop(key)

    return mutate


EXAMPLES: dict[schema.SchemaName, Callable[[], dict[str, Any]]] = {
    "license-evidence": helpers.evidence,
    "ruleset": helpers.ruleset,
    "determination": helpers.determination,
    "core": lambda: dict(helpers.CORE),
    "roles": lambda: dict(helpers.ROLES),
    "scancode": lambda: dict(helpers.SCANCODE_CONFIG),
    "licensee": lambda: dict(helpers.LICENSEE_CONFIG),
}

TRAILING_NEWLINE: dict[str, tuple[schema.SchemaName, Mutation]] = {
    "evidence commit": ("license-evidence", _newline("snapshot/commit")),
    "evidence tree": ("license-evidence", _newline("snapshot/tree")),
    "file digest": ("license-evidence", _newline("files/0/sha256")),
    "tool name": ("license-evidence", _newline("findings/0/tool/name")),
    "detection expression": ("license-evidence", _newline("findings/0/detections/0/expression")),
    "text digest": ("license-evidence", _newline("findings/1/detections/1/text_sha256")),
    "decimal score": ("license-evidence", _newline("findings/0/detections/0/scores/score")),
    "reading id": ("license-evidence", _newline("readings/0/id")),
    "reading date": ("license-evidence", _newline("readings/0/date")),
    "ruleset name": ("ruleset", _newline("name")),
    "source name": ("ruleset", _newline_key("sources", "spdx")),
    "source file digest": ("ruleset", _newline("sources/spdx/files/0/sha256")),
    "question name": ("ruleset", _newline_key("authorities", "open-source")),
    "answer": ("ruleset", _newline("authorities/open-source/answers/0")),
    "step source": ("ruleset", _newline("authorities/open-source/order/0/source")),
    "gate question": ("ruleset", _newline_key("authorities/copyleft/ask_when", "open-source")),
    "class rule question": ("ruleset", _newline_key("combination/classes/0/when", "open-source")),
    "class rule class": ("ruleset", _newline("combination/classes/0/class")),
    "ranked class": ("ruleset", _newline("combination/ranking/0")),
    "default id": ("ruleset", _newline("defaults/0/id")),
    "default question": ("ruleset", _newline("defaults/0/question")),
    "default answer": ("ruleset", _newline("defaults/0/answer")),
    "default text digest": ("ruleset", _newline("defaults/0/applies_to/text_sha256")),
    "default license": (
        "ruleset",
        lambda d: d["defaults"].append(helpers.license_default("GPL-2.0-only WITH Classpath-exception-2.0\n")),
    ),
    "determination ruleset name": ("determination", _newline("ruleset/name")),
    "determination ruleset digest": ("determination", _newline("ruleset/sha256")),
    "determination evidence digest": ("determination", _newline("evidence/sha256")),
    "determination commit": ("determination", _newline("evidence/snapshot/commit")),
    "determination tree": ("determination", _newline("evidence/snapshot/tree")),
    "subject license": ("determination", _newline("licenses/0/subject/license")),
    "decided by source": ("determination", _newline("licenses/0/answers/open-source/decided_by/source")),
    "concluded expression": ("determination", _newline("concluded/expression")),
    "roles file name": ("roles", _newline("name")),
    "config record digest": ("license-evidence", _newline("roles_file/sha256")),
}


@pytest.mark.parametrize(("name", "mutation"), TRAILING_NEWLINE.values(), ids=TRAILING_NEWLINE.keys())
def test_anchored_field_rejects_a_trailing_newline(name: schema.SchemaName, mutation: Mutation) -> None:
    document = EXAMPLES[name]()
    mutation(document)
    assert schema.problems(name, document) != []


def test_schemas_ship_in_canonical_form() -> None:
    directory = Path(schema.__file__).parent / "schemas"
    paths = sorted(directory.glob("*.schema.json"))
    assert [p.name for p in paths] == sorted(f"{n}.schema.json" for n in schema.SCHEMA_NAMES)
    for path in paths:
        assert canonical.is_canonical(path.read_bytes()), path.name


@pytest.mark.parametrize(
    ("name", "document"),
    [
        ("license-evidence", helpers.evidence()),
        ("ruleset", helpers.ruleset()),
        ("determination", helpers.determination()),
        ("core", helpers.CORE),
        ("roles", helpers.ROLES),
        ("core", helpers.reference_config("core")),
        ("roles", helpers.reference_config("roles")),
        ("scancode", helpers.reference_config("scancode")),
        ("licensee", helpers.reference_config("licensee")),
        ("scancode", helpers.SCANCODE_CONFIG),
        ("licensee", helpers.LICENSEE_CONFIG),
    ],
)
def test_examples_are_valid(name: schema.SchemaName, document: dict[str, Any]) -> None:
    assert schema.problems(name, document) == []


def _set(path: str, value: Any) -> Mutation:
    def mutate(document: dict[str, Any]) -> None:
        helpers.set_at(document, path, value)

    return mutate


def _delete(path: str) -> Mutation:
    def mutate(document: dict[str, Any]) -> None:
        *parents, last = path.split("/")
        target: Any = document
        for part in parents:
            target = helpers.child(target, part)
        del target[last]

    return mutate


EVIDENCE_INVALID: dict[str, Mutation] = {
    "missing schema_version": _delete("schema_version"),
    "wrong schema_version": _set("schema_version", 2),
    "short commit": _set("snapshot/commit", "abc123"),
    "unknown role": _set("files/0/role", "library"),
    "missing role_reason": _delete("files/0/role_reason"),
    "absolute path": _set("files/0/path", "/LICENSE"),
    "dot-dot path": _set("files/0/path", "a/../LICENSE"),
    "dot path": _set("files/0/path", "./LICENSE"),
    "trailing slash": _set("files/0/path", "vendor/"),
    "uppercase digest": _set("files/0/sha256", "A" * 64),
    "invented LicenseRef": _set("findings/0/detections/0/expression", "MIT OR LicenseRef-judged-custom"),
    "DocumentRef": _set("findings/0/detections/0/expression", "DocumentRef-x:LicenseRef-y"),
    "unknown without hash": _delete("findings/1/detections/1/text_sha256"),
    "unknown with a name": _set("findings/1/detections/1/expression", "MIT"),
    "float score": _set("findings/0/detections/0/scores/score", 99.5),
    "non-decimal score": _set("findings/0/detections/0/scores/score", "high"),
    "reader kind": _set("readings/0/reader/kind", "model"),
    "bad date": _set("readings/0/date", "2026-13-01"),
    "reading cites no files": _set("readings/0/files", []),
    "role reading without role": _delete("readings/1/role"),
    "role reading on the whole snapshot": _set("readings/1/path", "."),
    "note reading with role fields": _set("readings/2/role", "vendored"),
    "unknown reading kind": _set("readings/2/kind", "judgement"),
    "extra top-level field": _set("license", "MIT"),
    "label outside scancode's": _set("findings/0/detections/0/matches/0/labels", ["grant"]),
    "label in its flag form": _set("findings/0/detections/0/matches/0/labels", ["is_license_text"]),
    "repeated label": _set("findings/0/detections/0/matches/0/labels", ["text", "text"]),
    "empty matches": _set("findings/0/detections/0/matches", []),
    "match without a rule": _delete("findings/0/detections/0/matches/0/rule"),
    "match without labels": _delete("findings/0/detections/0/matches/0/labels"),
    "match without lines": _delete("findings/0/detections/0/matches/0/end_line"),
    "match at line zero": _set("findings/0/detections/0/matches/0/start_line", 0),
    "match with an invented LicenseRef": _set("findings/0/detections/0/matches/0/expression", "LicenseRef-mine"),
    "match with an extra member": _set("findings/0/detections/0/matches/0/score", 100),
    "detection with license_flags": _set("findings/0/detections/0/license_flags", ["is_license_text"]),
    "producer without a config": _delete("producer/config"),
    "tool without a config": _delete("tools/0/config"),
    "missing deep": _delete("deep"),
    "deep that is not a boolean": _set("deep", "yes"),
    "declaration by an unknown member": _set("files/0/declaration/by", "notices"),
    "reference declaration with a pattern": _set("files/0/declaration", {"by": "reference", "pattern": "x"}),
    "reference declaration without files": _set("files/0/declaration", {"by": "reference", "referenced_by": []}),
    "declared expression outside the expression pattern": _set("tools/0/declared_expression", "LicenseRef-mine"),
    "config record with a path": _set("roles_file/path", "/etc/xdg/license-classification/roles.json"),
    "config record without content": _delete("producer/config/content"),
    "core config content outside its schema": _set("producer/config/content/license_files", "licen[cs]e"),
    "roles file content outside its schema": _set("roles_file/content/rules/0/role", "library"),
    "tool config that is not an object": _set("tools/0/config/content", [1]),
}


@pytest.mark.parametrize("mutation", EVIDENCE_INVALID.values(), ids=EVIDENCE_INVALID.keys())
def test_invalid_evidence_is_rejected(mutation: Mutation) -> None:
    document = helpers.evidence()
    mutation(document)
    assert schema.problems("license-evidence", document) != []


CORE_LABELS_INVALID: dict[str, Any] = {
    "a label outside scancode's": ["text", "grant"],
    "the flag form of a label": ["is_license_text"],
    "a repeated label": ["tag", "tag"],
    "a label that is not a list": "text",
}


@pytest.mark.parametrize("labels", CORE_LABELS_INVALID.values(), ids=CORE_LABELS_INVALID.keys())
def test_a_core_config_with_invalid_declaring_labels_is_rejected(labels: Any) -> None:
    assert schema.problems("core", {**helpers.CORE, "declaring_labels": labels}) != []
    document = helpers.evidence()
    document["producer"]["config"] = helpers.record({**helpers.CORE, "declaring_labels": labels})
    assert schema.problems("license-evidence", document) != []


@pytest.mark.parametrize("labels", [[], ["clue", "intro", "tag", "reference", "notice", "text"]])
def test_a_core_config_takes_any_set_of_scancodes_six_labels(labels: list[str]) -> None:
    assert schema.problems("core", {**helpers.CORE, "declaring_labels": labels}) == []


def test_a_core_config_without_declaring_labels_is_rejected() -> None:
    core = {k: v for k, v in helpers.CORE.items() if k != "declaring_labels"}
    assert schema.problems("core", core) != []
    document = helpers.evidence()
    document["producer"]["config"] = helpers.record(core)
    assert schema.problems("license-evidence", document) != []


def _shallow(document: dict[str, Any]) -> None:
    """Make evidence that keeps its discovered file claim that the scan was not deep."""
    document["deep"] = False
    del document["roles_file"]


EVIDENCE_INCONSISTENT: dict[str, Mutation] = {
    "duplicate file": lambda d: d["files"].append(copy.deepcopy(d["files"][0])),
    "finding for an unlisted file": _set("findings/0/path", "COPYING"),
    "second finding of one tool": lambda d: d["findings"].append(copy.deepcopy(d["findings"][0])),
    "malformed expression": _set("findings/0/detections/0/expression", "MIT AND"),
    "labels out of order": _set("findings/0/detections/0/matches/0/labels", ["tag", "text"]),
    "malformed match expression": _set("findings/0/detections/0/matches/0/expression", "MIT OR"),
    "match that ends before it starts": _set("findings/0/detections/0/matches/0/start_line", 22),
    "duplicate reading id": _set("readings/1/id", "r1"),
    "supersedes a later reading": _set("readings/0/supersedes", ["r2"]),
    "supersedes a newer reading": _set("readings/2/date", "2026-11-30"),
    "config digest not of its content": _set("tools/0/config/sha256", helpers.SHA_A),
    "roles file digest not of its content": _set("roles_file/sha256", helpers.SHA_B),
    "core config with an invalid pattern": lambda d: d["producer"].update(
        {"config": helpers.record({**helpers.CORE, "manifests": ["Package.json"]})}
    ),
    "deep scan without a roles file": lambda d: d.pop("roles_file"),
    "roles file in a scan that is not deep": _set("deep", False),
    "discovered file in a scan that is not deep": _shallow,
    "declaration by a pattern the core config lacks": _set("files/0/declaration/pattern", "notice"),
    "declaration by a pattern of another member": _set("files/0/declaration/by", "declaring_files"),
    "reference by a discovered file": _set(
        "files/0/declaration", {"by": "reference", "referenced_by": ["vendor/codec/LICENSE"]}
    ),
    "reference by the file itself": _set("files/0/declaration", {"by": "reference", "referenced_by": ["LICENSE"]}),
    "malformed declared expression": _set("tools/0/declared_expression", "MIT OR"),
    "roles file with a negated pattern": lambda d: d.update(
        {"roles_file": helpers.record({**helpers.ROLES, "rules": [{"pattern": "!vendor/", "role": "project", "reason": "r"}]})}
    ),
}


@pytest.mark.parametrize("mutation", EVIDENCE_INCONSISTENT.values(), ids=EVIDENCE_INCONSISTENT.keys())
def test_inconsistent_evidence_is_rejected(mutation: Mutation) -> None:
    document = helpers.evidence()
    mutation(document)
    assert schema.problems("license-evidence", document) == []
    assert evidence.consistency_problems(document) != []


def test_evidence_reads_and_writes_canonically(tmp_path: Path) -> None:
    document = helpers.evidence()
    document["files"].reverse()
    path = tmp_path / "license-evidence.json"
    path.write_text(json.dumps(document))
    loaded = evidence.read(path)
    assert evidence.Evidence.from_json(loaded.to_json()).to_json() == loaded.to_json()
    loaded.write(tmp_path / "out.json")
    assert canonical.is_canonical((tmp_path / "out.json").read_bytes())
    assert loaded.to_json()["files"][0]["path"] == "LICENSE"
    assert loaded.sha256() == canonical.sha256(helpers.evidence())


def test_evidence_read_reports_inconsistency(tmp_path: Path) -> None:
    document = helpers.evidence()
    document["findings"][0]["path"] = "COPYING"
    path = tmp_path / "license-evidence.json"
    path.write_text(json.dumps(document))
    with pytest.raises(schema.DocumentError) as raised:
        evidence.read(path)
    assert any("COPYING" in p for p in raised.value.problems)


RULESET_INVALID: dict[str, Mutation] = {
    "unknown combining algorithm": _set("authorities/copyleft/combining", "deny-overrides"),
    "prompt without subject": _set("authorities/copyleft/prompt", "How strong is the copyleft?"),
    "and algorithm": _set("combination/and", "stricter"),
    "exception rule instead of walks": lambda d: d["combination"].update({"exceptions": {"rule": "per_pair", "reason": "r"}}),
    "unknown exception walk": _set("combination/exceptions/walks", ["pair", "exception"]),
    "no exception walk": _set("combination/exceptions/walks", []),
    "repeated exception walk": _set("combination/exceptions/walks", ["pair", "pair"]),
    "source without files": _set("sources/spdx/files", []),
    "plain http url": _set("sources/spdx/files/0/url", "http://example.org/x"),
    "default on a location": _set(
        "defaults/1/applies_to", {"repository": "https://github.com/example/project", "path": "vendor/codec"}
    ),
    "default on an invented LicenseRef": lambda d: d["defaults"].append(
        helpers.license_default("LicenseRef-judged-custom")
    ),
    "default on an expression": lambda d: d["defaults"].append(helpers.license_default("MIT OR Apache-2.0")),
    "missing defaults": _delete("defaults"),
    "roles counted instead of treatments": lambda d: d["combination"].update({"roles_counted": ["project"]}),
    "a role without a treatment": _delete("combination/roles/unclear"),
    "an unknown treatment": _set("combination/roles/test", "skip"),
    "a role outside the closed set": _set("combination/roles/library", "count"),
}


@pytest.mark.parametrize("mutation", RULESET_INVALID.values(), ids=RULESET_INVALID.keys())
def test_invalid_ruleset_is_rejected(mutation: Mutation) -> None:
    document = helpers.ruleset()
    mutation(document)
    assert schema.problems("ruleset", document) != []


def test_ruleset_round_trips() -> None:
    document = helpers.ruleset()
    assert ruleset.Ruleset.from_json(document).to_json() == document


DETERMINATION_INVALID: dict[str, Mutation] = {
    "determined with an open item": _set(
        "open_items",
        [{"kind": "role", "subject": "vendor", "topic": "role", "paths": [], "question": "What role has vendor?"}],
    ),
    "determined without a class": _set("concluded/class", None),
    "undetermined with no open items": _set("status", "undetermined"),
    "answer with dissent": _set("licenses/0/answers/copyleft/dissent", []),
    "answer without its decider": _set("licenses/0/answers/copyleft/decided_by", None),
    "open answer with a decider": _set("licenses/0/answers/copyleft/answer", None),
    "open answer with a walk": lambda d: d["licenses"][0]["answers"]["copyleft"].update(
        {"answer": None, "decided_by": None, "walk": "pair"}
    ),
    "unknown walk": _set("licenses/0/answers/copyleft/walk", "exception"),
    "missing role": _delete("roles/unclear"),
    "counted instead of a treatment": _set("roles/project", {"counted": True, "settled_by": {}}),
    "unknown treatment": _set("roles/project/treatment", "open"),
    "ruleset without digest": _delete("ruleset/sha256"),
}


@pytest.mark.parametrize("mutation", DETERMINATION_INVALID.values(), ids=DETERMINATION_INVALID.keys())
def test_invalid_determination_is_rejected(mutation: Mutation) -> None:
    document = helpers.determination()
    mutation(document)
    assert schema.problems("determination", document) != []


@pytest.mark.parametrize("role", ["example", "optional"])
def test_ort_roles_are_accepted(role: str) -> None:
    document = helpers.evidence()
    document["files"][1]["role"] = role
    assert schema.problems("license-evidence", document) == []


def test_decided_by_a_default_is_valid() -> None:
    document = helpers.determination()
    document["licenses"][0]["answers"]["copyleft"]["decided_by"] = {
        "kind": "default",
        "default": "codec-text",
        "reference": "contract section 4.2",
    }
    assert schema.problems("determination", document) == []


def test_undetermined_example_is_valid() -> None:
    document = helpers.determination()
    document["status"] = "undetermined"
    document["concluded"] = {"class": None, "expression": None}
    document["licenses"][0]["answers"]["copyleft"] = {"answer": None, "decided_by": None}
    document["open_items"] = [
        {
            "kind": "text",
            "subject": helpers.SHA_A,
            "topic": "open-source",
            "paths": ["vendor/codec/LICENSE"],
            "question": f"Is the text {helpers.SHA_A} in vendor/codec/LICENSE an open-source license?",
        }
    ]
    assert schema.problems("determination", document) == []


def test_determination_is_byte_identical_for_reordered_input(tmp_path: Path) -> None:
    document = helpers.determination()
    second = copy.deepcopy(document["licenses"][0])
    second["subject"] = {"kind": "text", "text_sha256": helpers.SHA_A}
    document["licenses"].append(second)
    scan = {"kind": "scan", "reason": "at the root of the tree"}
    document["roles"]["project"]["settled_by"] = {"b": scan, "a": scan}
    first = determination.Determination.from_json(document)
    document["licenses"].reverse()
    document["roles"]["project"]["settled_by"] = {"a": scan, "b": scan}
    reordered = determination.Determination.from_json(document)
    first.write(tmp_path / "1.json")
    reordered.write(tmp_path / "2.json")
    assert (tmp_path / "1.json").read_bytes() == (tmp_path / "2.json").read_bytes()
    assert determination.read(tmp_path / "1.json") == determination.Determination.from_json(
        canonical.loads((tmp_path / "1.json").read_bytes())
    )


def test_evidence_lists_the_tools_that_ran() -> None:
    document = helpers.evidence()
    assert evidence.Evidence.from_json(document).to_json() == document
    document["tools"] = [{**helpers.SCANCODE, "version": "32.0.0", "config": helpers.record(helpers.SCANCODE_CONFIG)}]
    assert evidence.consistency_problems(document) == [
        "/findings/0: tool 'scancode-toolkit' at version '33.0.0' is not in tools",
        "/findings/1: tool 'scancode-toolkit' at version '33.0.0' is not in tools",
    ]
    document["tools"] = []
    assert schema.problems("license-evidence", document) != []
    del document["tools"]
    assert schema.problems("license-evidence", document) != []


def test_evidence_names_its_producer_apart_from_the_tools() -> None:
    document = helpers.evidence()
    producer = evidence.Evidence.from_json(document).producer
    assert producer.tool == evidence.Tool("license-classification", "0.1.0")
    assert producer.config.content == helpers.CORE
    document["tools"].append({**helpers.PRODUCER, "config": helpers.record(helpers.SCANCODE_CONFIG)})
    assert evidence.consistency_problems(document) == [
        "/tools/1: 'license-classification' is the producer of the evidence, not a scanning tool"
    ]
    del document["producer"]
    assert schema.problems("license-evidence", document) != []


def test_evidence_records_the_errors_of_tools_that_could_not_read_a_file() -> None:
    document = helpers.evidence()
    tool = dict(helpers.SCANCODE)
    document["files"][1]["errors"] = [{"tool": tool, "message": "timeout"}]
    assert schema.problems("license-evidence", document) == []
    assert evidence.consistency_problems(document) == []
    assert evidence.Evidence.from_json(document).to_json() == document
    document["files"][1]["errors"] = []
    assert schema.problems("license-evidence", document) != []
    document["files"][1]["errors"] = [{"tool": {"name": "licensee", "version": "10.1.0"}, "message": "timeout"}]
    assert evidence.consistency_problems(document) == [
        "/files/1/errors/0: tool 'licensee' at version '10.1.0' is not in tools"
    ]


def test_a_config_record_is_its_content_and_the_digest_of_its_canonical_form() -> None:
    content = {"timeout": 600, "schema_version": 1, "license_score": 0}
    record = evidence.ConfigRecord(content)
    assert record.sha256 == "75fec6a639ddbe580d614e404895a2cf3c4f14f8784ec5f162d36daa54a4831a"
    assert record.to_json() == {"sha256": record.sha256, "content": content}
    assert evidence.ConfigRecord.from_json(record.to_json()) == record


def test_the_evidence_names_no_path_or_origin_of_a_config() -> None:
    def keys(node: object) -> set[str]:
        if isinstance(node, dict):
            members = cast(dict[str, object], node)
            return set(members) | {k for v in members.values() for k in keys(v)}
        if isinstance(node, list):
            return {k for v in cast(list[object], node) for k in keys(v)}
        return set()

    document = helpers.evidence()
    found = keys([document["producer"]["config"], document["roles_file"], document["tools"][0]["config"]])
    assert found & {"path", "origin", "step", "location"} == set()
