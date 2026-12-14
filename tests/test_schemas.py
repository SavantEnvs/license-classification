import copy
import hashlib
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
    "scancode": lambda: dict(helpers.SCANCODE_CONFIG),
    "licensee": lambda: dict(helpers.LICENSEE_CONFIG),
}

TRAILING_NEWLINE: dict[str, tuple[schema.SchemaName, Mutation]] = {
    "evidence commit": ("license-evidence", _newline("snapshot/commit")),
    "evidence tree": ("license-evidence", _newline("snapshot/tree")),
    "file digest": ("license-evidence", _newline("files/0/sha256")),
    "provider name": ("license-evidence", _newline("findings/0/provider/name")),
    "detection expression": ("license-evidence", _newline("findings/1/detections/0/expression")),
    "text digest": ("license-evidence", _newline("findings/1/detections/0/text_sha256")),
    "file text digest": ("license-evidence", _newline("files/0/text_sha256")),
    "decimal score": ("license-evidence", _newline("findings/2/detections/0/matches/0/raw/score")),
    "unknown identifier": ("license-evidence", _newline("providers/1/unknown/0")),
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
    "config record digest": ("license-evidence", _newline("providers/0/config/sha256")),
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
        ("core", helpers.reference_config("core")),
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
    "a file with a role": _set("files/1/role", "project"),
    "unknown kind": _set("files/1/kind", "notice"),
    "missing kind": _delete("files/1/kind"),
    "missing text digest": _delete("files/1/text_sha256"),
    "license file without a pattern": _delete("files/1/pattern"),
    "readme with referring files": _set("files/2/referenced_by", ["LICENSE"]),
    "reference with a pattern": _set("files/0/pattern", "gnu_gpl"),
    "reference without referring files": _delete("files/0/referenced_by"),
    "empty referring files": _set("files/0/referenced_by", []),
    "empty errors": _set("files/2/errors", []),
    "error naming a tool": _set("files/2/errors/0", {"tool": helpers.LICENSEE, "message": "x"}),
    "absolute path": _set("files/1/path", "/LICENSE"),
    "dot-dot path": _set("files/1/path", "a/../LICENSE"),
    "dot path": _set("files/1/path", "./LICENSE"),
    "trailing slash": _set("files/1/path", "vendor/"),
    "uppercase digest": _set("files/1/sha256", "A" * 64),
    "DocumentRef": _set("findings/2/detections/0/expression", "DocumentRef-x:LicenseRef-y"),
    "AdditionRef": _set("findings/2/detections/0/expression", "MIT WITH AdditionRef-x"),
    "detection without a verdict": _delete("findings/2/detections/0/verdict"),
    "unknown verdict": _set("findings/2/detections/0/verdict", "heard"),
    "detection without a text digest": _delete("findings/2/detections/0/text_sha256"),
    "empty rule of evidence": _set("findings/2/detections/0/rule_of_evidence", ""),
    "detection with scores": _set("findings/2/detections/0/scores", {}),
    "detection with a kind": _set("findings/2/detections/0/kind", "license"),
    "empty matches": _set("findings/2/detections/0/matches", []),
    "match without from_file": _delete("findings/2/detections/0/matches/0/from_file"),
    "match without raw": _delete("findings/2/detections/0/matches/0/raw"),
    "match without a text digest": _delete("findings/2/detections/0/matches/0/text_sha256"),
    "match with a start line alone": _delete("findings/2/detections/0/matches/0/end_line"),
    "match with an end line alone": _delete("findings/2/detections/0/matches/0/start_line"),
    "match at line zero": _set("findings/2/detections/0/matches/0/start_line", 0),
    "match with names": _set("findings/2/detections/0/matches/0/names", ["COPYING"]),
    "float score": _set("findings/2/detections/0/matches/0/raw/score", 99.5),
    "non-decimal score": _set("findings/2/detections/0/matches/0/raw/score", "high"),
    "scancode raw without a flag": _delete("findings/2/detections/0/matches/0/raw/is_license_tag"),
    "scancode raw with an extra member": _set("findings/2/detections/0/matches/0/raw/matcher", "2-aho"),
    "licensee raw with a float": _set("findings/1/detections/0/matches/0/raw/confidence", 98.25),
    "licensee raw with a nested float": _set("findings/1/detections/0/matches/0/raw/extra", {"a": [0.5]}),
    "reader kind": _set("readings/0/reader/kind", "model"),
    "bad date": _set("readings/0/date", "2026-13-01"),
    "a date that is not a calendar date": _set("readings/0/date", "2026-02-30"),
    "reading cites no files": _set("readings/0/files", []),
    "role reading without role": _delete("readings/1/role"),
    "role reading on the whole snapshot": _set("readings/1/path", "."),
    "note reading with role fields": _set("readings/2/role", "vendored"),
    "unknown reading kind": _set("readings/2/kind", "judgement"),
    "extra top-level field": _set("license", "MIT"),
    "tools instead of providers": lambda d: d.update({"tools": d.pop("providers")}),
    "a deep scan": _set("deep", False),
    "no providers": _set("providers", []),
    "an unknown provider": _set("providers/0/name", "fossology"),
    "provider without unknown": _delete("providers/1/unknown"),
    "repeated unknown identifier": _set("providers/1/unknown", ["X", "X"]),
    "declared expression of licensee": _set("providers/0/declared_expression", "MIT"),
    "producer without a config": _delete("producer/config"),
    "provider without a config": _delete("providers/0/config"),
    "config record with a path": _set("providers/0/config/path", "/etc/xdg/license-classification/licensee.json"),
    "config record without content": _delete("producer/config/content"),
    "core config content outside its schema": _set("producer/config/content/license_files", "licen[cs]e"),
    "core config with declaring labels": _set("producer/config/content/declaring_labels", ["text"]),
    "scancode config outside its schema": _set("providers/1/config/content/timeout", 0),
    "licensee config under scancode's schema": lambda d: d["providers"][0]["config"].update(
        helpers.record(helpers.SCANCODE_CONFIG)
    ),
}


@pytest.mark.parametrize("mutation", EVIDENCE_INVALID.values(), ids=EVIDENCE_INVALID.keys())
def test_invalid_evidence_is_rejected(mutation: Mutation) -> None:
    document = helpers.evidence()
    mutation(document)
    assert schema.problems("license-evidence", document) != []


@pytest.mark.parametrize(
    "expression", ["LicenseRef-Liferay-DXP-EULA-2.0.0-2023-06", "GPL-3.0", "MIT AND(BSD-2-Clause)", "mit with x"]
)
def test_a_provider_expression_is_recorded_as_written(expression: str) -> None:
    document = helpers.evidence()
    helpers.set_at(document, "findings/2/detections/0/expression", expression)
    assert schema.problems("license-evidence", document) == []
    assert evidence.consistency_problems(document) == []


EVIDENCE_INCONSISTENT: dict[str, Mutation] = {
    "duplicate file": lambda d: d["files"].append(copy.deepcopy(d["files"][1])),
    "second entry of a provider": lambda d: d["providers"].append(copy.deepcopy(d["providers"][0])),
    "finding for an unlisted file": _set("findings/2/path", "COPYING"),
    "second finding of one provider": lambda d: d["findings"].append(copy.deepcopy(d["findings"][1])),
    "finding of a provider that did not run": _set("findings/2/provider/version", "32.0.0"),
    "error of a provider that did not run": _set("files/2/errors/0/provider/version", "9"),
    "finding and error of one file": lambda d: d["findings"].append(
        {"path": "README", "provider": helpers.LICENSEE, "detections": []}
    ),
    "match from an unlisted file": _set("findings/2/detections/0/matches/0/from_file", "COPYING"),
    "malformed expression": _set("findings/2/detections/0/expression", "MIT AND"),
    "malformed match expression": _set("findings/2/detections/0/matches/0/expression", "MIT OR"),
    "reserved detection name": _set("findings/2/detections/0/expression", "licenseref-SHA256-" + "a" * 64),
    "reserved match name": _set("findings/2/detections/0/matches/0/expression", "LicenseRef-sha256-x"),
    "reserved unknown name": _set("providers/1/unknown", ["LicenseRef-sha256-x"]),
    "unknown out of order": _set("providers/1/unknown", ["b", "a"]),
    "match that ends before it starts": _set("findings/2/detections/0/matches/0/start_line", 22),
    "rule of evidence that the config lacks": _set("findings/2/detections/0/rule_of_evidence", "S9"),
    "rule of evidence of another provider": _set("findings/2/detections/0/rule_of_evidence", "L1"),
    "admitted without a rule": _delete("findings/2/detections/0/rule_of_evidence"),
    "duplicate reading id": _set("readings/1/id", "r1"),
    "supersedes a later reading": _set("readings/0/supersedes", ["r2"]),
    "supersedes a newer reading": _set("readings/2/date", "2026-11-30"),
    "a text name of a reading without a digest": _set("readings/0/expression", "LicenseRef-sha256-abc"),
    "config digest not of its content": _set("providers/0/config/sha256", helpers.SHA_A),
    "producer digest not of its content": _set("producer/config/sha256", helpers.SHA_A),
    "core config with an invalid pattern": lambda d: d["producer"].update(
        {"config": helpers.record({**helpers.CORE, "manifests": ["Package.json"]})}
    ),
    "provider config whose rules share an id": lambda d: d["providers"][0].update(
        {"config": helpers.record({**helpers.LICENSEE_CONFIG, "rules_of_evidence": [
            helpers.LICENSEE_CONFIG["rules_of_evidence"][0], helpers.LICENSEE_CONFIG["rules_of_evidence"][0]
        ]})}
    ),
    "pattern the core config lacks": _set("files/1/pattern", "notice"),
    "pattern of another list": _set("files/2/pattern", "licen[cs]e"),
    "referred by an unlisted file": _set("files/0/referenced_by", ["COPYING"]),
    "referred by itself": _set("files/0/referenced_by", ["GNU_GPL"]),
    "malformed declared expression": _set("providers/1/declared_expression", "MIT OR"),
}


@pytest.mark.parametrize("mutation", EVIDENCE_INCONSISTENT.values(), ids=EVIDENCE_INCONSISTENT.keys())
def test_inconsistent_evidence_is_rejected(mutation: Mutation) -> None:
    document = helpers.evidence()
    mutation(document)
    assert schema.problems("license-evidence", document) == []
    assert evidence.consistency_problems(document) != []


def test_a_contested_detection_needs_no_rule() -> None:
    document = helpers.evidence()
    helpers.set_at(document, "findings/2/detections/0/verdict", "contested")
    del document["findings"][2]["detections"][0]["rule_of_evidence"]
    assert schema.problems("license-evidence", document) == []
    assert evidence.consistency_problems(document) == []


def test_digests_of_several_texts_combine_into_one() -> None:
    assert evidence.dig([helpers.SHA_A]) == helpers.SHA_A
    assert evidence.dig([helpers.SHA_A, helpers.SHA_A]) == helpers.SHA_A
    combined = hashlib.sha256(f"{helpers.SHA_A}\n{helpers.SHA_B}".encode()).hexdigest()
    assert evidence.dig([helpers.SHA_A, helpers.SHA_B, helpers.SHA_A]) == combined
    assert evidence.dig([helpers.SHA_B, helpers.SHA_A]) != combined


def test_evidence_reads_and_writes_canonically(tmp_path: Path) -> None:
    document = helpers.evidence()
    document["files"].reverse()
    path = tmp_path / "license-evidence.json"
    path.write_text(json.dumps(document))
    loaded = evidence.read(path)
    assert evidence.Evidence.from_json(loaded.to_json()).to_json() == loaded.to_json()
    loaded.write(tmp_path / "out.json")
    assert canonical.is_canonical((tmp_path / "out.json").read_bytes())
    assert loaded.to_json()["files"][0]["path"] == "GNU_GPL"
    assert loaded.sha256() == canonical.sha256(helpers.evidence())


def test_evidence_read_reports_inconsistency(tmp_path: Path) -> None:
    document = helpers.evidence()
    document["findings"][1]["path"] = "COPYING"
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
    "default on a text named as a license": lambda d: d["defaults"].append(
        helpers.license_default("LicenseRef-sha256-" + helpers.SHA_A)
    ),
    "missing providers": _delete("providers"),
    "providers that combine most-restrictive": _set("providers/combining", "most-restrictive"),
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
    "a scan settlement with a reason": _set("roles/project/settled_by/LICENSE", {"kind": "scan", "reason": "r"}),
    "an open item of an unknown kind": _set(
        "open_items",
        [{"kind": "contested", "subject": "README", "topic": "license", "paths": ["README"], "question": "What?"}],
    ),
    "a concluded expression with a malformed text name": _set("concluded/expression", "LicenseRef-sha256-abc AND MIT"),
    "ruleset without digest": _delete("ruleset/sha256"),
}


@pytest.mark.parametrize("mutation", DETERMINATION_INVALID.values(), ids=DETERMINATION_INVALID.keys())
def test_invalid_determination_is_rejected(mutation: Mutation) -> None:
    document = helpers.determination()
    mutation(document)
    assert schema.problems("determination", document) != []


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


@pytest.mark.parametrize("kind", ["detection", "file"])
def test_items_about_files_are_valid(kind: str) -> None:
    document = helpers.determination()
    document["status"] = "undetermined"
    document["concluded"] = {"class": None, "expression": None}
    document["open_items"] = [
        {"kind": kind, "subject": "README.md", "topic": "license", "paths": ["README.md"], "question": "What?"}
    ]
    assert schema.problems("determination", document) == []


def test_a_concluded_expression_keeps_a_providers_licenseref_name() -> None:
    document = helpers.determination()
    document["concluded"]["expression"] = "LicenseRef-Liferay-DXP-EULA-2.0.0-2023-06 AND MIT"
    document["licenses"][0]["subject"]["license"] = "LicenseRef-Liferay-DXP-EULA-2.0.0-2023-06"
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


def test_evidence_lists_the_providers_that_ran() -> None:
    document = helpers.evidence()
    assert evidence.Evidence.from_json(document).to_json() == document
    document["providers"][1]["version"] = "32.0.0"
    assert evidence.consistency_problems(document) == [
        "/findings/0: the provider 'scancode-toolkit' at version '33.0.0' is not in providers",
        "/findings/2: the provider 'scancode-toolkit' at version '33.0.0' is not in providers",
        "/findings/3: the provider 'scancode-toolkit' at version '33.0.0' is not in providers",
    ]
