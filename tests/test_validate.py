import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

import pytest

from license_classification import canonical, cli, schema, sourcedata
from license_classification import ruleset as rs
from license_classification.validate import validate_ruleset
from tests import helpers
from tests import test_determine


class FakeIndex(test_determine.FakeIndex):
    """A source index over a fixed table of (source, license) entries that records the lookups made."""

    def __init__(
        self, entries: Mapping[tuple[str, str], str], exceptions: Iterable[str] = (), unknown: Iterable[str] = ()
    ) -> None:
        super().__init__(entries, set(exceptions), set(unknown))
        self.lookups: list[tuple[str, str]] = []

    def lookup(self, source: str, license_id: str) -> str | None:
        self.lookups.append((source, license_id))
        return super().lookup(source, license_id)


def _opener(index: sourcedata.SourceIndex) -> Any:
    def open_index(ruleset: rs.Ruleset) -> sourcedata.SourceIndex:
        return index

    return open_index


def _unopenable(ruleset: rs.Ruleset) -> sourcedata.SourceIndex:
    raise AssertionError("the source index was opened")


def _write(tmp_path: Path, document: dict[str, Any]) -> Path:
    path = tmp_path / "ruleset.json"
    canonical.write(path, document)
    return path


def test_valid_ruleset_without_license_defaults_needs_no_source_data(tmp_path: Path) -> None:
    assert validate_ruleset(_write(tmp_path, helpers.ruleset()), _unopenable) == []


def test_default_on_a_license_no_source_has_passes(tmp_path: Path) -> None:
    document = helpers.ruleset()
    document["defaults"].append(helpers.license_default("Custom-1.0"))
    index = FakeIndex({})
    assert validate_ruleset(_write(tmp_path, document), _opener(index)) == []
    assert index.lookups == [("scancode", "Custom-1.0")]


def test_default_on_a_licenseref_name_that_a_source_lists_passes(tmp_path: Path) -> None:
    document = helpers.ruleset()
    document["defaults"].append(helpers.license_default("LicenseRef-scancode-warranty-disclaimer"))
    index = FakeIndex({("scancode", "LicenseRef-scancode-warranty-disclaimer"): "Unstated License"})
    assert validate_ruleset(_write(tmp_path, document), _opener(index)) == []


@pytest.mark.parametrize(
    "license_id",
    ["LicenseRef-Liferay-DXP-EULA-2.0.0-2023-06", "MIT WITH LicenseRef-scancode-custom-exception"],
)
def test_default_on_a_licenseref_name_that_no_source_lists_fails(tmp_path: Path, license_id: str) -> None:
    document = helpers.ruleset()
    document["defaults"].append(helpers.license_default(license_id))
    [problem] = validate_ruleset(_write(tmp_path, document), _opener(FakeIndex({})))
    assert "is not a name that any source of the ruleset lists" in problem


UNKNOWN = "LicenseRef-scancode-unknown-license-reference"


@pytest.mark.parametrize("license_id", [UNKNOWN, f"MIT WITH {UNKNOWN}", f"{UNKNOWN} WITH Classpath-exception-2.0"])
def test_default_on_an_unknown_identifier_alone_or_in_a_pair_fails(tmp_path: Path, license_id: str) -> None:
    document = helpers.ruleset()
    document["defaults"].append(helpers.license_default(license_id))
    index = FakeIndex({("scancode", UNKNOWN): "Unstated License"}, unknown=[UNKNOWN])
    [problem] = validate_ruleset(_write(tmp_path, document), _opener(index))
    assert "is an unknown identifier" in problem and "digest" in problem


def test_default_where_the_source_value_is_unmapped_passes(tmp_path: Path) -> None:
    document = helpers.ruleset()
    document["defaults"].append(helpers.license_default("CC-BY-SA-4.0"))
    index = FakeIndex({("scancode", "CC-BY-SA-4.0"): "Proprietary Free"})
    assert validate_ruleset(_write(tmp_path, document), _opener(index)) == []


def test_default_that_overrides_an_authority_fails(tmp_path: Path) -> None:
    document = helpers.ruleset()
    document["defaults"].append(helpers.license_default("EPL-1.0"))
    index = FakeIndex({("scancode", "EPL-1.0"): "Copyleft"})
    [problem] = validate_ruleset(_write(tmp_path, document), _opener(index))
    assert "covers what an authority answers" in problem and "'scancode'" in problem and "'strong'" in problem


def test_wildcard_mapping_counts_as_an_answer(tmp_path: Path) -> None:
    document = helpers.ruleset()
    document["defaults"].append(helpers.license_default("Zlib", "open-source", "no"))
    index = FakeIndex({("scancode", "Zlib"): "Permissive"})
    [problem] = validate_ruleset(_write(tmp_path, document), _opener(index))
    assert "covers what an authority answers" in problem


PAIR = "GPL-2.0-only WITH Classpath-exception-2.0"


@pytest.mark.parametrize("walks", [["pair", "base"], ["base", "pair"], ["pair"]])
def test_default_on_a_pair_that_an_authority_answers_for_the_pair_fails(tmp_path: Path, walks: list[str]) -> None:
    document = helpers.ruleset()
    document["combination"]["exceptions"]["walks"] = walks
    document["defaults"].append(helpers.license_default(PAIR))
    index = FakeIndex({("scancode", PAIR): "Copyleft Limited"})
    [problem] = validate_ruleset(_write(tmp_path, document), _opener(index))
    assert "covers what an authority answers" in problem and repr(PAIR) in problem


def test_default_on_a_pair_whose_base_license_is_answered_passes(tmp_path: Path) -> None:
    document = helpers.ruleset()
    document["defaults"].append(helpers.license_default(PAIR))
    index = FakeIndex({("scancode", "GPL-2.0-only"): "Copyleft"})
    assert validate_ruleset(_write(tmp_path, document), _opener(index)) == []
    assert index.lookups == [("scancode", PAIR)]


def test_default_on_a_base_license_whose_pair_is_answered_passes(tmp_path: Path) -> None:
    document = helpers.ruleset()
    document["defaults"].append(helpers.license_default("GPL-2.0-only"))
    index = FakeIndex({("scancode", PAIR): "Copyleft Limited"})
    assert validate_ruleset(_write(tmp_path, document), _opener(index)) == []
    assert index.lookups == [("scancode", "GPL-2.0-only")]


@pytest.mark.parametrize("walks", [["base"], ["pair"]])
def test_default_on_a_pair_without_a_pair_walk_fails(tmp_path: Path, walks: list[str]) -> None:
    document = helpers.ruleset()
    document["combination"]["exceptions"]["walks"] = walks
    document["defaults"].append(helpers.license_default(PAIR))
    problems = validate_ruleset(_write(tmp_path, document), _opener(FakeIndex({})))
    if walks == ["pair"]:
        assert problems == []
    else:
        [problem] = problems
        assert "no 'pair' walk" in problem and "never be consulted" in problem


def test_default_on_a_base_license_without_a_base_walk_passes(tmp_path: Path) -> None:
    document = helpers.ruleset()
    document["combination"]["exceptions"]["walks"] = ["pair"]
    document["defaults"].append(helpers.license_default("GPL-2.0-only"))
    assert validate_ruleset(_write(tmp_path, document), _opener(FakeIndex({}))) == []


@pytest.mark.parametrize("license_id", ["Classpath-exception-2.0", "LicenseRef-scancode-avisynth-c-exception"])
def test_default_on_an_exception_on_its_own_fails(tmp_path: Path, license_id: str) -> None:
    document = helpers.ruleset()
    document["defaults"].append(helpers.license_default(license_id))
    index = FakeIndex({("scancode", license_id): "Copyleft Limited"}, [license_id])
    [problem] = validate_ruleset(_write(tmp_path, document), _opener(index))
    assert f"{license_id!r} is a license exception according to the ruleset's sources" in problem


def test_default_on_a_pair_whose_base_is_an_exception_identifier_passes(tmp_path: Path) -> None:
    document = helpers.ruleset()
    document["defaults"].append(helpers.license_default("Classpath-exception-2.0 WITH LLVM-exception"))
    index = FakeIndex({}, ["Classpath-exception-2.0", "LLVM-exception"])
    assert validate_ruleset(_write(tmp_path, document), _opener(index)) == []


def test_an_exception_no_source_names_cannot_be_told_from_a_license(tmp_path: Path) -> None:
    document = helpers.ruleset()
    document["defaults"].append(helpers.license_default("Classpath-exception-2.0"))
    assert validate_ruleset(_write(tmp_path, document), _opener(FakeIndex({}))) == []


def _mutated(path: str, value: Any) -> dict[str, Any]:
    return helpers.set_at(helpers.ruleset(), path, value)


INCONSISTENT: dict[str, tuple[dict[str, Any], str]] = {
    "unknown source": (_mutated("authorities/copyleft/order/0/source", "osadl"), "unknown source 'osadl'"),
    "value outside vocabulary": (
        _mutated("authorities/copyleft/order/0/map", {"copyleft": "strong"}),
        "not in the vocabulary",
    ),
    "map to a non-answer": (_mutated("authorities/copyleft/order/0/map", {"Copyleft": "maximal"}), "not an answer"),
    "class outside ranking": (_mutated("combination/ranking", ["non-open-source", "strong", "permissive"]), "ranking"),
    "unknown ask_when question": (_mutated("authorities/copyleft/ask_when", {"kind": ["x"]}), "unknown question"),
    "ask_when cycle": (
        _mutated("authorities/open-source/ask_when", {"copyleft": ["strong"]}),
        "depends on itself through other questions",
    ),
    "default on an unknown question": (
        _mutated("defaults/0", {**helpers.ruleset()["defaults"][0], "question": "kind"}),
        "unknown question",
    ),
    "default with a non-answer": (
        _mutated("defaults/0", {**helpers.ruleset()["defaults"][0], "answer": "maybe"}),
        "not an answer",
    ),
    "default on a keyword": (
        _mutated("defaults/0/applies_to", {"license": "AND"}),
        "is not a license expression",
    ),
    "default on a pair with a keyword": (
        _mutated("defaults/0/applies_to", {"license": "Foo WITH or"}),
        "is not a license expression",
    ),
    "a provider that scan does not run": (
        _mutated("providers/order", ["scancode-toolkit", "fossology"]),
        "'fossology' is not a provider that scan runs",
    ),
    "duplicate default id": (
        _mutated("defaults/1", {**helpers.ruleset()["defaults"][1], "id": "codec-text"}),
        "duplicate id",
    ),
}


@pytest.mark.parametrize(("document", "expected"), INCONSISTENT.values(), ids=INCONSISTENT.keys())
def test_inconsistent_ruleset_fails(tmp_path: Path, document: dict[str, Any], expected: str) -> None:
    problems = validate_ruleset(_write(tmp_path, document), _unopenable)
    assert any(expected in p for p in problems), problems


SCHEMA_SUBJECTS = {
    "MIT": True,
    "GPL-2.0-only WITH Classpath-exception-2.0": True,
    "LicenseRef-Liferay-DXP-EULA-2.0.0-2023-06": True,
    "X with Y": False,
    "X  WITH Y": False,
    "LicenseRef-sha256-" + "a" * 64: False,
    "MIT WITH LicenseRef-sha256-" + "a" * 64: False,
    "DocumentRef-x": False,
    "MIT WITH AdditionRef-x": False,
}


@pytest.mark.parametrize(("license_id", "valid"), SCHEMA_SUBJECTS.items(), ids=SCHEMA_SUBJECTS.keys())
def test_the_schema_fixes_the_form_of_a_license_subject(license_id: str, valid: bool) -> None:
    document = _mutated("defaults/0/applies_to", {"license": license_id})
    assert (schema.problems("ruleset", document) == []) == valid


@pytest.mark.parametrize(
    "providers",
    [
        {"order": [], "combining": "all"},
        {"order": ["licensee", "licensee"], "combining": "all"},
        {"order": ["licensee"], "combining": "most-restrictive"},
        {"order": ["licensee"]},
    ],
)
def test_the_schema_requires_providers_in_order_without_repetition(providers: dict[str, Any]) -> None:
    assert schema.problems("ruleset", {**helpers.ruleset(), "providers": providers}) != []


def test_ruleset_with_a_float_fails(tmp_path: Path) -> None:
    path = tmp_path / "ruleset.json"
    document = helpers.ruleset()
    document["version"] = 1.5
    path.write_text(json.dumps(document))
    [problem] = validate_ruleset(path, _unopenable)
    assert "floating-point" in problem


def test_ruleset_digest_is_of_the_canonical_form(tmp_path: Path) -> None:
    path = tmp_path / "ruleset.json"
    path.write_text(json.dumps(helpers.ruleset()))
    assert rs.read(path).sha256() == canonical.sha256(helpers.ruleset())


def test_source_homepage_is_kept(tmp_path: Path) -> None:
    document = helpers.ruleset()
    document["sources"]["spdx"]["homepage"] = "https://spdx.org/licenses/"
    ruleset = rs.read(_write(tmp_path, document))
    assert ruleset.sources["spdx"].homepage == "https://spdx.org/licenses/"
    assert ruleset.to_json() == document


def test_cli_validate_exit_status(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    valid = _write(tmp_path, helpers.ruleset())
    assert cli.main(["validate", "--ruleset", str(valid)]) == cli.EXIT_OK
    assert "valid" in capsys.readouterr().out

    invalid = tmp_path / "invalid.json"
    canonical.write(invalid, {**helpers.ruleset(), "name": "Not A Name"})
    assert cli.main(["validate", "--ruleset", str(invalid)]) == cli.EXIT_INVALID
    assert "/name" in capsys.readouterr().err

    assert cli.main(["validate", "--ruleset", str(tmp_path / "missing.json")]) == cli.EXIT_INVALID

    needs_data = tmp_path / "needs-data.json"
    document = helpers.ruleset()
    document["defaults"].append(helpers.license_default("MIT"))
    canonical.write(needs_data, document)
    assert cli.main(["validate", "--ruleset", str(needs_data)]) == cli.EXIT_UNAVAILABLE
