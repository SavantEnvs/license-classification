import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

import pytest

from license_classification import canonical, cli, sourcedata
from license_classification import ruleset as rs
from license_classification.validate import validate_ruleset
from tests import helpers


class FakeIndex:
    """A source index over a fixed table of (source, license) entries."""

    def __init__(self, entries: Mapping[tuple[str, str], str], exceptions: Iterable[tuple[str, str]] = ()) -> None:
        self.entries = dict(entries)
        self.exceptions = set(exceptions)
        self.lookups: list[tuple[str, str]] = []

    def lookup(self, source: str, license_id: str) -> str | None:
        self.lookups.append((source, license_id))
        return self.entries.get((source, license_id))

    def is_exception(self, source: str, license_id: str) -> bool:
        return (source, license_id) in self.exceptions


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
    document["defaults"].append(helpers.license_default("LicenseRef-scancode-custom"))
    index = FakeIndex({})
    assert validate_ruleset(_write(tmp_path, document), _opener(index)) == []
    assert index.lookups == [("scancode", "LicenseRef-scancode-custom")]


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


EXCEPTIONS: dict[str, tuple[str, str]] = {
    "an SPDX exception": ("Classpath-exception-2.0", "spdx"),
    "a ScanCode exception": ("LicenseRef-scancode-avisynth-c-exception", "scancode"),
}


@pytest.mark.parametrize(("license_id", "source"), EXCEPTIONS.values(), ids=EXCEPTIONS.keys())
def test_default_on_an_exception_on_its_own_fails(tmp_path: Path, license_id: str, source: str) -> None:
    document = helpers.ruleset()
    document["defaults"].append(helpers.license_default(license_id))
    index = FakeIndex({}, [(source, license_id)])
    [problem] = validate_ruleset(_write(tmp_path, document), _opener(index))
    assert f"{license_id!r} is a license exception according to source {source!r}" in problem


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
    "duplicate default id": (
        _mutated("defaults/1", {**helpers.ruleset()["defaults"][1], "id": "codec-text"}),
        "duplicate id",
    ),
}


@pytest.mark.parametrize(("document", "expected"), INCONSISTENT.values(), ids=INCONSISTENT.keys())
def test_inconsistent_ruleset_fails(tmp_path: Path, document: dict[str, Any], expected: str) -> None:
    problems = validate_ruleset(_write(tmp_path, document), _unopenable)
    assert any(expected in p for p in problems), problems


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
