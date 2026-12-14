from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from license_classification import canonical, carry, cli, schema, sourcedata
from license_classification import evidence as ev
from license_classification import ruleset as rs
from tests import helpers
from tests.test_determine import Det, declared, evidence, index, opener, reading, role, ruleset

CONTESTED = "Apache-2.0 AND LicenseRef-scancode-proprietary-license"
STATEMENT = helpers.SHA_C
PR = {"kind": "person", "id": "https://github.com/example/heroes/pull/7"}


def _evidence(
    readings: Sequence[dict[str, Any]] = (),
    readme: str = "README.md",
    statement: str = STATEMENT,
    readme_text: str | None = None,
    verdict: str = "contested",
) -> dict[str, Any]:
    """Return evidence of a project with an MIT license file and a README whose one statement is contested, unless a
    verdict says otherwise, with the given readings."""
    expression = CONTESTED if verdict == "contested" else "Apache-2.0"
    document = evidence(
        {"LICENSE": ["MIT"], readme: [Det(expression, verdict, text=statement)], "NOTICE": []},
        list(readings),
        kinds={readme: "readme"},
    )
    if readme_text is not None:
        next(f for f in document["files"] if f["path"] == readme)["text_sha256"] = readme_text
    return document


def _signed(data: dict[str, Any]) -> dict[str, Any]:
    return {**data, "reader": dict(PR)}


RECORD = [_signed(declared("r1", ["README.md"], "Apache-2.0"))]


def _carry(record: dict[str, Any], new: dict[str, Any]) -> carry.Carry:
    return carry.carry(ev.Evidence.from_json(record), ev.Evidence.from_json(new))


def _added(record: dict[str, Any], new: dict[str, Any]) -> ev.Evidence:
    carried = _carry(record, new)
    return carry.add_carried(
        ev.Evidence.from_json(new), carried, "record.json", rs.Ruleset.from_json(ruleset()), index()
    )


def test_a_reading_carries_when_its_files_are_identical() -> None:
    updated = _added(_evidence(RECORD), _evidence())
    assert [r.to_json() for r in updated.readings] == RECORD


def test_a_reading_carries_when_only_text_outside_the_detections_changed() -> None:
    new = _evidence(readme_text=helpers.SHA_D)
    result = _carry(_evidence(RECORD), new)
    assert [o.to_json() for o in result.outcomes] == [{"id": "r1", "carried": True, "stale": []}]
    assert [r.id for r in result.readings] == ["r1"]


def test_a_reading_does_not_carry_when_a_cited_file_moved() -> None:
    result = _carry(_evidence(RECORD), _evidence(readme="README.rst"))
    assert result.readings == ()
    assert result.outcomes[0].render() == "  r1: not carried: README.md is not a declaring file of the evidence"
    assert result.outcomes[0].to_json()["stale"] == [{"reading": "r1", "path": "README.md", "condition": "missing"}]


def test_a_reading_does_not_carry_when_the_detections_of_a_cited_file_changed() -> None:
    result = _carry(_evidence(RECORD), _evidence(statement=helpers.SHA_D, readme_text=helpers.SHA_D))
    assert result.readings == ()
    assert result.outcomes[0].render() == (
        "  r1: not carried: README.md has neither the text nor the detections that it has in the stored evidence"
    )


def test_a_reading_does_not_carry_when_it_cites_a_path_the_stored_evidence_does_not_list() -> None:
    record = _evidence([_signed(declared("r1", ["README.md", "COPYING"], "Apache-2.0"))])
    result = _carry(record, _evidence())
    assert [s.to_json() for s in result.outcomes[0].stale] == [
        {"reading": "r1", "path": "COPYING", "condition": "unrecorded"}
    ]


def test_a_file_without_detections_carries_only_with_the_same_text() -> None:
    record = _evidence([declared("r1", ["NOTICE"], "MIT")])
    changed = _evidence()
    next(f for f in changed["files"] if f["path"] == "NOTICE")["text_sha256"] = helpers.SHA_D
    assert [r.id for r in _carry(record, _evidence()).readings] == ["r1"]
    assert _carry(record, changed).outcomes[0].stale[0].condition == "changed"


def test_a_reading_carries_with_the_readings_it_supersedes_and_only_when_they_carry() -> None:
    first = declared("r1", ["NOTICE"], "MIT")
    second = {**declared("r2", ["README.md"], "Apache-2.0", "2026-12-02"), "supersedes": ["r1"]}
    note = reading("r3", "note", "2026-12-02", ["LICENSE"])
    record = _evidence([first, second, note])
    result = _carry(record, _evidence())
    assert [r.id for r in result.readings] == ["r1", "r2", "r3"]
    assert result.outcomes[0].render() == "  r1: carried with r2, which supersedes it"
    changed = _evidence()
    next(f for f in changed["files"] if f["path"] == "NOTICE")["text_sha256"] = helpers.SHA_D
    result = _carry(record, changed)
    assert [r.id for r in result.readings] == ["r3"]
    assert [o.render() for o in result.outcomes] == [
        "  r1: not carried with r2, which supersedes it",
        "  r2: not carried: NOTICE, cited by r1, which it supersedes, has neither the text nor the detections that it "
        "has in the stored evidence",
        "  r3: carried",
    ]


def test_carried_readings_that_change_nothing_are_refused_by_name() -> None:
    new = _evidence(verdict="admitted")
    with pytest.raises(schema.DocumentError) as raised:
        _added(_evidence(RECORD), new)
    assert list(raised.value.problems) == ["changes nothing in the determination"]
    with pytest.raises(schema.DocumentError) as raised:
        _added(_evidence(RECORD), _evidence([role("r1", "LICENSE", "docs")]))
    assert list(raised.value.problems) == ["reading r1: a second reading with the id 'r1'"]


def _write(path: Path, document: dict[str, Any]) -> Path:
    canonical.write(path, document)
    return path


@pytest.fixture
def paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path, Path]:
    monkeypatch.setattr(sourcedata, "open_index", opener(index()))
    ruleset_path = _write(tmp_path / "ruleset.json", ruleset())
    return _write(tmp_path / "record.json", _evidence(RECORD)), _write(tmp_path / "new.json", _evidence()), ruleset_path


def test_cli_carries_readings_in_place_or_to_another_file(
    tmp_path: Path, paths: tuple[Path, Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    record, new, ruleset_path = paths
    original = new.read_bytes()
    output = tmp_path / "out.json"
    argv = ["review", str(new), "--carry-readings", str(record), "--ruleset", str(ruleset_path)]
    assert cli.main([*argv, "-o", str(output)]) == cli.EXIT_OK
    assert new.read_bytes() == original
    assert [r.to_json() for r in ev.read(output).readings] == RECORD
    assert capsys.readouterr().out == (
        f"Readings carried from the stored evidence: 1 of 1\n  r1: carried\n{output}: carried readings r1\n"
    )
    assert cli.main(argv) == cli.EXIT_OK
    assert new.read_bytes() == output.read_bytes()


def test_cli_reports_as_json_and_writes_nothing_when_no_reading_carries(
    tmp_path: Path, paths: tuple[Path, Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    record, _, ruleset_path = paths
    moved = _write(tmp_path / "moved.json", _evidence(readme="README.rst"))
    original = moved.read_bytes()
    argv = ["review", str(moved), "--carry-readings", str(record), "--ruleset", str(ruleset_path), "--json"]
    assert cli.main(argv) == cli.EXIT_OK
    assert moved.read_bytes() == original
    out = capsys.readouterr().out.encode()
    assert canonical.is_canonical(out)
    report = canonical.loads(out)
    assert report["record"]["sha256"] == ev.read(record).sha256()
    assert report["readings"] == [
        {"id": "r1", "carried": False, "stale": [{"reading": "r1", "path": "README.md", "condition": "missing"}]}
    ]


def test_cli_refuses_carried_readings_that_change_nothing_and_writes_nothing(
    tmp_path: Path, paths: tuple[Path, Path, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    record, _, ruleset_path = paths
    admitted = _write(tmp_path / "admitted.json", _evidence(verdict="admitted"))
    original = admitted.read_bytes()
    output = tmp_path / "out.json"
    argv = ["review", str(admitted), "--carry-readings", str(record), "--ruleset", str(ruleset_path)]
    assert cli.main([*argv, "-o", str(output)]) == cli.EXIT_INVALID
    assert admitted.read_bytes() == original
    assert not output.exists()
    captured = capsys.readouterr()
    assert "  r1: carried\n" in captured.out
    assert captured.err == f"{record}: changes nothing in the determination\n"


@pytest.mark.parametrize("extra", [["--add-reading", "r.json"], ["--add-reading", "r.json", "--json"]])
def test_cli_refuses_carrying_and_adding_at_once(extra: list[str], paths: tuple[Path, Path, Path]) -> None:
    record, new, _ = paths
    assert cli.main(["review", str(new), "--carry-readings", str(record), *extra]) == cli.EXIT_USAGE
