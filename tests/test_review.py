import copy
import io
import random
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest

from license_classification import canonical, cli, review, schema, sourcedata
from license_classification import evidence as ev
from license_classification import ruleset as rs
from license_classification.determine import determine
from tests import helpers
from tests.test_determine import ENTRIES, TEXT, FakeIndex, evidence, reading, ruleset

LICENSEE = {"name": "licensee", "version": "10.1.0"}
SCANCODE = {"name": "scancode-toolkit", "version": "33.0.0"}


def _with_licensee(document: dict[str, Any], path: str, detections: list[dict[str, Any]]) -> dict[str, Any]:
    document["findings"].append({"path": path, "tool": LICENSEE, "detections": detections})
    if all(t["name"] != LICENSEE["name"] for t in document["tools"]):
        document["tools"].append(helpers.tool_run(LICENSEE, helpers.LICENSEE_CONFIG))
    return document


def _license(expression: str) -> dict[str, Any]:
    return {"kind": "license", "expression": expression, "scores": {"score": "100.0"}}


def _unreadable(document: dict[str, Any], path: str) -> dict[str, Any]:
    [entry] = [f for f in document["files"] if f["path"] == path]
    entry["errors"] = [{"tool": SCANCODE, "message": "timeout"}]
    return document


def _opener(entries: Mapping[tuple[str, str], str]) -> Callable[[rs.Ruleset, Path | None], sourcedata.SourceIndex]:
    def open_index(ruleset: rs.Ruleset, root: Path | None = None) -> sourcedata.SourceIndex:
        return FakeIndex(entries)

    return open_index


def sample() -> dict[str, Any]:
    """Return evidence with one of each thing that needs a reader, and one file the tools agree on."""
    document = evidence(
        {
            "LICENSE": ("project", ["MIT"]),
            "COPYING": ("project", ["MIT AND CC-BY-3.0"]),
            "README.md": ("project", ["MIT"]),
            "third_party/x/LICENSE": ("unclear", ["GPL-2.0-only"]),
            "src/big.c": ("project", []),
            "vendor/codec/LICENSE": ("vendored", [("unknown", TEXT)]),
        }
    )
    _with_licensee(document, "COPYING", [_license("MIT")])
    _with_licensee(document, "README.md", [_license("MIT")])
    return _unreadable(document, "src/big.c")


def listed(document: dict[str, Any]) -> dict[str, Any]:
    return review.review(ev.Evidence.from_json(document)).to_json()


def under_ruleset(
    document: dict[str, Any], entries: Mapping[tuple[str, str], str] | None = None
) -> tuple[review.Review, str]:
    parsed = ev.Evidence.from_json(document)
    determination = determine(parsed, rs.Ruleset.from_json(ruleset()), FakeIndex(entries or {}))
    return review.review(parsed, determination), determination.status


def test_lists_what_needs_a_reader_without_a_ruleset() -> None:
    result = listed(sample())
    assert result["unclear_roles"] == [{"path": "third_party/x/LICENSE", "reason": "from its location"}]
    assert result["unread_files"] == [{"path": "src/big.c", "errors": [{"tool": SCANCODE, "message": "timeout"}]}]
    assert result["unknown_texts"] == [{"text_sha256": TEXT, "paths": ["vendor/codec/LICENSE"]}]
    assert result["disagreements"] == [
        {
            "path": "COPYING",
            "tools": [
                {"tool": LICENSEE, "expressions": ["MIT"], "texts": []},
                {"tool": SCANCODE, "expressions": ["MIT AND CC-BY-3.0"], "texts": []},
            ],
        }
    ]
    assert result["determination"] is None


def test_tools_that_name_the_same_licenses_agree() -> None:
    document = evidence({"LICENSE": ("project", ["MIT AND Apache-2.0"])})
    _with_licensee(document, "LICENSE", [_license("Apache-2.0"), _license("MIT")])
    assert listed(document)["disagreements"] == []


def test_a_file_a_reading_cites_no_longer_needs_a_reader() -> None:
    document = sample()
    document["readings"] = [
        reading("r1", "note", "2026-12-01", ["COPYING", "src/big.c", "vendor/codec/LICENSE"]),
        reading("r2", "role", "2026-12-01", ["third_party/x/LICENSE"], path="third_party", role="vendored"),
    ]
    result = listed(document)
    assert [result[k] for k in ("unclear_roles", "unread_files", "unknown_texts", "disagreements")] == [[], [], [], []]


def test_a_superseded_reading_no_longer_counts_as_read() -> None:
    document = sample()
    document["readings"] = [
        reading("r1", "note", "2026-12-01", ["COPYING"]),
        reading("r2", "note", "2026-12-02", ["LICENSE"], supersedes=["r1"]),
    ]
    assert [d["path"] for d in listed(document)["disagreements"]] == ["COPYING"]


def test_a_role_reading_of_unclear_keeps_the_path_listed() -> None:
    document = sample()
    document["readings"] = [
        reading("r1", "role", "2026-12-01", ["third_party/x/LICENSE"], path="third_party/x", role="unclear")
    ]
    assert listed(document)["unclear_roles"] == [
        {"path": "third_party/x/LICENSE", "reason": "reading r1 states the role is unclear"}
    ]


def test_the_list_does_not_depend_on_the_order_of_the_evidence() -> None:
    document = sample()
    expected = canonical.dumps(listed(document))
    for seed in range(5):
        shuffled = copy.deepcopy(document)
        random.Random(seed).shuffle(shuffled["files"])
        random.Random(seed).shuffle(shuffled["findings"])
        assert canonical.dumps(listed(shuffled)) == expected


def test_splits_open_items_between_readers_and_the_ruleset_owner() -> None:
    document = evidence(
        {
            "LICENSE": ("project", ["LicenseRef-scancode-custom"]),
            "third_party/x/LICENSE": ("unclear", ["MIT"]),
            "vendor/codec/LICENSE": ("vendored", [("unknown", TEXT)]),
            "src/big.c": ("project", []),
        }
    )
    result, status = under_ruleset(_unreadable(document, "src/big.c"))
    assert status == "undetermined"
    assert result.open is not None
    readers = [(i.item.kind, i.item.subject, i.reading) for i in result.open.for_readers]
    assert readers == [
        ("file", "src/big.c", "declared"),
        ("role", "third_party/x/LICENSE", "role"),
        ("text", TEXT, "declared"),
    ]
    assert [(i.kind, i.subject) for i in result.open.for_ruleset_owner] == [("license", "LicenseRef-scancode-custom")]
    text = result.render()
    assert "Open items only the ruleset's owner can settle: 1" in text
    assert "defaults" in text


def test_the_readings_review_asks_for_settle_its_open_items() -> None:
    document = evidence(
        {
            "LICENSE": ("project", ["MIT"]),
            "third_party/x/LICENSE": ("unclear", ["MIT"]),
            "vendor/codec/LICENSE": ("vendored", [("unknown", TEXT)]),
            "src/big.c": ("project", []),
        }
    )
    document = _unreadable(document, "src/big.c")
    before, _ = under_ruleset(document, ENTRIES)
    assert before.open is not None
    asked = {(i.item.kind, i.reading) for i in before.open.for_readers}
    assert asked == {("file", "declared"), ("role", "role"), ("text", "declared")}
    assert before.open.for_ruleset_owner == ()

    document["readings"] = [
        reading("r1", "role", "2026-12-01", ["third_party/x/LICENSE"], path="third_party", role="vendored"),
        reading("r2", "declared", "2026-12-01", ["src/big.c"], scope="src", expression="MIT"),
        reading("r3", "declared", "2026-12-01", ["vendor/codec/LICENSE"], scope="vendor/codec", expression="MIT"),
    ]
    after, status = under_ruleset(document, ENTRIES)
    assert after.open is not None
    assert (status, after.open.for_readers, after.open.for_ruleset_owner) == ("determined", (), ())


def _reading_file(tmp_path: Path, data: dict[str, Any], name: str = "reading.json") -> Path:
    path = tmp_path / name
    canonical.write(path, data)
    return path


def _determine(tmp_path: Path, evidence_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setattr(sourcedata, "open_index", _opener(ENTRIES))
    ruleset_path = tmp_path / "ruleset.json"
    canonical.write(ruleset_path, ruleset())
    output = tmp_path / "determination.json"
    argv = ["determine", str(evidence_path), "--ruleset", str(ruleset_path), "-o", str(output)]
    assert cli.main(argv) == cli.EXIT_OK
    result: dict[str, Any] = canonical.loads(output.read_bytes())
    return result


@pytest.fixture
def unclear_evidence(tmp_path: Path) -> Path:
    path = tmp_path / "evidence.json"
    canonical.write(
        path, evidence({"LICENSE": ("project", ["MIT"]), "third_party/x/LICENSE": ("unclear", ["GPL-2.0-only"])})
    )
    return path


def test_a_role_reading_settles_an_unclear_directory(
    tmp_path: Path, unclear_evidence: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = _determine(tmp_path, unclear_evidence, monkeypatch)
    assert before["status"] == "undetermined"
    assert [i["kind"] for i in before["open_items"]] == ["role"]

    role = reading("r1", "role", "2026-12-01", ["third_party/x/LICENSE"], path="third_party", role="vendored")
    assert (
        cli.main(["review", str(unclear_evidence), "--add-reading", str(_reading_file(tmp_path, role))]) == cli.EXIT_OK
    )
    assert canonical.is_canonical(unclear_evidence.read_bytes())
    assert ev.read(unclear_evidence).readings[-1].id == "r1"

    after = _determine(tmp_path, unclear_evidence, monkeypatch)
    assert (after["status"], after["concluded"]) == (
        "determined",
        {"class": "strong", "expression": "GPL-2.0-only AND MIT"},
    )
    assert after["roles"]["vendored"]["settled_by"] == {"third_party/x/LICENSE": {"kind": "reading", "reading": "r1"}}


def test_a_superseding_reading_replaces_the_older(
    tmp_path: Path, unclear_evidence: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    older = reading("r1", "role", "2026-12-01", ["third_party/x/LICENSE"], path="third_party", role="vendored")
    newer = reading(
        "r2", "role", "2026-12-02", ["third_party/x/LICENSE"], path="third_party", role="test", supersedes=["r1"]
    )
    for data in (older, newer):
        assert (
            cli.main(["review", str(unclear_evidence), "--add-reading", str(_reading_file(tmp_path, data))])
            == cli.EXIT_OK
        )
    assert [r.id for r in ev.read(unclear_evidence).readings] == ["r1", "r2"]
    after = _determine(tmp_path, unclear_evidence, monkeypatch)
    assert after["concluded"] == {"class": "permissive", "expression": "MIT"}
    assert after["roles"]["test"]["settled_by"] == {"third_party/x/LICENSE": {"kind": "reading", "reading": "r2"}}


def _refused(document: dict[str, Any], data: dict[str, Any]) -> list[str]:
    with pytest.raises(schema.DocumentError) as raised:
        review.add_reading(ev.Evidence.from_json(document), data, "reading.json")
    return list(raised.value.problems)


def test_a_reading_citing_a_file_not_in_the_evidence_is_refused() -> None:
    data = reading("r1", "note", "2026-12-01", ["LICENSE", "NOTICE"])
    assert _refused(sample(), data) == ["cites 'NOTICE', which is not a file of the evidence"]


def test_an_older_superseding_reading_is_refused() -> None:
    document = sample()
    document["readings"] = [reading("r1", "note", "2026-12-02", ["LICENSE"])]
    data = reading("r2", "note", "2026-12-01", ["LICENSE"], supersedes=["r1"])
    assert _refused(document, data) == ["supersedes 'r1', which has a later date"]


@pytest.mark.parametrize(
    ("data", "problem"),
    [
        (
            reading("r9", "note", "2026-12-03", ["LICENSE"], supersedes=["r0"]),
            "supersedes 'r0', which is not an earlier reading",
        ),
        (
            reading("r9", "note", "2026-12-03", ["LICENSE"], supersedes=["r1"]),
            "supersedes 'r1', which another reading already supersedes",
        ),
        (reading("r2", "note", "2026-12-03", ["LICENSE"]), "duplicate reading id 'r2'"),
        (
            reading("r9", "role", "2026-12-03", ["LICENSE"], path="lib", role="vendored"),
            "'lib' covers no file of the evidence",
        ),
        (reading("r9", "declared", "2026-12-03", ["LICENSE"], scope=".", expression="MIT OR"), "'MIT OR'"),
        (
            reading("r9", "role", "2026-12-03", ["LICENSE"], path="lib", role="bundled"),
            "is not valid under any of the given schemas",
        ),
        (reading("r9", "note", "2026-12-03", []), "files: [] should be non-empty"),
    ],
    ids=["unknown", "already superseded", "duplicate id", "covers nothing", "bad expression", "bad role", "no files"],
)
def test_an_invalid_reading_is_refused(data: dict[str, Any], problem: str) -> None:
    document = sample()
    document["readings"] = [
        reading("r1", "note", "2026-12-01", ["LICENSE"]),
        reading("r2", "note", "2026-12-02", ["LICENSE"], supersedes=["r1"]),
    ]
    found = _refused(document, data)
    assert any(problem in p for p in found), found


def test_a_reading_of_the_same_date_may_supersede() -> None:
    document = sample()
    document["readings"] = [reading("r1", "note", "2026-12-01", ["LICENSE"])]
    data = reading("r2", "note", "2026-12-01", ["LICENSE"], supersedes=["r1"])
    added = review.add_reading(ev.Evidence.from_json(document), data, "reading.json")
    assert [r.id for r in added.readings] == ["r1", "r2"]


def test_a_reading_keeps_the_producer_of_the_evidence() -> None:
    document = sample()
    document["producer"] = {**helpers.producer(), "version": "0.0.1"}
    added = review.add_reading(ev.Evidence.from_json(document), reading("r1", "note", "2026-12-01", ["LICENSE"]), "r.json")
    assert added.producer.tool == ev.Tool("license-classification", "0.0.1")
    assert added.producer.config.content == helpers.CORE
    assert added.roles_file.content == helpers.ROLES


def test_cli_adds_a_reading_to_another_file_or_from_standard_input(
    tmp_path: Path, unclear_evidence: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    original = unclear_evidence.read_bytes()
    data = reading("r1", "note", "2026-12-01", ["LICENSE"])
    output = tmp_path / "out.json"
    argv = ["review", str(unclear_evidence), "--add-reading", str(_reading_file(tmp_path, data)), "-o", str(output)]
    assert cli.main(argv) == cli.EXIT_OK
    assert unclear_evidence.read_bytes() == original
    assert [r.id for r in ev.read(output).readings] == ["r1"]

    monkeypatch.setattr(
        "sys.stdin", io.TextIOWrapper(io.BytesIO(canonical.dumps(reading("r2", "note", "2026-12-02", ["LICENSE"]))))
    )
    assert cli.main(["review", str(output), "--add-reading", "-"]) == cli.EXIT_OK
    assert [r.id for r in ev.read(output).readings] == ["r1", "r2"]
    assert f"{output}: added reading r2" in capsys.readouterr().out


def test_cli_refuses_an_invalid_reading_and_leaves_the_evidence(
    tmp_path: Path, unclear_evidence: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    original = unclear_evidence.read_bytes()
    data = reading("r1", "note", "2026-12-01", ["NOTICE"])
    path = _reading_file(tmp_path, data)
    assert cli.main(["review", str(unclear_evidence), "--add-reading", str(path)]) == cli.EXIT_INVALID
    assert unclear_evidence.read_bytes() == original
    assert f"{path}: cites 'NOTICE', which is not a file of the evidence" in capsys.readouterr().err

    (tmp_path / "float.json").write_text('{"id": 1.5}')
    assert (
        cli.main(["review", str(unclear_evidence), "--add-reading", str(tmp_path / "float.json")]) == cli.EXIT_INVALID
    )


@pytest.mark.parametrize(
    "extra",
    [["--add-reading", "r.json", "--json"], ["--add-reading", "r.json", "--ruleset", "ruleset.json"], ["-o", "out.json"]],
)
def test_cli_refuses_options_that_do_not_go_together(extra: list[str], unclear_evidence: Path) -> None:
    assert cli.main(["review", str(unclear_evidence), *extra]) == cli.EXIT_USAGE == 2


def test_cli_lists_as_text_and_as_canonical_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "evidence.json"
    canonical.write(path, sample())
    monkeypatch.setattr(sourcedata, "open_index", _opener({}))
    assert cli.main(["review", str(path), "--json"]) == cli.EXIT_OK
    out = capsys.readouterr().out.encode()
    assert canonical.is_canonical(out)
    listing = canonical.loads(out)
    assert listing["evidence"]["sha256"] == ev.read(path).sha256()
    assert listing["determination"]["ruleset"]["name"] == "reference"

    assert cli.main(["review", str(path)]) == cli.EXIT_OK
    text = capsys.readouterr().out
    assert "Paths whose role the scan left unclear: 1\n  third_party/x/LICENSE: from its location\n" in text
    assert "Open items under the ruleset reference 1.0.0 that a reading can settle:" in text

    ruleset_path = tmp_path / "ruleset.json"
    canonical.write(ruleset_path, ruleset())
    assert cli.main(["review", str(path), "--ruleset", str(ruleset_path), "--json"]) == cli.EXIT_OK
    determination = canonical.loads(capsys.readouterr().out.encode())["determination"]
    assert determination["ruleset"]["name"] == "test"
    assert [i["kind"] for i in determination["for_readers"]] == ["file", "role", "text"]


def test_lists_a_declared_reading_that_omits_a_detected_license() -> None:
    document = sample()
    document["readings"] = [
        reading("older", "declared", "2026-12-01", ["COPYING"], scope=".", expression="MIT AND CC-BY-3.0"),
        reading("newer", "declared", "2026-12-02", ["COPYING", "LICENSE"], scope=".", expression="MIT"),
    ]
    parsed = ev.Evidence.from_json(document)
    result = review.review(parsed)
    assert result.to_json()["unapplied_readings"] == [{"reading": "newer", "path": "COPYING", "omitted": ["CC-BY-3.0"]}]
    assert "  reading newer on COPYING omits CC-BY-3.0, which a tool detected there\n" in result.render()
    with_readings = determine(parsed, rs.Ruleset.from_json(ruleset()), FakeIndex(ENTRIES)).to_json()
    document["readings"] = []
    without = determine(ev.Evidence.from_json(document), rs.Ruleset.from_json(ruleset()), FakeIndex(ENTRIES)).to_json()
    for member in ("licenses", "concluded", "open_items"):
        assert with_readings[member] == without[member]


def test_lists_no_unapplied_reading_when_every_reading_applies() -> None:
    document = sample()
    document["readings"] = [
        reading("r1", "declared", "2026-12-01", ["COPYING"], scope=".", expression="MIT AND CC-BY-3.0"),
    ]
    assert listed(document)["unapplied_readings"] == []
