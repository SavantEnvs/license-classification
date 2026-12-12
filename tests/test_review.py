import io
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from license_classification import canonical, cli, review, sourcedata
from license_classification import determine as dm
from license_classification import evidence as ev
from license_classification import ruleset as rs
from tests.test_determine import (
    ENTRIES,
    LICENSEE,
    SCANCODE,
    UNKNOWN_REFERENCE,
    Det,
    FakeIndex,
    declared,
    evidence,
    index,
    match,
    opener,
    reading,
    role,
    ruleset,
    text_of,
)

CONTESTED = "Apache-2.0 AND LicenseRef-scancode-proprietary-license"


def sample() -> dict[str, Any]:
    """Return evidence with one of each thing that needs a reader, and one declaring file the providers agree on."""
    contested = Det(
        CONTESTED,
        "contested",
        matches=[match("Apache-2.0", "README.md", lines=(3, 3)), match(CONTESTED, "README.md", lines=(5, 6))],
    )
    return evidence(
        {
            "LICENSE": ["MIT"],
            "COPYING": ["MIT AND CC-BY-3.0"],
            "README.md": [contested, Det("GPL-2.0-only", "excluded")],
            "NOTICE": [],
            "LICENSE.codec": [UNKNOWN_REFERENCE],
            "LICENSE.pdf": None,
        },
        kinds={"README.md": "readme"},
        licensee={"LICENSE": ["MIT"], "COPYING": ["MIT"], "LICENSE.pdf": None},
    )


def reviewed(document: dict[str, Any], source: FakeIndex | None = None) -> review.Review:
    """Return the review of evidence under the test ruleset."""
    return review.review(ev.Evidence.from_json(document), rs.Ruleset.from_json(ruleset()), source or index())


def test_lists_each_declaring_file_with_what_each_provider_answered() -> None:
    files = reviewed(sample()).to_json()["declaring_files"]
    assert [f["path"] for f in files] == ["COPYING", "LICENSE", "LICENSE.codec", "LICENSE.pdf", "NOTICE", "README.md"]
    by_path = {f["path"]: f for f in files}
    assert by_path["README.md"] == {
        "path": "README.md",
        "kind": "readme",
        "pattern": "/readme",
        "role": "project",
        "answers": [
            {
                "provider": "scancode-toolkit",
                "detections": [
                    {"expression": CONTESTED, "verdict": "contested", "rule_of_evidence": "S6"},
                    {"expression": "GPL-2.0-only", "verdict": "excluded", "rule_of_evidence": "S4"},
                ],
            }
        ],
    }
    assert by_path["LICENSE.pdf"]["answers"] == [
        {"provider": "licensee", "error": True},
        {"provider": "scancode-toolkit", "error": True},
    ]
    assert by_path["NOTICE"]["answers"] == [{"provider": "scancode-toolkit", "detections": []}]


def test_lists_what_needs_a_reader() -> None:
    result = reviewed(sample()).to_json()
    assert result["unread_files"] == [
        {
            "path": "LICENSE.pdf",
            "errors": [
                {"provider": LICENSEE, "message": "timeout"},
                {"provider": SCANCODE, "message": "timeout"},
            ],
        }
    ]
    assert result["contested"] == [
        {
            "path": "README.md",
            "provider": "scancode-toolkit",
            "expression": CONTESTED,
            "rule_of_evidence": "S6",
            "lines": [3, 6],
        }
    ]
    assert result["silent_files"] == [{"path": "NOTICE", "text_sha256": text_of("NOTICE")}]
    assert result["unknown_texts"] == [{"text_sha256": text_of("LICENSE.codec"), "paths": ["LICENSE.codec"]}]
    assert result["disagreements"] == [
        {
            "path": "COPYING",
            "providers": [
                {"provider": "licensee", "expressions": ["MIT"], "texts": []},
                {"provider": "scancode-toolkit", "expressions": ["MIT AND CC-BY-3.0"], "texts": []},
            ],
        }
    ]
    assert result["unapplied_readings"] == []


def test_the_lines_of_a_contested_detection_span_only_its_matches_in_its_own_file() -> None:
    copied = match("MIT", "LICENSE", lines=(1, 40))
    contested = Det(CONTESTED, "contested", matches=[copied, match(CONTESTED, "README.md", lines=(5, 6))])
    document = evidence({"LICENSE": ["MIT"], "README.md": [contested]}, kinds={"README.md": "readme"})
    [entry] = reviewed(document).to_json()["contested"]
    assert entry["lines"] == [5, 6]


def test_a_file_no_heard_provider_read_is_listed_with_no_errors_when_no_provider_failed() -> None:
    document = evidence({"LICENSE": ["MIT"], "COPYING": ["MIT"]})
    ruleset_doc = ruleset()
    ruleset_doc["providers"]["order"] = ["licensee"]
    result = review.review(ev.Evidence.from_json(document), rs.Ruleset.from_json(ruleset_doc), index()).to_json()
    assert result["unread_files"] == [{"path": "COPYING", "errors": []}, {"path": "LICENSE", "errors": []}]


def test_a_file_an_active_reading_cites_no_longer_needs_a_reader() -> None:
    document = sample()
    document["readings"] = [
        reading("n1", "note", "2026-12-01", ["README.md", "NOTICE", "LICENSE.codec", "LICENSE.pdf", "COPYING"])
    ]
    result = reviewed(document).to_json()
    for member in ("unread_files", "contested", "silent_files", "unknown_texts", "disagreements"):
        assert result[member] == [], member
    assert result["determination"]["for_readers"] != []


def test_a_superseded_reading_no_longer_counts_as_read() -> None:
    document = sample()
    document["readings"] = [
        reading("n1", "note", "2026-12-01", ["NOTICE"]),
        reading("n2", "note", "2026-12-02", ["LICENSE"], supersedes=["n1"]),
    ]
    assert [f["path"] for f in reviewed(document).to_json()["silent_files"]] == ["NOTICE"]


def test_splits_open_items_by_who_can_settle_them() -> None:
    document = sample()
    document["files"].append(
        {"path": "third_party/LICENSE", "sha256": "b" * 64, "text_sha256": "d" * 64, "kind": "license", "pattern": "x"}
    )
    document["readings"] = [role("r1", "third_party", "unclear")]
    split = reviewed(document).to_json()["determination"]
    assert split["ruleset"]["name"] == "test"
    assert [(i["kind"], i["subject"], i["reading"]) for i in split["for_readers"]] == [
        ("detection", "README.md", "declared"),
        ("file", "LICENSE.pdf", "declared"),
        ("file", "NOTICE", "declared"),
        ("role", "third_party/LICENSE", "role"),
        ("text", text_of("LICENSE.codec"), "declared"),
    ]
    assert [(i["kind"], i["subject"]) for i in split["for_ruleset_owner"]] == [("license", "CC-BY-3.0")]
    assert split["no_license"] == []


def test_lists_the_no_license_item_apart() -> None:
    document = evidence({"README.md": [Det("MIT", "excluded")]}, kinds={"README.md": "readme"})
    result = reviewed(document)
    assert [i["subject"] for i in result.to_json()["determination"]["no_license"]] == ["NONE"]
    text = result.render()
    assert "Open items of a project that declares no license: 1\n" in text
    assert "    counted files: README.md\n" in text


def test_lists_a_declared_reading_that_does_not_apply_with_what_it_omits_and_may_not_write() -> None:
    document = sample()
    document["readings"] = [
        declared("older", ["COPYING"], "MIT AND CC-BY-3.0", "2026-12-01"),
        declared("newer", ["COPYING", "LICENSE"], "MIT AND GPL-3.0 AND LicenseRef-Harbor", "2026-12-02"),
        declared("text", ["NOTICE"], f"LicenseRef-sha256-{'9' * 64}", "2026-12-02"),
        declared("readme", ["README.md"], "Apache-2.0", "2026-12-02"),
    ]
    entries = {**ENTRIES, ("spdx", "GPL-3.0"): "osi-approved"}
    result = reviewed(document, index(entries, deprecated={"GPL-3.0"}))
    not_nameable = [
        {"identifier": "GPL-3.0", "reason": "deprecated"},
        {"identifier": "LicenseRef-Harbor", "reason": "unlisted"},
    ]
    assert result.to_json()["unapplied_readings"] == [
        {"reading": "newer", "path": "COPYING", "omitted": ["CC-BY-3.0"], "not_nameable": not_nameable},
        {"reading": "newer", "path": "LICENSE", "omitted": [], "not_nameable": not_nameable},
        {
            "reading": "text",
            "path": "NOTICE",
            "omitted": [],
            "not_nameable": [{"identifier": f"LicenseRef-sha256-{'9' * 64}", "reason": "unrecorded-text"}],
        },
        {
            "reading": "readme",
            "path": "README.md",
            "omitted": ["LicenseRef-scancode-proprietary-license"],
            "not_nameable": [],
        },
    ]
    assert (
        "  reading newer on COPYING omits CC-BY-3.0, which a provider detected there, and writes GPL-3.0 (deprecated), "
        "LicenseRef-Harbor (unlisted), which a reading may not write\n"
    ) in result.render()


def test_a_reading_of_a_file_with_nothing_to_restate_is_not_listed() -> None:
    document = evidence(
        {"README.md": [Det("MIT", "excluded")]}, [declared("r1", ["README.md"], "LicenseRef-Harbor")], {"README.md": "readme"}
    )
    assert reviewed(document).to_json()["unapplied_readings"] == []


def test_the_first_review_of_the_walk_through() -> None:
    document = evidence(
        {"LICENSE": ["MIT"], "NOTICE": [], "README.md": []},
        kinds={"README.md": "readme"},
        licensee={"LICENSE": [Det("MIT", matches=[match("MIT", "LICENSE", lines=None)])]},
        unknown=(),
    )
    for finding in document["findings"]:
        if finding["provider"]["name"] == "licensee":
            finding["detections"][0]["rule_of_evidence"] = "L1"
    patterns = {"LICENSE": "licen[cs]e", "NOTICE": "notice", "README.md": "/readme[-_.]?*"}
    for file in document["files"]:
        file["pattern"] = patterns[file["path"]]
    notice = text_of("NOTICE")
    assert reviewed(document).render() == (
        f"Evidence of https://github.com/example/project at {document['snapshot']['commit']}\n"
        "\n"
        "Files that declare the license: 3\n"
        "  LICENSE (license 'licen[cs]e')\n"
        "    licensee: MIT, admitted by L1\n"
        "    scancode-toolkit: MIT, admitted by S2\n"
        "  NOTICE (license 'notice')\n"
        "    scancode-toolkit: nothing\n"
        "  README.md (readme '/readme[-_.]?*')\n"
        "    scancode-toolkit: nothing\n"
        "Files no heard provider read: 0\n"
        "Contested detections: 0\n"
        "License files in which nothing was found: 1\n"
        f"  NOTICE: text {notice}\n"
        "Texts that match no published license: 0\n"
        "Files in which the providers found different licenses: 0\n"
        "Declared readings that do not apply: 0\n"
        "\n"
        "Open items under the ruleset test 1.0.0 that a reading can settle: 1\n"
        "  What license does NOTICE carry, since no provider that the ruleset hears found one in it?\n"
        "    read: NOTICE\n"
        "    record: a declared reading citing this file\n"
        "Open items only the ruleset's owner can settle: 0\n"
        "Open items of a project that declares no license: 0\n"
    )


def test_the_review_does_not_depend_on_the_order_of_the_evidence() -> None:
    document = sample()
    shuffled = {**document, "files": document["files"][::-1], "findings": document["findings"][::-1]}
    assert reviewed(shuffled).to_json() == reviewed(document).to_json()


# Recording readings.


def _problems(document: dict[str, Any], data: dict[str, Any], source: FakeIndex | None = None) -> list[str]:
    evidence_model = ev.Evidence.from_json(document)
    court = dm.Court(evidence_model, rs.Ruleset.from_json(ruleset()), source or index())
    return review.reading_problems(evidence_model, data, court)


def test_a_reading_citing_a_file_not_in_the_evidence_is_refused() -> None:
    [problem] = _problems(sample(), reading("r1", "note", "2026-12-01", ["AUTHORS"]))
    assert problem == "cites 'AUTHORS', which is not a file of the evidence"


def test_a_reading_whose_location_covers_no_file_is_refused() -> None:
    [problem] = _problems(sample(), {**role("r1", "vendor", "vendored"), "files": ["LICENSE"]})
    assert problem == "'vendor' covers no file of the evidence"


def test_a_reading_that_supersedes_a_superseded_reading_is_refused() -> None:
    document = sample()
    document["readings"] = [
        reading("r1", "note", "2026-12-01", ["LICENSE"]),
        reading("r2", "note", "2026-12-02", ["LICENSE"], supersedes=["r1"]),
    ]
    [problem] = _problems(document, reading("r3", "note", "2026-12-03", ["LICENSE"], supersedes=["r1"]))
    assert problem == "supersedes 'r1', which another reading already supersedes"


def test_a_declared_reading_that_writes_a_name_it_may_not_write_is_refused() -> None:
    data = declared("r1", ["NOTICE"], f"GPL-3.0 OR LicenseRef-Harbor OR LicenseRef-sha256-{'9' * 64} OR MIT")
    assert _problems(sample(), data, index(deprecated={"GPL-3.0"})) == [
        "writes 'GPL-3.0', which a reading may not write under the ruleset (deprecated)",
        "writes 'LicenseRef-Harbor', which a reading may not write under the ruleset (unlisted)",
        f"writes 'LicenseRef-sha256-{'9' * 64}', which a reading may not write under the ruleset (unrecorded-text)",
    ]


def test_a_declared_reading_may_write_a_recorded_text_and_a_detected_name() -> None:
    data = declared("r1", ["NOTICE"], f"LicenseRef-sha256-{text_of('NOTICE')} AND CC-BY-3.0")
    assert _problems(sample(), data) == []


def _reading_file(tmp_path: Path, data: dict[str, Any], name: str = "reading.json") -> Path:
    path = tmp_path / name
    canonical.write(path, data)
    return path


@pytest.fixture
def unclear_evidence(tmp_path: Path) -> Path:
    path = tmp_path / "evidence.json"
    document = evidence({"LICENSE": ["MIT"], "LICENSE.GPL": ["GPL-2.0-only"]}, [role("r0", "LICENSE.GPL", "unclear")])
    canonical.write(path, document)
    return path


def test_a_role_reading_settles_an_unclear_file(
    tmp_path: Path, unclear_evidence: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sourcedata, "open_index", opener(index()))
    ruleset_path = _reading_file(tmp_path, ruleset(), "ruleset.json")
    data = reading("r1", "role", "2026-12-02", ["LICENSE.GPL"], path="LICENSE.GPL", role="vendored")
    reading_path = _reading_file(tmp_path, data)
    argv = ["review", str(unclear_evidence), "--add-reading", str(reading_path), "--ruleset", str(ruleset_path)]
    assert cli.main(argv) == cli.EXIT_OK
    assert canonical.is_canonical(unclear_evidence.read_bytes())
    assert ev.read(unclear_evidence).readings[-1].id == "r1"


def test_cli_adds_a_reading_to_another_file_or_from_standard_input(
    tmp_path: Path, unclear_evidence: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sourcedata, "open_index", opener(index()))
    original = unclear_evidence.read_bytes()
    data = reading("r1", "note", "2026-12-02", ["LICENSE"])
    output = tmp_path / "out.json"
    argv = ["review", str(unclear_evidence), "--add-reading", str(_reading_file(tmp_path, data)), "-o", str(output)]
    assert cli.main(argv) == cli.EXIT_OK
    assert unclear_evidence.read_bytes() == original
    assert [r.id for r in ev.read(output).readings] == ["r0", "r1"]
    monkeypatch.setattr(
        "sys.stdin", io.TextIOWrapper(io.BytesIO(canonical.dumps(reading("r2", "note", "2026-12-03", ["LICENSE"]))))
    )
    assert cli.main(["review", str(output), "--add-reading", "-"]) == cli.EXIT_OK
    assert f"{output}: added reading r2" in capsys.readouterr().out


def test_cli_refuses_a_reading_that_writes_a_name_it_may_not_write(
    tmp_path: Path, unclear_evidence: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sourcedata, "open_index", opener(index(deprecated={"GPL-3.0"})))
    original = unclear_evidence.read_bytes()
    path = _reading_file(tmp_path, declared("r1", ["LICENSE"], "GPL-3.0 AND MIT"))
    assert cli.main(["review", str(unclear_evidence), "--add-reading", str(path)]) == cli.EXIT_INVALID
    assert unclear_evidence.read_bytes() == original
    assert "writes 'GPL-3.0', which a reading may not write under the ruleset (deprecated)" in capsys.readouterr().err


def test_cli_refuses_a_reading_that_writes_an_unknown_identifier(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sourcedata, "open_index", opener(index()))
    evidence_path = tmp_path / "evidence.json"
    canonical.write(evidence_path, evidence({"LICENSE": [UNKNOWN_REFERENCE]}))
    path = _reading_file(tmp_path, declared("r1", ["LICENSE"], UNKNOWN_REFERENCE))
    assert cli.main(["review", str(evidence_path), "--add-reading", str(path)]) == cli.EXIT_INVALID
    message = f"writes {UNKNOWN_REFERENCE!r}, which a reading may not write under the ruleset (unknown)"
    assert message in capsys.readouterr().err


def _two_match_readme() -> dict[str, Any]:
    """Return evidence whose README has an unknown identifier that two matches carry, so its text is their dig."""
    detection = Det(
        UNKNOWN_REFERENCE,
        matches=[match(UNKNOWN_REFERENCE, "README.md", "1" * 64, (2, 2)), match(UNKNOWN_REFERENCE, "README.md", "2" * 64, (9, 9))],
    )
    return evidence({"README.md": [detection]}, kinds={"README.md": "readme"})


def test_a_declared_reading_may_name_an_unknown_text_that_several_matches_carry() -> None:
    document = _two_match_readme()
    [unknown] = reviewed(document).unknown_texts
    assert unknown.text_sha256 == ev.dig(["1" * 64, "2" * 64])
    document["readings"] = [declared("r1", ["README.md"], f"LicenseRef-sha256-{unknown.text_sha256}")]
    states = dm.Court(ev.Evidence.from_json(document), rs.Ruleset.from_json(ruleset()), index()).files()
    assert states["README.md"].declared == "r1" and states["README.md"].unapplied is None


def test_cli_adds_a_reading_that_names_an_unknown_text_that_several_matches_carry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sourcedata, "open_index", opener(index()))
    evidence_path = tmp_path / "evidence.json"
    canonical.write(evidence_path, _two_match_readme())
    text = ev.dig(["1" * 64, "2" * 64])
    path = _reading_file(tmp_path, declared("r1", ["README.md"], f"LicenseRef-sha256-{text}"))
    assert cli.main(["review", str(evidence_path), "--add-reading", str(path)]) == cli.EXIT_OK
    assert ev.read(evidence_path).readings[-1].id == "r1"


@pytest.mark.parametrize("extra", [["--add-reading", "r.json", "--json"], ["-o", "out.json"]])
def test_cli_refuses_options_that_do_not_go_together(extra: list[str], unclear_evidence: Path) -> None:
    assert cli.main(["review", str(unclear_evidence), *extra]) == cli.EXIT_USAGE == 2


def test_cli_lists_as_text_and_as_canonical_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "evidence.json"
    canonical.write(path, sample())
    ruleset_path = _reading_file(tmp_path, ruleset(), "ruleset.json")
    monkeypatch.setattr(sourcedata, "open_index", opener(index()))
    assert cli.main(["review", str(path), "--ruleset", str(ruleset_path), "--json"]) == cli.EXIT_OK
    out = capsys.readouterr().out.encode()
    assert canonical.is_canonical(out)
    assert canonical.loads(out)["evidence"]["sha256"] == ev.read(path).sha256()
    assert cli.main(["review", str(path), "--ruleset", str(ruleset_path)]) == cli.EXIT_OK
    assert "Files that declare the license: 6\n" in capsys.readouterr().out


_FILE_SIZE_LIMITED = """
import resource, signal, sys
from license_classification import cli, sourcedata
from tests.test_determine import index, opener
sourcedata.open_index = opener(index())
signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
limit = int(sys.argv[1])
resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
sys.exit(cli.main(sys.argv[2:]))
"""


def test_a_reading_that_cannot_be_written_in_full_leaves_the_evidence_whole(
    tmp_path: Path, unclear_evidence: Path
) -> None:
    original = unclear_evidence.read_bytes()
    data = reading("r1", "note", "2026-12-02", ["LICENSE"])
    ruleset_path = _reading_file(tmp_path, ruleset(), "ruleset.json")
    argv = ["review", str(unclear_evidence), "--add-reading", str(_reading_file(tmp_path, data))]
    argv += ["--ruleset", str(ruleset_path)]
    completed = subprocess.run(
        [sys.executable, "-c", _FILE_SIZE_LIMITED, str(len(original) - 10), *argv],
        capture_output=True,
        text=True,
        cwd=Path(__file__).parent.parent,
    )
    assert completed.returncode == cli.EXIT_UNAVAILABLE, completed.stderr
    assert f"{unclear_evidence}: cannot be written: File too large" in completed.stderr
    assert unclear_evidence.read_bytes() == original
