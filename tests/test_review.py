import io
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from license_classification import canonical, cli, review, schema, sourcedata
from license_classification import evidence as ev
from license_classification import ruleset as rs
from tests.test_determine import (
    LIBVIPS_ENTRIES,
    LICENSEE,
    SCANCODE,
    UNKNOWN_REFERENCE,
    Det,
    FakeIndex,
    declared,
    evidence,
    index,
    libvips,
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
                    {"expression": CONTESTED, "verdict": "contested", "rule_of_evidence": "S7"},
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
            "rule_of_evidence": "S7",
            "lines": [3, 6],
        }
    ]
    assert result["silent_files"] == [{"path": "NOTICE", "text_sha256": text_of("NOTICE")}]
    assert result["unknown_texts"] == [{"text_sha256": text_of("LICENSE.codec"), "paths": ["LICENSE.codec"]}]
    assert result["applied_readings"] == []
    assert result["disagreements"] == [
        {
            "path": "COPYING",
            "providers": [
                {"provider": "licensee", "expressions": ["MIT"], "texts": []},
                {"provider": "scancode-toolkit", "expressions": ["MIT AND CC-BY-3.0"], "texts": []},
            ],
        }
    ]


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


def test_lists_only_the_providers_that_the_ruleset_hears() -> None:
    ruleset_doc = ruleset()
    ruleset_doc["providers"]["order"] = ["scancode-toolkit"]
    result = review.review(ev.Evidence.from_json(sample()), rs.Ruleset.from_json(ruleset_doc), index()).to_json()
    providers = {a["provider"] for f in result["declaring_files"] for a in f["answers"]}
    assert providers == {"scancode-toolkit"}
    assert result["unread_files"] == [{"path": "LICENSE.pdf", "errors": [{"provider": SCANCODE, "message": "timeout"}]}]
    assert result["disagreements"] == []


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


def test_an_unknown_identifier_that_a_reading_writes_is_for_a_reader() -> None:
    document = evidence({"LICENSE": ["MIT"]}, [declared("r1", ["LICENSE"], UNKNOWN_REFERENCE)])
    split = reviewed(document).to_json()["determination"]
    assert {(i["kind"], i["subject"], i["reading"]) for i in split["for_readers"]} == {
        ("license", UNKNOWN_REFERENCE, "declared")
    }
    assert split["for_ruleset_owner"] == []


def test_lists_the_no_license_item_apart() -> None:
    document = evidence({"README.md": [Det("MIT", "excluded")]}, kinds={"README.md": "readme"})
    result = reviewed(document)
    assert [i["subject"] for i in result.to_json()["determination"]["no_license"]] == ["NONE"]
    text = result.render()
    assert "Open items of a project that declares no license: 1\n" in text
    assert "    counted files: README.md\n" in text


def test_shows_what_a_declared_reading_replaced_in_a_contested_readme() -> None:
    result = reviewed(libvips([declared("r1", ["README.md"], "LGPL-2.1-or-later")]), index(LIBVIPS_ENTRIES))
    assert result.to_json()["applied_readings"] == [
        {"path": "README.md", "reading": "r1", "expression": "LGPL-2.1-or-later", "replaced": ["LGPL-2.0-or-later"]}
    ]
    assert "Declared readings that apply: 1\n  README.md: reading r1, LGPL-2.1-or-later, replaces LGPL-2.0-or-later\n" in (
        result.render()
    )


def test_shows_a_replaced_unknown_text_by_its_digest_and_nothing_for_an_unread_file() -> None:
    document = evidence(
        {"LICENSE.codec": [f"MIT AND {UNKNOWN_REFERENCE}"], "LICENSE.pdf": None, "COPYING": ["MIT"]},
        [declared("r1", ["LICENSE.codec", "LICENSE.pdf"], "MIT"), declared("r2", ["COPYING"], "MIT AND Apache-2.0")],
    )
    assert [(a["path"], a["replaced"]) for a in reviewed(document).to_json()["applied_readings"]] == [
        ("COPYING", []),
        ("LICENSE.codec", [f"LicenseRef-sha256-{text_of('LICENSE.codec')}"]),
        ("LICENSE.pdf", []),
    ]


def test_a_declared_reading_replaces_what_every_heard_provider_found() -> None:
    document = evidence(
        {"LICENSE": ["BSD-3-Clause"]},
        [declared("r1", ["LICENSE"], "BSD-3-Clause")],
        licensee={"LICENSE": ["BSD-3-Clause-Clear"]},
    )
    assert [(a["path"], a["replaced"]) for a in reviewed(document).to_json()["applied_readings"]] == [
        ("LICENSE", ["BSD-3-Clause-Clear"])
    ]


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
        "Declared readings that apply: 0\n"
        "\n"
        "Open items under the ruleset test 1.0.0 that a reading can settle: 1\n"
        "  What license does NOTICE carry, since no provider that the ruleset hears found one in it?\n"
        "    read: NOTICE\n"
        "    record: a declared reading citing this file\n"
        "Open items for the ruleset's owner: 0\n"
        "Open items of a project that declares no license: 0\n"
    )


def test_the_review_does_not_depend_on_the_order_of_the_evidence() -> None:
    document = sample()
    shuffled = {**document, "files": document["files"][::-1], "findings": document["findings"][::-1]}
    assert reviewed(shuffled).to_json() == reviewed(document).to_json()


# Recording readings.


def _problems(document: dict[str, Any], data: dict[str, Any]) -> list[str]:
    return review.reading_problems(ev.Evidence.from_json(document), data)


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


# The determination with and without a new reading.


def _refusals(document: dict[str, Any], data: Any, source: FakeIndex | None = None) -> list[str]:
    """Return why review --add-reading refuses a reading or a list of readings under the test ruleset, or nothing when
    it accepts them."""
    evidence_model = ev.Evidence.from_json(document)
    try:
        review.add_readings(evidence_model, data, "reading.json", rs.Ruleset.from_json(ruleset()), source or index())
    except schema.DocumentError as error:
        return list(error.problems)
    return []


def test_a_reading_that_settles_a_contested_readme_is_accepted() -> None:
    reading_data = declared("r1", ["README.md"], "LGPL-2.1-or-later")
    assert _refusals(libvips(), reading_data, index(LIBVIPS_ENTRIES)) == []


def test_a_reading_that_makes_the_class_stricter_is_accepted() -> None:
    document = evidence({"LICENSE": ["MIT"]})
    assert _refusals(document, declared("r1", ["LICENSE"], "MIT AND GPL-2.0-only")) == []


def test_a_reading_that_makes_a_determined_project_undetermined_is_refused() -> None:
    document = evidence({"LICENSE": ["MIT"]})
    assert _refusals(document, declared("r1", ["LICENSE"], "LicenseRef-Harbor AND MIT")) == [
        "leaves the project undetermined, while without it the project is determined"
    ]


def _undetermined(files: dict[str, Any]) -> dict[str, Any]:
    """Return evidence of files that a role reading of an unclear file keeps undetermined."""
    return evidence({**files, "third_party/LICENSE": ["MIT"]}, [role("r0", "third_party", "unclear")])


def test_a_reading_that_adds_a_name_no_source_classifies_is_accepted_when_it_changes_the_open_items() -> None:
    reading_data = declared("r1", ["LICENSE"], "LicenseRef-Harbor AND MIT")
    assert _refusals(_undetermined({"LICENSE": ["MIT"]}), reading_data) == []


def test_a_reading_that_changes_a_license_of_an_undetermined_project_is_accepted() -> None:
    assert _refusals(_undetermined({"LICENSE": ["MIT"]}), declared("r1", ["LICENSE"], "Apache-2.0")) == []


def test_a_reading_that_changes_only_how_a_file_combines_its_licenses_is_accepted() -> None:
    document = _undetermined({"LICENSE": ["MIT AND GPL-2.0-only"]})
    assert _refusals(document, declared("r1", ["LICENSE"], "MIT OR GPL-2.0-only")) == []


def test_a_reading_that_names_the_text_of_a_silent_license_file_is_accepted() -> None:
    document = evidence({"LICENSE": ["MIT"], "NOTICE": []})
    reading_data = declared("r1", ["NOTICE"], f"LicenseRef-sha256-{text_of('NOTICE')}")
    assert _refusals(document, reading_data) == []


def test_a_reading_that_changes_nothing_is_refused() -> None:
    nothing = ["changes nothing in the determination"]
    document = evidence({"LICENSE": ["MIT"], "vendor/LICENSE": ["MIT"]}, [role("r0", "vendor/LICENSE", "vendored")])
    assert _refusals(document, declared("r1", ["LICENSE"], "MIT")) == nothing
    assert _refusals(document, role("r1", "vendor/LICENSE", "vendored", "2026-12-02")) == nothing
    assert _refusals(document, role("r1", "vendor/LICENSE", "assets", "2026-12-02")) == []
    assert _refusals(document, reading("r1", "note", "2026-12-01", ["LICENSE"])) == []


def test_a_reading_that_withdraws_the_reading_a_determination_rests_on_is_refused() -> None:
    document = evidence({"LICENSE": ["MIT"], "LICENSE.pdf": None}, [declared("r1", ["LICENSE.pdf"], "MIT")])
    note = reading("r2", "note", "2026-12-02", ["LICENSE.pdf"], supersedes=["r1"])
    assert _refusals(document, note) == ["leaves the project undetermined, while without it the project is determined"]


def test_cli_refuses_a_reading_that_changes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sourcedata, "open_index", opener(index()))
    evidence_path = tmp_path / "evidence.json"
    canonical.write(evidence_path, evidence({"LICENSE": ["MIT"]}))
    original = evidence_path.read_bytes()
    path = _reading_file(tmp_path, declared("r1", ["LICENSE"], "MIT"))
    assert cli.main(["review", str(evidence_path), "--add-reading", str(path)]) == cli.EXIT_INVALID
    assert evidence_path.read_bytes() == original
    assert f"{path}: changes nothing in the determination" in capsys.readouterr().err


def _ignored_unread_file() -> dict[str, Any]:
    """Return determined evidence with a file that no provider could read, which a role reading puts among the docs."""
    return evidence({"LICENSE": ["MIT"], "LICENSE.pdf": None}, [role("r0", "LICENSE.pdf", "docs")])


def test_readings_that_determine_a_project_only_together_are_accepted_together() -> None:
    document = _ignored_unread_file()
    counted = role("r1", "LICENSE.pdf", "vendored", "2026-12-02")
    read = declared("r2", ["LICENSE.pdf"], "Apache-2.0", "2026-12-02")
    undetermined = ["leaves the project undetermined, while without it the project is determined"]
    assert _refusals(document, counted) == undetermined
    assert _refusals(document, read) == ["changes nothing in the determination"]
    assert _refusals(document, [counted, read]) == []
    updated = review.add_readings(
        ev.Evidence.from_json(document), [counted, read], "readings.json", rs.Ruleset.from_json(ruleset()), index()
    )
    assert [r.id for r in updated.readings] == ["r0", "r1", "r2"]


def test_readings_that_together_change_nothing_are_refused() -> None:
    document = _ignored_unread_file()
    read = declared("r1", ["LICENSE.pdf"], "Apache-2.0", "2026-12-02")
    note = reading("r2", "note", "2026-12-02", ["LICENSE"])
    assert _refusals(document, [read, note]) == ["changes nothing in the determination"]
    assert _refusals(document, [note]) == []


def test_each_reading_of_a_list_is_checked_against_the_evidence_before_it() -> None:
    document = _ignored_unread_file()
    first = declared("r1", ["LICENSE.pdf"], "Apache-2.0", "2026-12-02")
    again = declared("r1", ["LICENSE"], "MIT AND GPL-2.0-only", "2026-12-02")
    assert _refusals(document, [first, again]) == ["/1: a second reading with the id 'r1'"]
    assert _refusals(document, [first, reading("r2", "note", "2026-12-02", ["missing"])]) == [
        "/1: cites 'missing', which is not a file of the evidence"
    ]
    assert _refusals(document, []) == ["holds no reading"]


def test_cli_adds_a_list_of_readings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sourcedata, "open_index", opener(index()))
    evidence_path = tmp_path / "evidence.json"
    canonical.write(evidence_path, _ignored_unread_file())
    batch = [role("r1", "LICENSE.pdf", "vendored", "2026-12-02"), declared("r2", ["LICENSE.pdf"], "Apache-2.0")]
    path = tmp_path / "readings.json"
    canonical.write(path, batch)
    assert cli.main(["review", str(evidence_path), "--add-reading", str(path)]) == cli.EXIT_OK
    assert [r.id for r in ev.read(evidence_path).readings] == ["r0", "r1", "r2"]
    assert f"{evidence_path}: added readings r1, r2" in capsys.readouterr().out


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
