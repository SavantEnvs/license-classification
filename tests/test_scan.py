import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

import license_classification
from license_classification import determine, evidence, licensefiles, scan, schema, spdx, tree
from license_classification import ruleset
from tests import helpers
from tests import test_determine
from tests.test_determine import reading

REFERENCE = scan.ScanConfigs.load({})
REFERENCE_DEEP = scan.ScanConfigs.load({}, deep=True)
SNAPSHOT = evidence.Snapshot("https://example.org/tiny", "0" * 40, "1" * 40)
UNKNOWN_REF = "LicenseRef-scancode-unknown-license-reference"
CONTENTS = {
    "LICENSE": b"MIT License\nPermission is hereby granted\n",
    "COPYING": b"The Quiet Harbor License\nRead it aloud to seabirds.\n",
    "src/odd.c": b"/*\n * Licensed under the Harbor terms.\n */\nint odd;\n",
    "src/mixed.c": b"// SPDX-License-Identifier: MIT\n// see the license file\nint mixed;\n",
    "package.json": b'{"license": "MIT OR Apache-2.0"}\n',
    "src/main.c": b"int main(void) { return 0; }\n",
    "README.md": b"# tiny\n",
    "NOTICE": b"Notices of the tiny project.\n",
}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


RULES = {
    "mit.LICENSE": "is_license_text",
    "mit_30.RULE": "is_license_notice",
    "gpl_bare_word_only.RULE": "is_license_reference",
    "spdx-license-identifier-mit": "is_license_tag",
    "license-intro_2.RULE": "is_license_intro",
    "unknown-license-reference_9.RULE": "is_license_reference",
}


def _match(
    expression: str, start: int, end: int, score: float = 100.0, rule: str = "mit.LICENSE"
) -> dict[str, Any]:
    return {
        "license_expression_spdx": expression,
        "rule_identifier": rule,
        "start_line": start,
        "end_line": end,
        "score": score,
        "matched_length": 4,
        "match_coverage": 100.0,
        "rule_relevance": 100,
    }


def _file(path: str, detections: Sequence[Mapping[str, Any]] = (), **extra: Any) -> dict[str, Any]:
    return {"path": f"tiny/{path}", "type": "file", "license_detections": list(detections), "scan_errors": [], **extra}


def _scancode(files: Sequence[Mapping[str, Any]], errors: Sequence[str] = ()) -> scan.ToolOutput:
    output = {
        "headers": [{"errors": list(errors)}],
        "license_references": [
            {"key": "mit", "spdx_license_key": "MIT", "is_unknown": False},
            {"key": "unknown-license-reference", "spdx_license_key": UNKNOWN_REF, "is_unknown": True},
        ],
        "license_rule_references": [
            {"identifier": rule, **{f"is_license_{label}": f"is_license_{label}" == kind for label in evidence.LABELS}}
            for rule, kind in RULES.items()
        ]
        + [{"identifier": f"spdx-license-identifier-mit-{'a' * 40}", "is_synthetic": True, "is_license_tag": True}],
        "files": [{"path": "tiny", "type": "directory"}, *files],
    }
    run = evidence.ToolRun(scan.SCANCODE, "33.0.0", evidence.ConfigRecord(REFERENCE.scancode))
    return scan.ToolOutput(run, output)


def _licensee(matches: Sequence[Mapping[str, Any]]) -> scan.ToolOutput:
    run = evidence.ToolRun(scan.LICENSEE, "10.1.0", evidence.ConfigRecord(REFERENCE.licensee))
    return scan.ToolOutput(run, {"matched_files": list(matches)})


def _write(root: Path, contents: Mapping[str, bytes]) -> None:
    for path, data in contents.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes(data)


def _declarations(
    scancode: scan.ToolOutput, source: Path, scan_configs: scan.ScanConfigs
) -> dict[str, evidence.Declaration]:
    """Return the declaring files of a source tree among those ScanCode scanned, with the files they name."""
    regular = scan.SourceTree(source).regular_files()
    scanned = set(scan.scancode_files(scancode.output))
    declaring = licensefiles.DeclaringFiles(licensefiles.CoreConfig.from_json(scan_configs.core))
    rows = {p: d for p in regular if p in scanned and (d := declaring.declaration(p)) is not None}
    return scan.with_references(rows, scan.named_files(scancode.output, rows, regular), declaring)


def _build(
    scancode: scan.ToolOutput,
    licensee: scan.ToolOutput | None = None,
    source: Path | None = None,
    scan_configs: scan.ScanConfigs | None = None,
    deep: bool = False,
) -> dict[str, Any]:
    """Return the evidence built from one ScanCode output, used for the declaring files and, for a deep scan, also
    for the whole tree, with licensee's output over a copy of the declaring files."""
    configured = scan_configs or (REFERENCE_DEEP if deep else REFERENCE)
    if source is None:
        with tempfile.TemporaryDirectory() as scratch:
            _write(Path(scratch), CONTENTS)
            return _build(scancode, licensee, Path(scratch), configured, deep)
    declarations = _declarations(scancode, source, configured)
    whole = None
    if deep:
        assert configured.roles is not None
        whole = scan.DeepScan(scancode, scan.SourceTree(source).regular_files(), (), configured.roles)
    with tempfile.TemporaryDirectory() as scratch:
        copy = Path(scratch) / "copy"
        scan._copy(source, declarations, copy)  # pyright: ignore[reportPrivateUsage]
        result = scan.build_evidence(
            SNAPSHOT, scancode, licensee, declarations, scan.SourceTree(source), configured, whole, scan.SourceTree(copy)
        )
    document = result.to_json()
    schema.check("license-evidence", document, "test")
    assert evidence.consistency_problems(document) == []
    return document


def _detections(document: Mapping[str, Any], path: str, tool: str = scan.SCANCODE) -> list[dict[str, Any]]:
    (finding,) = [f for f in document["findings"] if f["path"] == path and f["tool"]["name"] == tool]
    detections: list[dict[str, Any]] = finding["detections"]
    return detections


def test_a_detection_keeps_scancodes_spdx_expression_and_scores() -> None:
    document = _build(_scancode([_file("LICENSE", [{"license_expression_spdx": "MIT", "matches": [_match("MIT", 1, 2)]}])]))
    assert _detections(document, "LICENSE") == [
        {
            "kind": "license",
            "expression": "MIT",
            "scores": {
                "score": "100.0",
                "match_coverage": "100.0",
                "rule_relevance": 100,
                "matched_length": 4,
                "start_line": 1,
                "end_line": 2,
            },
            "matches": [{"rule": "mit.LICENSE", "labels": ["text"], "expression": "MIT", "start_line": 1, "end_line": 2}],
        }
    ]
    assert document["tools"] == [
        {"name": "scancode-toolkit", "version": "33.0.0", "config": helpers.record(helpers.reference_config("scancode"))}
    ]
    assert document["producer"] == {
        "name": "license-classification",
        "version": license_classification.__version__,
        "config": helpers.record(helpers.reference_config("core")),
    }
    assert document["deep"] is False and "roles_file" not in document
    assert document["files"] == [
        {
            "path": "LICENSE",
            "sha256": _sha(CONTENTS["LICENSE"]),
            "role": "project",
            "role_reason": "declares the project's license",
            "declaration": {"by": "license_files", "pattern": "licen[cs]e"},
        }
    ]


def test_a_dual_license_expression_is_kept_whole() -> None:
    detection = {"license_expression_spdx": "MIT OR Apache-2.0", "matches": [_match("MIT OR Apache-2.0", 1, 2)]}
    document = _build(_scancode([_file("LICENSE", [detection])]))
    assert _detections(document, "LICENSE")[0]["expression"] == "MIT OR Apache-2.0"


def test_unknown_text_in_a_source_file_is_hashed_by_its_lines() -> None:
    match = _match(UNKNOWN_REF, 2, 2, rule="unknown-license-reference_9.RULE")
    document = _build(
        _scancode([_file("src/odd.c", [{"license_expression_spdx": UNKNOWN_REF, "matches": [match]}])]), deep=True
    )
    (found,) = _detections(document, "src/odd.c")
    assert found["kind"] == "unknown"
    assert found["matches"] == [
        {"rule": "unknown-license-reference_9.RULE", "labels": ["reference"], "expression": UNKNOWN_REF, "start_line": 2, "end_line": 2}
    ]
    assert found["text_sha256"] == _sha(b" * Licensed under the Harbor terms.\n")


def test_a_detection_mixing_known_and_unknown_text_is_split() -> None:
    detection = {
        "license_expression_spdx": f"MIT AND {UNKNOWN_REF}",
        "matches": [
            _match("MIT", 1, 1, rule="spdx-license-identifier-mit"),
            _match(UNKNOWN_REF, 2, 2, rule="unknown-license-reference_9.RULE"),
        ],
    }
    document = _build(_scancode([_file("src/mixed.c", [detection])]), deep=True)
    kinds = [(d["kind"], d.get("expression", d.get("text_sha256"))) for d in _detections(document, "src/mixed.c")]
    assert kinds == [("license", "MIT"), ("unknown", _sha(b"// see the license file\n"))]
    rules = [[m["rule"] for m in d["matches"]] for d in _detections(document, "src/mixed.c")]
    assert rules == [["spdx-license-identifier-mit"], ["unknown-license-reference_9.RULE"]]


def test_the_known_part_of_a_split_detection_is_an_expression_in_normal_form() -> None:
    detection = {
        "license_expression_spdx": f"MIT AND GPL-1.0-or-later AND {UNKNOWN_REF}",
        "matches": [
            _match("MIT", 1, 1, rule="spdx-license-identifier-mit"),
            _match("GPL-1.0-or-later", 1, 1, rule="gpl_bare_word_only.RULE"),
            _match("MIT", 1, 1, rule="spdx-license-identifier-mit"),
            _match(UNKNOWN_REF, 2, 2, rule="unknown-license-reference_9.RULE"),
        ],
    }
    document = _build(_scancode([_file("src/mixed.c", [detection])]), deep=True)
    assert _detections(document, "src/mixed.c")[0]["expression"] == "GPL-1.0-or-later AND MIT"


def test_a_detection_records_each_match_with_its_own_rule_labels_expression_and_lines() -> None:
    matches = [
        _match("MIT", 3, 9, rule="mit_30.RULE"),
        _match("GPL-1.0-or-later", 10, 10, rule="gpl_bare_word_only.RULE"),
        _match("MIT", 1, 2, rule="license-intro_2.RULE"),
    ]
    detection = {"license_expression_spdx": "MIT AND GPL-1.0-or-later", "matches": matches}
    document = _build(_scancode([_file("LICENSE", [detection])]))
    (found,) = _detections(document, "LICENSE")
    assert found["matches"] == [
        {"rule": "mit_30.RULE", "labels": ["notice"], "expression": "MIT", "start_line": 3, "end_line": 9},
        {"rule": "gpl_bare_word_only.RULE", "labels": ["reference"], "expression": "GPL-1.0-or-later", "start_line": 10, "end_line": 10},
        {"rule": "license-intro_2.RULE", "labels": ["intro"], "expression": "MIT", "start_line": 1, "end_line": 2},
    ]


def test_a_bare_mention_is_recorded_as_scancode_flags_it() -> None:
    match = _match("GPL-1.0-or-later", 2, 2, rule="gpl_bare_word_only.RULE")
    detection = {"license_expression_spdx": "GPL-1.0-or-later", "matches": [match]}
    document = _build(_scancode([_file("src/odd.c", [detection])]), deep=True)
    assert [m["labels"] for m in _detections(document, "src/odd.c")[0]["matches"]] == [["reference"]]


def test_a_synthetic_rule_is_found_by_its_identifier_without_the_text_hash() -> None:
    match = _match("MIT", 1, 1, rule=f"spdx-license-identifier-mit-{'b' * 40}")
    document = _build(
        _scancode([_file("src/mixed.c", [{"license_expression_spdx": "MIT", "matches": [match]}])]), deep=True
    )
    [recorded] = _detections(document, "src/mixed.c")[0]["matches"]
    assert recorded["rule"] == f"spdx-license-identifier-mit-{'b' * 40}"
    assert recorded["labels"] == ["tag"]


def test_a_license_file_with_no_match_is_unknown_text_of_the_whole_file() -> None:
    document = _build(_scancode([_file("COPYING"), _file("src/main.c")]))
    assert _detections(document, "COPYING") == [{"kind": "unknown", "text_sha256": _sha(CONTENTS["COPYING"]), "scores": {}}]
    assert [f["path"] for f in document["files"]] == ["COPYING"]
    assert document["files"][0]["sha256"] == _sha(CONTENTS["COPYING"])


def test_a_license_file_that_scancode_could_not_read_has_no_unknown_text() -> None:
    errored = _file("COPYING", scan_errors=[PDF_ERROR])
    document = _build(_scancode([errored], errors=["Path: tiny/COPYING"]))
    assert [f["path"] for f in document["files"]] == ["COPYING"]
    assert document["files"][0]["errors"][0]["tool"]["name"] == scan.SCANCODE
    assert document["findings"] == []


def test_licensee_findings_name_spdx_ids_or_nothing() -> None:
    licensee = _licensee(
        [
            {"filename": "LICENSE", "matched_license": "MIT", "matcher": {"name": "dice", "confidence": 98.25}},
            {"filename": "package.json", "matched_license": "NOASSERTION", "matcher": {"name": "npmbower", "confidence": 90}},
            {"filename": "COPYING", "matched_license": "NOASSERTION", "matcher": None},
            {"filename": "NOTICE", "matched_license": "OTHER", "matcher": None},
            {"filename": "README.md", "matched_license": "MIT\n", "matcher": None},
        ]
    )
    files = [_file("LICENSE"), _file("package.json"), _file("COPYING"), _file("NOTICE"), _file("README.md")]
    document = _build(_scancode(files), licensee)
    assert _detections(document, "LICENSE", scan.LICENSEE) == [
        {"kind": "license", "expression": "MIT", "scores": {"confidence": "98.25"}}
    ]
    for path in ("package.json", "COPYING", "NOTICE", "README.md"):
        assert _detections(document, path, scan.LICENSEE) == []
    assert [t["name"] for t in document["tools"]] == ["licensee", "scancode-toolkit"]


def test_scancode_header_errors_fail_the_scan() -> None:
    with pytest.raises(scan.ScanError, match="reported 1 error, so"):
        _build(_scancode([_file("src/main.c")], errors=["the scan was interrupted"]))
    with pytest.raises(scan.ScanError, match="reported 2 errors, so"):
        _build(_scancode([_file("src/main.c")], errors=["the scan was interrupted", "out of memory"]))


PDF_ERROR = (
    "ERROR: for scanner: licenses:\nERROR: Unknown error:\nTraceback (most recent call last):\n"
    '  File "/opt/lc/lib/python3.13/site-packages/scancode/interrupt.py", line 91, in interruptible\n'
    "    return NO_ERROR, func(*(args or ()), **(kwargs or {}))\n"
    '  File "/opt/lc/lib/python3.13/site-packages/textcode/analysis.py", line 198, in unicode_text_lines_from_pdf\n'
    "    for line in pdf.get_text_lines(location):\n"
    "TypeError: 'NoneType' object is not iterable\n"
)


def test_scancode_file_errors_are_recorded_on_the_file() -> None:
    mit = {"license_expression_spdx": "MIT", "matches": [_match("MIT", 1, 2)]}
    errored = _file("src/main.c", scan_errors=[PDF_ERROR, "ERROR: for scanner: licenses:\ntimeout\n"])
    document = _build(_scancode([_file("LICENSE", [mit]), errored], errors=["Path: tiny/src/main.c"]), deep=True)
    files = {f["path"]: f for f in document["files"]}
    tool = {"name": scan.SCANCODE, "version": "33.0.0"}
    assert files["src/main.c"]["errors"] == [
        {
            "tool": tool,
            "message": "ERROR: for scanner: licenses: ERROR: Unknown error: TypeError: 'NoneType' object is not iterable",
        },
        {"tool": tool, "message": "ERROR: for scanner: licenses: timeout"},
    ]
    assert "errors" not in files["LICENSE"]
    assert [d["expression"] for d in _detections(document, "LICENSE")] == ["MIT"]


def test_a_file_error_message_keeps_the_last_exception_of_a_chained_traceback() -> None:
    message = PDF_ERROR + "\nDuring handling of the above exception, another exception occurred:\n\n" + (
        "Traceback (most recent call last):\n  File \"/x.py\", line 1, in f\nValueError: bad\n\n"
    )
    assert scan.file_error_message(message) == "ERROR: for scanner: licenses: ERROR: Unknown error: ValueError: bad"


def test_scancode_exit_status_is_accepted_only_for_errors_of_single_files() -> None:
    errored = _file("crash.pdf", scan_errors=[PDF_ERROR])
    output = dict(_scancode([errored], errors=["Path: tiny/crash.pdf"]).output)
    scan.check_scancode_status(1, output)
    scan.check_scancode_status(0, _scancode([_file("LICENSE")]).output)
    with pytest.raises(scan.ScanError, match="exit status 1 and reported no error"):
        scan.check_scancode_status(1, _scancode([_file("LICENSE")]).output)
    whole = _scancode([errored], errors=["Path: tiny/crash.pdf", "ERROR: cannot populate codebase"]).output
    with pytest.raises(scan.ScanError, match="1 error and exit status 1.*cannot populate codebase"):
        scan.check_scancode_status(1, whole)
    directory = _scancode([], errors=["Path: tiny/sub"]).output
    directory["files"].append({"path": "tiny/sub", "type": "directory", "scan_errors": ["ERROR: odd"]})
    assert scan.whole_scan_errors(directory) == ["Path: tiny/sub"]
    with pytest.raises(scan.ScanError):
        scan.check_scancode_status(1, directory)


BSD = b"Redistribution and use in source and binary forms are permitted.\n"
MIT = b"MIT License\nPermission is hereby granted\n"


def _report(filename: str, license: str, content: bytes | None = None) -> dict[str, Any]:
    report: dict[str, Any] = {"filename": filename, "matched_license": license, "matcher": None}
    if content is not None:
        report["content"] = content.decode()
    return report


def _licensee_findings(document: Mapping[str, Any]) -> dict[str, list[str]]:
    return {
        f["path"]: [d["expression"] for d in f["detections"]]
        for f in document["findings"]
        if f["tool"]["name"] == scan.LICENSEE
    }


def test_a_symbolic_link_is_never_a_declaring_file(tmp_path: Path) -> None:
    source = tmp_path / "tiny"
    _write(source, {"COPYING": BSD, "vec/README.md": b"# vec\n\n## License\n\nMIT\n"})
    (source / "LICENSE").symlink_to("COPYING")
    (source / "README.md").symlink_to("vec/README.md")
    assert scan.SourceTree(source).regular_files() == ["COPYING", "vec/README.md"]
    files = [_file("COPYING"), _file("vec/README.md"), _file("LICENSE"), _file("README.md")]
    document = _build(_scancode(files), source=source)
    assert [f["path"] for f in document["files"]] == ["COPYING"]


def test_the_regular_files_leave_out_git_directories(tmp_path: Path) -> None:
    _write(tmp_path, {"LICENSE": MIT, ".git/config": b"[core]\n", "sub/.git/HEAD": b"ref\n", ".github/x.yml": b"x\n"})
    assert scan.SourceTree(tmp_path).regular_files() == [".github/x.yml", "LICENSE"]


def test_the_regular_files_leave_out_the_files_of_nested_repositories(tmp_path: Path) -> None:
    _write(tmp_path, {"LICENSE": MIT, "sub/LICENSE": BSD, "sub/.git": b"gitdir: ../.git/modules/sub\n", "lib/x.c": b"x\n"})
    _write(tmp_path, {"vendor/zlib/.git/HEAD": b"ref\n", "vendor/zlib/README": b"zlib\n"})
    source = scan.SourceTree(tmp_path)
    assert source.walk() == (["LICENSE", "lib/x.c"], ["sub", "vendor/zlib"])
    assert source.regular_files() == ["LICENSE", "lib/x.c"]


def test_the_tree_of_a_plain_directory_covers_the_files_the_scan_reads(tmp_path: Path) -> None:
    root = tmp_path / "plain"
    _write(root, {"LICENSE": MIT, "sub/LICENSE": BSD})
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env |= {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    git = ["git", "-c", "user.name=Test", "-c", "user.email=test@example.org"]
    subprocess.run([*git, "init", "--quiet"], cwd=root / "sub", env=env, check=True)
    subprocess.run([*git, "add", "--all"], cwd=root / "sub", env=env, check=True)
    subprocess.run([*git, "commit", "--quiet", "-m", "sub"], cwd=root / "sub", env=env, check=True)
    before = (tree.directory_tree_id(root), scan.SourceTree(root).regular_files())
    (root / "sub" / "LICENSE").write_bytes(MIT)
    assert (tree.directory_tree_id(root), scan.SourceTree(root).regular_files()) == before == (before[0], ["LICENSE"])


def test_licensee_reports_a_file_of_the_licenses_directory_by_its_name(tmp_path: Path) -> None:
    _write(tmp_path, {"LICENSES/MIT.txt": MIT, "LICENSES/BSD-3-Clause.txt": BSD})
    licensee = _licensee([_report("BSD-3-Clause.txt", "BSD-3-Clause"), _report("MIT.txt", "MIT")])
    scancode = _scancode([_file("LICENSES/MIT.txt"), _file("LICENSES/BSD-3-Clause.txt")])
    document = _build(scancode, licensee, tmp_path)
    assert _licensee_findings(document) == {"LICENSES/BSD-3-Clause.txt": ["BSD-3-Clause"], "LICENSES/MIT.txt": ["MIT"]}


def test_a_name_in_the_root_and_the_licenses_directory_is_told_apart_by_content(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(tmp_path, {"LICENSE.md": MIT, "LICENSES/LICENSE.md": BSD})
    scancode = _scancode([_file("LICENSE.md"), _file("LICENSES/LICENSE.md")])
    document = _build(scancode, _licensee([_report("LICENSE.md", "BSD-3-Clause", BSD)]), tmp_path)
    assert _licensee_findings(document) == {"LICENSES/LICENSE.md": ["BSD-3-Clause"]}
    document = _build(scancode, _licensee([_report("LICENSE.md", "MIT", b"other text\n")]), tmp_path)
    assert _licensee_findings(document) == {}
    assert "may be either 'LICENSE.md' or 'LICENSES/LICENSE.md'" in capsys.readouterr().err


def test_a_name_of_two_identical_files_is_recorded_for_both_only_when_licensee_reports_both(tmp_path: Path) -> None:
    _write(tmp_path, {"LICENSE.md": MIT, "LICENSES/LICENSE.md": MIT})
    scancode = _scancode([_file("LICENSE.md"), _file("LICENSES/LICENSE.md")])
    both = _licensee([_report("LICENSE.md", "MIT", MIT), _report("LICENSE.md", "MIT", MIT)])
    found = _licensee_findings(_build(scancode, both, tmp_path))
    assert found == {"LICENSES/LICENSE.md": ["MIT"], "LICENSE.md": ["MIT"]}
    one = _licensee([_report("LICENSE.md", "MIT", MIT)])
    assert _licensee_findings(_build(scancode, one, tmp_path)) == {}


def test_a_licensee_report_of_a_file_outside_the_declaring_files_fails_the_scan(tmp_path: Path) -> None:
    _write(tmp_path, {"LICENSE": MIT, "COPYING": BSD})
    with pytest.raises(scan.ScanError, match="not in the tree: 'COPYING'"):
        _build(_scancode([_file("LICENSE")]), _licensee([_report("COPYING", "MIT")]), tmp_path)
    copy = scan.SourceTree(tmp_path)
    run = evidence.ToolRun(scan.SCANCODE, "33.0.0", evidence.ConfigRecord(REFERENCE.scancode))
    declared = {"LICENSE": evidence.Declaration("license_files", "licen[cs]e")}
    with pytest.raises(scan.ScanError, match="ScanCode did not scan: 'COPYING'"):
        scan.build_evidence(
            SNAPSHOT, _scancode([_file("LICENSE")]), _licensee([_report("COPYING", "MIT")]), declared, copy, REFERENCE
        )
    with pytest.raises(scan.ScanError, match="did not scan the declaring files 'LICENSE'"):
        scan.build_evidence(SNAPSHOT, scan.ToolOutput(run, {"files": []}), None, declared, copy, REFERENCE)


def test_an_expression_outside_published_names_fails_the_scan() -> None:
    detection = {"license_expression_spdx": "LicenseRef-acme-1", "matches": [_match("LicenseRef-acme-1", 1, 1)]}
    with pytest.raises(scan.ScanError, match="outside SPDX"):
        _build(_scancode([_file("LICENSE", [detection])]))


def test_licensee_absent_from_path_does_not_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    assert scan.run_licensee(tmp_path, REFERENCE.licensee) is None


def test_scancodes_is_legal_flag_does_not_make_a_license_file() -> None:
    document = _build(_scancode([_file("src/license.go", is_legal=True), _file("COPYING", is_legal=False)]))
    assert [f["path"] for f in document["files"]] == ["COPYING"]


def test_the_core_config_decides_which_files_are_license_files() -> None:
    french = {
        "schema_version": 1,
        "license_files": ["licence", "droits[-_.]d[-_.]auteur*", "!*.py"],
        "declaring_files": [],
        "declaring_labels": [],
        "manifests": [],
    }
    configured = scan.ScanConfigs(french, REFERENCE.roles, REFERENCE.scancode, REFERENCE.licensee)
    contents = {"DROITS-D-AUTEUR.txt": b"Tous droits reserves.\n", "droits_d_auteur.py": b"x = 1\n", "LICENSE": MIT}
    with tempfile.TemporaryDirectory() as scratch:
        _write(Path(scratch), contents)
        files = [_file(p) for p in contents]
        document = _build(_scancode(files), source=Path(scratch), scan_configs=configured)
    assert [f["path"] for f in document["files"]] == ["DROITS-D-AUTEUR.txt"]
    assert _detections(document, "DROITS-D-AUTEUR.txt")[0]["text_sha256"] == _sha(contents["DROITS-D-AUTEUR.txt"])
    assert document["producer"]["config"] == helpers.record(french)


def test_the_roles_file_assigns_the_roles_and_is_recorded() -> None:
    roles_file = {
        "schema_version": 1,
        "name": "small",
        "version": "1.0.0",
        "rules": [{"pattern": "vendor/", "role": "vendored", "reason": "a directory of third-party code"}],
    }
    configured = scan.ScanConfigs(REFERENCE.core, roles_file, REFERENCE.scancode, REFERENCE.licensee)
    contents = {"LICENSE": MIT, "Vendor/zlib/LICENSE": BSD}
    with tempfile.TemporaryDirectory() as scratch:
        _write(Path(scratch), contents)
        scancode = _scancode([_file(p) for p in contents])
        document = _build(scancode, source=Path(scratch), scan_configs=configured, deep=True)
    roles = {f["path"]: (f["role"], f["role_reason"]) for f in document["files"]}
    assert roles == {
        "LICENSE": ("project", "declares the project's license"),
        "Vendor/zlib/LICENSE": ("vendored", "under Vendor/, which matches 'vendor/': a directory of third-party code"),
    }
    assert document["roles_file"] == helpers.record(roles_file)


def test_the_scanner_configs_set_the_options_the_tools_run_with(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    commands: list[list[str]] = []

    class Completed:
        returncode = 0
        stdout = b'{"matched_files": []}'
        stderr = b""

    def run(command: list[str], **kwargs: Any) -> Any:
        commands.append(command)
        if "scancode.cli" in command:
            Path(command[command.index("--json") + 1]).write_text('{"files": []}')
        if command[-1] == "version":
            completed = Completed()
            completed.stdout = "10.1.0\n"  # type: ignore[assignment]
            return completed
        return Completed()

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(scan, "scancode_version", lambda: "33.0.0")
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/licensee")  # pyright: ignore[reportUnknownLambdaType, reportUnknownArgumentType]
    scancode = scan.run_scancode(tmp_path, 1, {"schema_version": 1, "license_score": 42, "timeout": 7})
    scan.run_scancode(tmp_path, 1, {"schema_version": 1, "license_score": 42, "timeout": 7}, package=True)
    licensee = scan.run_licensee(tmp_path, {"schema_version": 1, "confidence": 85})
    scancode_command = commands[0]
    assert scancode_command[scancode_command.index("--license-score") + 1] == "42"
    assert scancode_command[scancode_command.index("--timeout") + 1] == "7"
    assert "--package" not in scancode_command and "--package" in commands[1]
    assert commands[-1][commands[-1].index("--confidence") + 1] == "85"
    assert scancode.run.config.content["license_score"] == 42
    assert licensee is not None and licensee.run.config.content["confidence"] == 85


def _with_rules(output: scan.ToolOutput, rules: Mapping[str, Sequence[str]]) -> scan.ToolOutput:
    """Add rules that refer to files to a ScanCode output."""
    data = dict(output.output)
    data["license_rule_references"] = [
        *data["license_rule_references"],
        *({"identifier": rule, "is_license_notice": True, "referenced_filenames": list(names)} for rule, names in rules.items()),
    ]
    return scan.ToolOutput(output.run, data)


def _named(files: Sequence[Mapping[str, Any]], rules: Mapping[str, Sequence[str]], paths: Sequence[str]) -> dict[str, Any]:
    output = _with_rules(_scancode(files), rules).output
    declaring = licensefiles.DeclaringFiles(licensefiles.CoreConfig.from_json(REFERENCE.core))
    rows = {p: d for p in paths if (d := declaring.declaration(p)) is not None}
    found = scan.with_references(rows, scan.named_files(output, rows, paths), declaring)
    return {p: d.to_json() for p, d in found.items()}


def _see(path: str, rule: str) -> dict[str, Any]:
    return _file(path, [{"license_expression_spdx": "MIT", "matches": [_match("MIT", 1, 1, rule=rule)]}])


def test_a_file_that_a_declaring_file_names_declares_by_reference() -> None:
    paths = ["COPYING", "GNU_GPL-2.0", "src/GNU_GPL-2.0", "README.md"]
    found = _named([_see("COPYING", "see-gpl.RULE"), _see("README.md", "see-gpl.RULE")], {"see-gpl.RULE": ["GNU_GPL-2.0"]}, paths)
    assert found["GNU_GPL-2.0"] == {"by": "reference", "referenced_by": ["COPYING", "README.md"]}
    assert "src/GNU_GPL-2.0" not in found
    assert found["COPYING"] == {"by": "license_files", "pattern": "copying"}


def test_a_name_is_looked_up_beside_the_naming_file_and_then_at_the_root() -> None:
    output = _with_rules(_scancode([_see("docs/terms.txt", "see-gpl.RULE")]), {"see-gpl.RULE": ["GPL"]}).output
    declared = {"docs/terms.txt": evidence.Declaration("reference", referenced_by=("README.md",))}
    assert scan.named_files(output, declared, ["docs/terms.txt", "docs/GPL", "GPL"]) == {"docs/GPL": {"docs/terms.txt"}}
    assert scan.named_files(output, declared, ["docs/terms.txt", "GPL"]) == {"GPL": {"docs/terms.txt"}}
    assert scan.named_files(output, declared, ["docs/terms.txt", "docs/gpl", "Gpl"]) == {}


@pytest.mark.parametrize(
    "name", ["../TERMS", "/etc/passwd", ".", "LICENSE-THIRD-PARTY", "third-party-licenses/ffmpeg.txt", "missing"]
)
def test_a_name_outside_the_tree_or_of_an_excluded_or_missing_file_declares_nothing(name: str) -> None:
    paths = ["LICENSE", "LICENSE-THIRD-PARTY", "TERMS", "third-party-licenses/ffmpeg.txt"]
    found = _named([_see("LICENSE", "see.RULE")], {"see.RULE": [name]}, paths)
    assert set(found) == {"LICENSE"}


def test_a_parent_relative_name_is_looked_up_from_the_naming_files_directory() -> None:
    output = _with_rules(_scancode([_see("doc/COPYING", "see-parent.RULE")]), {"see-parent.RULE": ["../LICENSE"]}).output
    declared = {"doc/COPYING": evidence.Declaration("reference", referenced_by=("README.md",))}
    assert scan.named_files(output, declared, ["doc/COPYING", "LICENSE"]) == {"LICENSE": {"doc/COPYING"}}


@pytest.mark.parametrize("name", ["docs\\GPL", "GPL/"])
def test_a_name_is_taken_as_written(name: str) -> None:
    output = _with_rules(_scancode([_see("README.md", "see.RULE")]), {"see.RULE": [name]}).output
    declared = {"README.md": evidence.Declaration("declaring_files", "/readme[-_.]?*")}
    assert scan.named_files(output, declared, ["README.md", "docs/GPL", "GPL"]) == {}


def test_a_file_that_already_declares_by_a_row_keeps_its_row_when_named() -> None:
    found = _named([_see("README.md", "see-license.RULE")], {"see-license.RULE": ["LICENSE"]}, ["README.md", "LICENSE"])
    assert found["LICENSE"] == {"by": "license_files", "pattern": "licen[cs]e"}


def test_the_scan_reads_the_declaring_files_again_as_references_name_more(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write(tmp_path, {"README.md": b"see bsd.txt\n", "bsd.txt": b"see png.h\n", "png.h": b"/* libpng terms */\n", "src/x.c": b"x\n"})
    runs: list[list[str]] = []

    def run_scancode(source: Path, processes: int, config: Mapping[str, Any], package: bool = False) -> scan.ToolOutput:
        assert package
        present = scan.SourceTree(source).regular_files()
        runs.append(present)
        files = [_see("README.md", "see-bsd.RULE")]
        if "bsd.txt" in present:
            files.append(_see("bsd.txt", "see-png.RULE"))
        if "png.h" in present:
            files.append(_file("png.h"))
        return _with_rules(_scancode(files), {"see-bsd.RULE": ["bsd.txt"], "see-png.RULE": ["png.h"]})

    monkeypatch.setattr(scan, "run_scancode", run_scancode)
    regular = scan.SourceTree(tmp_path).regular_files()
    output, declarations = scan.scan_declaring_files(tmp_path, regular, REFERENCE, 1, tmp_path.parent / "copy")
    assert runs == [["README.md"], ["README.md", "bsd.txt"], ["README.md", "bsd.txt", "png.h"]]
    assert {p: d.to_json() for p, d in declarations.items()} == {
        "README.md": {"by": "declaring_files", "pattern": "/readme[-_.]?*"},
        "bsd.txt": {"by": "reference", "referenced_by": ["README.md"]},
        "png.h": {"by": "reference", "referenced_by": ["bsd.txt"]},
    }
    assert "png.h" in scan.scancode_files(output.output)


def _manifest(path: str, statement: object, detections: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    package = {"extracted_license_statement": statement, "license_detections": list(detections)}
    mention = {"license_expression_spdx": "GPL-1.0-or-later", "matches": [_match("GPL-1.0-or-later", 3, 3, rule="gpl_bare_word_only.RULE")]}
    return _file(path, [mention], package_data=[package])


def _field(expression: str, from_file: str = "tiny/package.json", rule: str = "mit_30.RULE") -> dict[str, Any]:
    return {"license_expression_spdx": expression, "matches": [{**_match(expression, 1, 1, rule=rule), "from_file": from_file}]}


def test_a_manifest_records_only_its_own_license_field() -> None:
    entry = _manifest("package.json", "- MIT OR Apache-2.0\n", [_field("MIT")])
    document = _build(_scancode([entry]))
    assert document["files"][0]["declaration"] == {"by": "manifests", "pattern": "/package.json"}
    assert [d["expression"] for d in _detections(document, "package.json")] == ["MIT"]


def test_a_manifest_without_a_license_field_declares_nothing_that_its_handler_filled_in() -> None:
    filled = _manifest("package.json", None, [_field("GPL-2.0-only", from_file="tiny/COPYING")])
    document = _build(_scancode([filled]))
    assert document["files"][0]["path"] == "package.json"
    assert document["findings"] == []
    mixed = _manifest("package.json", "MIT", [_field("MIT"), _field("GPL-2.0-only", from_file="tiny/COPYING")])
    assert [d["expression"] for d in _detections(_build(_scancode([mixed])), "package.json")] == ["MIT"]


def test_unknown_text_in_a_manifest_is_the_digest_of_its_license_field() -> None:
    unknown = _field(UNKNOWN_REF, rule="unknown-license-reference_9.RULE")
    document = _build(_scancode([_manifest("package.json", "- see the terms\n", [unknown])]))
    (found,) = _detections(document, "package.json")
    assert found["text_sha256"] == _sha(b"- see the terms\n")


def test_scancodes_declared_license_is_recorded_in_spdx_terms() -> None:
    output = _scancode([_file("LICENSE")])
    data = dict(output.output)
    data["summary"] = {"declared_license_expression": "mit and (apache-2.0 OR unknown-license-reference)"}
    data["license_references"] = [*data["license_references"], {"key": "apache-2.0", "spdx_license_key": "Apache-2.0"}]
    document = _build(scan.ToolOutput(output.run, data))
    [tool] = document["tools"]
    assert tool["declared_expression"] == f"MIT AND (Apache-2.0 OR {UNKNOWN_REF})"
    data["summary"] = {"declared_license_expression": None}
    assert "declared_expression" not in _build(scan.ToolOutput(output.run, data))["tools"][0]
    data["summary"] = {"declared_license_expression": "bsd-new"}
    with pytest.raises(scan.ScanError, match="'bsd-new', which its license references omit"):
        _build(scan.ToolOutput(output.run, data))


def test_scancode_gets_a_package_index_cache_unless_one_is_set(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv(scan.PACKAGE_INDEX_CACHE, raising=False)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    assert scan.scancode_environment()[scan.PACKAGE_INDEX_CACHE] == str(
        tmp_path / "license-classification" / "scancode-package-index"
    )
    monkeypatch.setenv(scan.PACKAGE_INDEX_CACHE, "/var/cache/index")
    assert scan.scancode_environment()[scan.PACKAGE_INDEX_CACHE] == "/var/cache/index"


def test_a_deep_scan_records_discovered_files_with_their_roles() -> None:
    files = [
        _file("LICENSE", [{"license_expression_spdx": "MIT", "matches": [_match("MIT", 1, 2)]}]),
        _file("src/mixed.c", [{"license_expression_spdx": "MIT", "matches": [_match("MIT", 1, 1, rule="spdx-license-identifier-mit")]}]),
        _file("src/main.c"),
    ]
    document = _build(_scancode(files), deep=True)
    assert document["deep"] is True
    assert document["roles_file"] == helpers.record(helpers.reference_config("roles"))
    entries = {f["path"]: f for f in document["files"]}
    assert set(entries) == {"LICENSE", "src/mixed.c"}
    assert "declaration" not in entries["src/mixed.c"]
    assert entries["src/mixed.c"]["role_reason"] == "under no directory whose location gives it another role"
    assert _detections(document, "src/mixed.c")[0]["expression"] == "MIT"


SCANCODE_OUTPUT = Path(__file__).parent / "fixtures" / "scancode-output"


def _recorded(name: str) -> scan.ToolOutput:
    """Return a ScanCode Toolkit 33.0.0 output recorded over a fixture tree, trimmed to the members the scan reads."""
    run = evidence.ToolRun(scan.SCANCODE, "33.0.0", evidence.ConfigRecord(REFERENCE.scancode))
    return scan.ToolOutput(run, json.loads((SCANCODE_OUTPUT / f"{name}.json").read_bytes()))


def test_matches_that_scancode_copies_in_from_referenced_files_are_not_the_referencing_files_own() -> None:
    output = _recorded("two-references")
    [readme] = [f for f in output.output["files"] if f["path"] == "free/README.md"]
    copied = [m["from_file"] for d in readme["license_detections"] for m in d["matches"]]
    assert copied == ["free/README.md", "free/COPYING", "free/LICENSE", "free/LICENSE"]
    document = _build(output, source=SCANCODE_OUTPUT / "two-references-tree")
    declarations = {f["path"]: f["declaration"] for f in document["files"]}
    assert declarations == {
        "COPYING": {"by": "license_files", "pattern": "copying"},
        "LICENSE": {"by": "license_files", "pattern": "licen[cs]e"},
        "README.md": {"by": "declaring_files", "pattern": "/readme[-_.]?*"},
    }
    readme_text = (SCANCODE_OUTPUT / "two-references-tree" / "README.md").read_bytes()
    assert _detections(document, "README.md") == [
        {
            "kind": "unknown",
            "text_sha256": _sha(readme_text.splitlines(keepends=True)[2]),
            "scores": {
                "score": "100.0",
                "match_coverage": "100.0",
                "rule_relevance": 100,
                "matched_length": 10,
                "start_line": 3,
                "end_line": 3,
            },
            "matches": [
                {
                    "rule": "free-unknown_19.RULE",
                    "labels": ["clue"],
                    "expression": "LicenseRef-scancode-free-unknown",
                    "start_line": 3,
                    "end_line": 3,
                    "names": ["COPYING", "LICENSE"],
                }
            ],
        }
    ]
    assert [d["expression"] for d in _detections(document, "LICENSE")] == ["MIT"]
    assert [d["expression"] for d in _detections(document, "COPYING")] == ["Apache-2.0"]
    contents = determine.file_contents(evidence.Evidence.from_json(document))
    assert contents["README.md"].licenses == () and contents["README.md"].texts == ()


def test_a_reading_of_the_referenced_files_is_not_undone_by_the_file_that_refers_to_them() -> None:
    document = _build(_recorded("two-references"), source=SCANCODE_OUTPUT / "two-references-tree")
    files = ["COPYING", "LICENSE"]
    document["readings"] = [reading("r1", "declared", "2026-12-09", files, scope=".", expression="Apache-2.0 OR MIT")]
    contents = determine.file_contents(evidence.Evidence.from_json(document))
    counted = sorted(spdx.render(n) for c in contents.values() for n in c.licenses)
    assert counted == ["Apache-2.0 OR MIT", "Apache-2.0 OR MIT"]


def test_a_detection_that_scancode_extended_with_copied_matches_keeps_its_own_expression() -> None:
    own = {**_match(UNKNOWN_REF, 1, 1, rule="unknown-license-reference_9.RULE"), "from_file": "tiny/LICENSE"}
    copied = {**_match("MIT", 1, 2), "from_file": "tiny/COPYING"}
    detection = {"license_expression_spdx": "MIT", "matches": [own, copied]}
    document = _build(_scancode([_file("LICENSE", [detection]), _file("COPYING")]))
    assert _detections(document, "LICENSE") == [
        {"kind": "unknown", "text_sha256": _sha(CONTENTS["LICENSE"]), "scores": {
            "score": "100.0", "match_coverage": "100.0", "rule_relevance": 100, "matched_length": 4, "start_line": 1,
            "end_line": 1,
        }, "matches": [
            {"rule": "unknown-license-reference_9.RULE", "labels": ["reference"], "expression": UNKNOWN_REF,
             "start_line": 1, "end_line": 1}
        ]}
    ]


LIFERAY = "LicenseRef-Liferay-DXP-EULA-2.0.0-2023-06"
LIFERAY_SCANCODE = "LicenseRef-scancode-liferay-dxp-eula-2.0.0-2023-06"


def _fake_scancode(monkeypatch: pytest.MonkeyPatch, output: Mapping[str, Any], returncode: int = 0) -> None:
    """Make ScanCode Toolkit write the given output and exit with the given status."""

    class Completed:
        def __init__(self) -> None:
            self.returncode = returncode

    def run(command: list[str], **kwargs: Any) -> Any:
        Path(command[command.index("--json") + 1]).write_text(json.dumps(output))
        return Completed()

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(scan, "scancode_version", lambda: "33.0.0")


def test_a_licenseref_name_of_the_licensedb_is_recorded_by_its_scancode_key(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    detection = {"license_expression_spdx": f"MIT AND {LIFERAY}", "matches": [_match(f"MIT AND {LIFERAY}", 1, 2)]}
    data = dict(_scancode([_file("LICENSE", [detection])]).output)
    data["license_references"] = [
        *data["license_references"],
        {"key": "liferay-dxp-eula-2.0.0-2023-06", "spdx_license_key": LIFERAY, "is_unknown": False},
    ]
    data["summary"] = {"declared_license_expression": "liferay-dxp-eula-2.0.0-2023-06"}
    _fake_scancode(monkeypatch, data)
    output = scan.run_scancode(tmp_path, 1, REFERENCE.scancode)
    document = _build(output)
    [found] = _detections(document, "LICENSE")
    assert found["expression"] == f"MIT AND {LIFERAY_SCANCODE}"
    assert [m["expression"] for m in found["matches"]] == [f"MIT AND {LIFERAY_SCANCODE}"]
    assert document["tools"][0]["declared_expression"] == LIFERAY_SCANCODE


@pytest.mark.parametrize(
    ("path", "value", "problem"),
    [
        ("files/1/license_detections/0/matches", None, "/matches: None is not of type 'array'"),
        ("files/1/license_detections/0/matches/0/start_line", None, "/start_line: None is not of type 'integer'"),
        ("license_rule_references/0/identifier", 7, "/identifier: 7 is not of type 'string'"),
        ("summary", [], "/summary: [] is not of type"),
    ],
)
def test_scancode_output_of_another_form_fails_the_scan_with_what_is_wrong(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, path: str, value: Any, problem: str
) -> None:
    detection = {"license_expression_spdx": "MIT", "matches": [_match("MIT", 1, 2)]}
    data = helpers.set_at(json.loads(json.dumps(_scancode([_file("LICENSE", [detection])]).output)), path, value)
    _fake_scancode(monkeypatch, data)
    with pytest.raises(scan.ScanError, match="ScanCode Toolkit wrote output in a form that the scan cannot read") as raised:
        scan.run_scancode(tmp_path, 1, REFERENCE.scancode)
    assert problem in str(raised.value)


def test_licensee_output_of_another_form_fails_the_scan_with_what_is_wrong(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    class Completed:
        returncode = 0
        stdout = b'{"matched_files": [{"matched_license": "MIT"}]}'
        stderr = b""

    def run(command: list[str], **kwargs: Any) -> Any:
        if command[-1] == "version":
            completed = Completed()
            completed.stdout = "10.1.0\n"  # type: ignore[assignment]
            return completed
        return Completed()

    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/licensee")  # pyright: ignore[reportUnknownLambdaType, reportUnknownArgumentType]
    with pytest.raises(scan.ScanError, match="licensee wrote output in a form .*'filename' is a required property"):
        scan.run_licensee(tmp_path, REFERENCE.licensee)


def _determined(name: str) -> dict[str, Any]:
    """Return the determination of the evidence built from a recorded ScanCode output over its fixture tree."""
    document = _build(_recorded(name), source=SCANCODE_OUTPUT / f"{name}-tree")
    parsed = evidence.Evidence.from_json(document)
    rules = ruleset.Ruleset.from_json(test_determine.ruleset())
    result = determine.determine(parsed, rules, test_determine.FakeIndex(test_determine.ENTRIES))
    determination: dict[str, Any] = result.to_json()
    return determination


def test_a_license_file_that_only_points_to_another_takes_no_part_when_the_other_is_there() -> None:
    document = _build(_recorded("see-copying"), source=SCANCODE_OUTPUT / "see-copying-tree")
    [pointer] = _detections(document, "LICENSE")
    assert pointer["kind"] == "unknown"
    assert [(m["rule"], m.get("names")) for m in pointer["matches"]] == [("unknown-license-reference_20.RULE", ["COPYING"])]
    result = _determined("see-copying")
    assert (result["status"], result["concluded"], result["open_items"]) == (
        "determined",
        {"class": "permissive", "expression": "Apache-2.0"},
        [],
    )


def test_a_license_file_that_points_to_a_missing_file_stays_an_unknown_text() -> None:
    document = _build(_recorded("see-missing-copying"), source=SCANCODE_OUTPUT / "see-missing-copying-tree")
    [pointer] = _detections(document, "LICENSE")
    assert pointer["kind"] == "unknown" and "names" not in pointer["matches"][0]
    result = _determined("see-missing-copying")
    assert result["status"] == "undetermined"
    assert [(i["kind"], i["subject"]) for i in result["open_items"]] == [("text", pointer["text_sha256"])]


def test_a_readme_that_points_to_two_license_files_still_counts_nothing_of_its_own() -> None:
    result = _determined("two-references")
    assert (result["status"], result["concluded"], result["open_items"]) == (
        "determined",
        {"class": "permissive", "expression": "Apache-2.0 AND MIT"},
        [],
    )


def test_a_match_that_names_a_file_does_not_count_and_the_others_still_do() -> None:
    notice = _match("MIT", 1, 1, rule="mit_30.RULE")
    pointer = _match(UNKNOWN_REF, 2, 2, rule="see-copying.RULE")
    detection = {"license_expression_spdx": f"MIT AND {UNKNOWN_REF}", "matches": [notice, pointer]}
    files = [_file("LICENSE", [detection]), _file("COPYING")]
    output = _with_rules(_scancode(files), {"see-copying.RULE": ["COPYING"]})
    document = _build(output)
    contents = determine.file_contents(evidence.Evidence.from_json(document))
    assert [spdx.render(n) for n in contents["LICENSE"].licenses] == ["MIT"]
    assert contents["LICENSE"].texts == ()


def test_a_readme_notice_that_states_a_license_counts_though_it_names_the_license_files() -> None:
    document = _build(_recorded("rust-dual"), source=SCANCODE_OUTPUT / "rust-dual-tree")
    [notice] = _detections(document, "README.md")
    assert [(m["rule"], m["names"]) for m in notice["matches"]] == [
        ("apache-2.0_or_mit_13.RULE", ["LICENSE-APACHE", "LICENSE-MIT"])
    ]
    result = _determined("rust-dual")
    assert (result["status"], result["concluded"], result["open_items"]) == (
        "determined",
        {"class": "permissive", "expression": "Apache-2.0 AND (Apache-2.0 OR MIT) AND MIT"},
        [],
    )


def test_a_license_notice_that_says_see_copying_still_counts() -> None:
    notice = _match("MIT", 1, 2, rule="mit-see-copying.RULE")
    output = _with_rules(
        _scancode([_file("LICENSE", [{"license_expression_spdx": "MIT", "matches": [notice]}]), _file("COPYING")]),
        {"mit-see-copying.RULE": ["COPYING"]},
    )
    document = _build(output)
    assert _detections(document, "LICENSE")[0]["matches"][0]["names"] == ["COPYING"]
    contents = determine.file_contents(evidence.Evidence.from_json(document))
    assert [spdx.render(n) for n in contents["LICENSE"].licenses] == ["MIT"]


def _matches(document: Mapping[str, Any], path: str) -> list[tuple[str, str, list[str], list[str] | None]]:
    """Return the rule, expression, labels, and names of each match of a file's ScanCode detections."""
    return [
        (m["rule"], m["expression"], m["labels"], m.get("names"))
        for d in _detections(document, path)
        for m in d["matches"]
    ]


def _rule_references(name: str) -> set[str]:
    output = _recorded(name).output
    return {r["identifier"] for r in output["license_rule_references"]}


def test_manifests_that_scancode_assembles_into_no_package_record_their_license_without_labels() -> None:
    output = _recorded("unassembled-manifests")
    assert [p["datafile_paths"] for p in output.output["packages"]] == [["unassembled-manifests-tree/setup.py"]]
    omitted = {
        "spdx_license_id_eupl-1.2_for_eupl-1.2.RULE",
        "spdx_license_id_apache-2.0_for_apache-2.0.RULE",
        "spdx-license-identifier-mit-5da48780aba670b0860c46d899ed42a0f243ff06",
    }
    assert not omitted & _rule_references("unassembled-manifests")
    document = _build(output, source=SCANCODE_OUTPUT / "unassembled-manifests-tree")
    assert {f["path"]: f["declaration"]["by"] for f in document["files"]} == {
        "Cargo.toml": "manifests",
        "package.json": "manifests",
        "pyproject.toml": "manifests",
        "setup.py": "manifests",
    }
    assert _matches(document, "Cargo.toml") == [("spdx_license_id_eupl-1.2_for_eupl-1.2.RULE", "EUPL-1.2", [], None)]
    assert _matches(document, "package.json") == [
        ("spdx-license-identifier-mit-5da48780aba670b0860c46d899ed42a0f243ff06", "MIT", [], None)
    ]
    assert _matches(document, "pyproject.toml") == [
        ("spdx_license_id_apache-2.0_for_apache-2.0.RULE", "Apache-2.0", [], None)
    ]
    assert _matches(document, "setup.py") == [("apache-2.0_217.RULE", "Apache-2.0", ["reference"], None)]
    contents = determine.file_contents(evidence.Evidence.from_json(document))
    assert {p: [spdx.render(n) for n in c.licenses] for p, c in contents.items()} == {
        "Cargo.toml": ["EUPL-1.2"],
        "package.json": ["MIT"],
        "pyproject.toml": ["Apache-2.0"],
        "setup.py": ["Apache-2.0"],
    }


def test_a_manifest_beside_the_one_that_scancode_assembles_records_its_license_without_labels() -> None:
    assert "apache-2.0_217.RULE" not in _rule_references("second-manifest")
    document = _build(_recorded("second-manifest"), source=SCANCODE_OUTPUT / "second-manifest-tree")
    assert _matches(document, "setup.py") == [("apache-2.0_217.RULE", "Apache-2.0", [], None)]
    assert _matches(document, "package.json") == [
        ("spdx_license_id_apache-2.0_for_apache-2.0.RULE", "Apache-2.0", ["reference"], None)
    ]
    result = _determined("second-manifest")
    assert (result["status"], result["concluded"], result["open_items"]) == (
        "determined",
        {"class": "permissive", "expression": "Apache-2.0"},
        [],
    )


def test_a_match_whose_rule_scancode_does_not_describe_has_no_labels_and_names_no_file() -> None:
    notice = _match("MIT", 1, 1, rule="undescribed-notice.RULE")
    pointer = _match(UNKNOWN_REF, 1, 1, rule="undescribed-pointer.RULE")
    files = [
        _file("README.md", [{"license_expression_spdx": "MIT", "matches": [notice]}]),
        _file("LICENSE", [{"license_expression_spdx": UNKNOWN_REF, "matches": [pointer]}]),
        _file("COPYING"),
    ]
    output = _scancode(files)
    assert scan.named_files(output.output, _declarations(output, Path("."), REFERENCE), CONTENTS) == {}
    document = _build(output)
    assert {f["path"] for f in document["files"]} == {"COPYING", "LICENSE", "README.md"}
    assert _matches(document, "README.md") == [("undescribed-notice.RULE", "MIT", [], None)]
    assert _matches(document, "LICENSE") == [("undescribed-pointer.RULE", UNKNOWN_REF, [], None)]
    contents = determine.file_contents(evidence.Evidence.from_json(document))
    assert contents["README.md"].licenses == ()
    assert contents["LICENSE"].texts == (_detections(document, "LICENSE")[0]["text_sha256"],)
