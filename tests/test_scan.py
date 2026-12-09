import hashlib
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

import license_classification
from license_classification import evidence, scan, schema

SNAPSHOT = evidence.Snapshot("https://example.org/tiny", "0" * 40, "1" * 40)
UNKNOWN_REF = "LicenseRef-scancode-unknown-license-reference"
CONTENTS = {
    "LICENSE": b"MIT License\nPermission is hereby granted\n",
    "COPYING": b"The Quiet Harbor License\nRead it aloud to seabirds.\n",
    "src/odd.c": b"/*\n * Licensed under the Harbor terms.\n */\nint odd;\n",
    "src/mixed.c": b"// SPDX-License-Identifier: MIT\n// see the license file\nint mixed;\n",
    "package.json": b'{"license": "MIT OR Apache-2.0"}\n',
    "src/main.c": b"int main(void) { return 0; }\n",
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
            {"identifier": rule, **{flag: flag == kind for flag in evidence.LICENSE_FLAGS}} for rule, kind in RULES.items()
        ]
        + [{"identifier": f"spdx-license-identifier-mit-{'a' * 40}", "is_synthetic": True, "is_license_tag": True}],
        "files": [{"path": "tiny", "type": "directory"}, *files],
    }
    return scan.ToolOutput(evidence.Tool(scan.SCANCODE, "33.0.0"), output)


def _licensee(matches: Sequence[Mapping[str, Any]]) -> scan.ToolOutput:
    return scan.ToolOutput(evidence.Tool(scan.LICENSEE, "10.1.0"), {"matched_files": list(matches)})


def _write(root: Path, contents: Mapping[str, bytes]) -> None:
    for path, data in contents.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes(data)


def _build(
    scancode: scan.ToolOutput, licensee: scan.ToolOutput | None = None, source: Path | None = None
) -> dict[str, Any]:
    if source is None:
        with tempfile.TemporaryDirectory() as scratch:
            _write(Path(scratch), CONTENTS)
            return _build(scancode, licensee, Path(scratch))
    result = scan.build_evidence(SNAPSHOT, scancode, licensee, (), scan.SourceTree(source))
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
            "license_flags": ["is_license_text"],
        }
    ]
    assert document["tools"] == [{"name": "scancode-toolkit", "version": "33.0.0"}]
    assert document["producer"] == {"name": "license-classification", "version": license_classification.__version__}


def test_a_dual_license_expression_is_kept_whole() -> None:
    detection = {"license_expression_spdx": "MIT OR Apache-2.0", "matches": [_match("MIT OR Apache-2.0", 1, 2)]}
    document = _build(_scancode([_file("LICENSE", [detection])]))
    assert _detections(document, "LICENSE")[0]["expression"] == "MIT OR Apache-2.0"


def test_unknown_text_in_a_source_file_is_hashed_by_its_lines() -> None:
    match = _match(UNKNOWN_REF, 2, 2, rule="unknown-license-reference_9.RULE")
    document = _build(_scancode([_file("src/odd.c", [{"license_expression_spdx": UNKNOWN_REF, "matches": [match]}])]))
    (found,) = _detections(document, "src/odd.c")
    assert found["kind"] == "unknown"
    assert found["license_flags"] == ["is_license_reference"]
    assert found["text_sha256"] == _sha(b" * Licensed under the Harbor terms.\n")


def test_a_detection_mixing_known_and_unknown_text_is_split() -> None:
    detection = {
        "license_expression_spdx": f"MIT AND {UNKNOWN_REF}",
        "matches": [
            _match("MIT", 1, 1, rule="spdx-license-identifier-mit"),
            _match(UNKNOWN_REF, 2, 2, rule="unknown-license-reference_9.RULE"),
        ],
    }
    document = _build(_scancode([_file("src/mixed.c", [detection])]))
    kinds = [(d["kind"], d.get("expression", d.get("text_sha256"))) for d in _detections(document, "src/mixed.c")]
    assert kinds == [("license", "MIT"), ("unknown", _sha(b"// see the license file\n"))]


def test_a_detection_records_the_flags_of_all_its_rules_in_scancodes_order() -> None:
    matches = [_match("MIT", 3, 9, rule="mit_30.RULE"), _match("MIT", 1, 2, rule="license-intro_2.RULE")]
    document = _build(_scancode([_file("LICENSE", [{"license_expression_spdx": "MIT", "matches": matches}])]))
    (found,) = _detections(document, "LICENSE")
    assert found["license_flags"] == ["is_license_notice", "is_license_intro"]


def test_a_bare_mention_is_recorded_as_scancode_flags_it() -> None:
    match = _match("GPL-1.0-or-later", 2, 2, rule="gpl_bare_word_only.RULE")
    detection = {"license_expression_spdx": "GPL-1.0-or-later", "matches": [match]}
    document = _build(_scancode([_file("src/odd.c", [detection])]))
    assert _detections(document, "src/odd.c")[0]["license_flags"] == ["is_license_reference"]


def test_a_synthetic_rule_is_found_by_its_identifier_without_the_text_hash() -> None:
    match = _match("MIT", 1, 1, rule=f"spdx-license-identifier-mit-{'b' * 40}")
    document = _build(_scancode([_file("src/mixed.c", [{"license_expression_spdx": "MIT", "matches": [match]}])]))
    assert _detections(document, "src/mixed.c")[0]["license_flags"] == ["is_license_tag"]


def test_a_match_to_a_rule_missing_from_the_references_fails_the_scan() -> None:
    detection = {"license_expression_spdx": "MIT", "matches": [_match("MIT", 1, 2, rule="mit_999.RULE")]}
    with pytest.raises(scan.ScanError, match="mit_999.RULE"):
        _build(_scancode([_file("LICENSE", [detection])]))


def test_a_license_file_with_no_match_is_unknown_text_of_the_whole_file() -> None:
    document = _build(_scancode([_file("COPYING", is_legal=True), _file("src/main.c")]))
    assert _detections(document, "COPYING") == [{"kind": "unknown", "text_sha256": _sha(CONTENTS["COPYING"]), "scores": {}}]
    assert [f["path"] for f in document["files"]] == ["COPYING"]
    assert document["files"][0]["sha256"] == _sha(CONTENTS["COPYING"])


def test_licensee_findings_name_spdx_ids_or_nothing() -> None:
    licensee = _licensee(
        [
            {"filename": "LICENSE", "matched_license": "MIT", "matcher": {"name": "dice", "confidence": 98.25}},
            {"filename": "package.json", "matched_license": "NOASSERTION", "matcher": {"name": "npmbower", "confidence": 90}},
            {"filename": "COPYING", "matched_license": "NOASSERTION", "matcher": None},
            {"filename": "src/odd.c", "matched_license": "OTHER", "matcher": None},
            {"filename": "src/mixed.c", "matched_license": "MIT\n", "matcher": None},
        ]
    )
    files = [_file("LICENSE"), _file("package.json"), _file("COPYING"), _file("src/odd.c"), _file("src/mixed.c")]
    document = _build(_scancode(files), licensee)
    assert _detections(document, "LICENSE", scan.LICENSEE) == [
        {"kind": "license", "expression": "MIT", "scores": {"confidence": "98.25"}}
    ]
    for path in ("package.json", "COPYING", "src/odd.c", "src/mixed.c"):
        assert _detections(document, path, scan.LICENSEE) == []
    assert [t["name"] for t in document["tools"]] == ["licensee", "scancode-toolkit"]


def test_scancode_header_errors_fail_the_scan() -> None:
    with pytest.raises(scan.ScanError, match="1 errors"):
        _build(_scancode([_file("src/main.c")], errors=["the scan was interrupted"]))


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
    document = _build(_scancode([_file("LICENSE", [mit]), errored], errors=["Path: tiny/src/main.c"]))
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
    with pytest.raises(scan.ScanError, match="1 errors and exit status 1.*cannot populate codebase"):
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


def test_licensee_reports_on_symbolic_links_are_recorded_for_their_targets(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = tmp_path / "tiny"
    _write(source, {"COPYING": BSD, "vec/README.md": b"# vec\n\n## License\n\nMIT\n"})
    (tmp_path / "elsewhere").write_bytes(MIT)
    (source / "LICENSE").symlink_to("COPYING")
    (source / "COPYING.LIB").symlink_to("COPYING")
    (source / "README.md").symlink_to("vec/README.md")
    (source / "LICENSE.outside").symlink_to(tmp_path / "elsewhere")
    licensee = _licensee(
        [
            _report("LICENSE", "BSD-3-Clause"),
            _report("COPYING", "BSD-3-Clause"),
            _report("LICENSE.outside", "MIT"),
            _report("COPYING.LIB", "BSD-3-Clause"),
            _report("README.md", "MIT"),
        ]
    )
    document = _build(_scancode([_file("COPYING"), _file("vec/README.md")]), licensee, source)
    assert _licensee_findings(document) == {"COPYING": ["BSD-3-Clause"], "vec/README.md": ["MIT"]}
    assert [f["path"] for f in document["files"]] == ["COPYING", "vec/README.md"]
    assert "'LICENSE.outside', a symbolic link to no file of the tree" in capsys.readouterr().err


def test_licensee_reports_a_file_of_the_licenses_directory_by_its_name(tmp_path: Path) -> None:
    _write(tmp_path, {"LICENSES/MIT.txt": MIT, "LICENSES/BSD-3-Clause.txt": BSD})
    licensee = _licensee([_report("BSD-3-Clause.txt", "BSD-3-Clause"), _report("MIT.txt", "MIT")])
    scancode = _scancode([_file("LICENSES/MIT.txt"), _file("LICENSES/BSD-3-Clause.txt")])
    document = _build(scancode, licensee, tmp_path)
    assert _licensee_findings(document) == {"LICENSES/BSD-3-Clause.txt": ["BSD-3-Clause"], "LICENSES/MIT.txt": ["MIT"]}


def test_a_name_in_the_root_and_the_licenses_directory_is_told_apart_by_content(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _write(tmp_path, {"MIT.txt": MIT, "LICENSES/MIT.txt": BSD})
    scancode = _scancode([_file("MIT.txt"), _file("LICENSES/MIT.txt")])
    document = _build(scancode, _licensee([_report("MIT.txt", "BSD-3-Clause", BSD)]), tmp_path)
    assert _licensee_findings(document) == {"LICENSES/MIT.txt": ["BSD-3-Clause"]}
    document = _build(scancode, _licensee([_report("MIT.txt", "MIT", b"other text\n")]), tmp_path)
    assert _licensee_findings(document) == {}
    assert "may be either 'MIT.txt' or 'LICENSES/MIT.txt'" in capsys.readouterr().err


def test_a_name_of_two_identical_files_is_recorded_for_both_only_when_licensee_reports_both(tmp_path: Path) -> None:
    _write(tmp_path, {"MIT.txt": MIT, "LICENSES/MIT.txt": MIT})
    scancode = _scancode([_file("MIT.txt"), _file("LICENSES/MIT.txt")])
    both = _licensee([_report("MIT.txt", "MIT", MIT), _report("MIT.txt", "MIT", MIT)])
    assert _licensee_findings(_build(scancode, both, tmp_path)) == {"LICENSES/MIT.txt": ["MIT"], "MIT.txt": ["MIT"]}
    one = _licensee([_report("MIT.txt", "MIT", MIT)])
    assert _licensee_findings(_build(scancode, one, tmp_path)) == {}


def test_a_licensee_report_of_a_file_that_scancode_did_not_scan_fails_the_scan(tmp_path: Path) -> None:
    _write(tmp_path, {"LICENSE": MIT})
    with pytest.raises(scan.ScanError, match="ScanCode did not scan: 'LICENSE'"):
        _build(_scancode([]), _licensee([_report("LICENSE", "MIT")]), tmp_path)
    with pytest.raises(scan.ScanError, match="not in the tree: 'COPYING'"):
        _build(_scancode([_file("LICENSE")]), _licensee([_report("COPYING", "MIT")]), tmp_path)


def test_an_expression_outside_published_names_fails_the_scan() -> None:
    detection = {"license_expression_spdx": "LicenseRef-acme-1", "matches": [_match("LicenseRef-acme-1", 1, 1)]}
    with pytest.raises(scan.ScanError, match="outside SPDX"):
        _build(_scancode([_file("LICENSE", [detection])]))


def test_licensee_absent_from_path_does_not_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    assert scan.run_licensee(tmp_path) is None
