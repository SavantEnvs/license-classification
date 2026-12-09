import hashlib
from collections.abc import Mapping, Sequence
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


def _build(scancode: scan.ToolOutput, licensee: scan.ToolOutput | None = None) -> dict[str, Any]:
    result = scan.build_evidence(SNAPSHOT, scancode, licensee, (), CONTENTS.__getitem__)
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


def test_scancode_file_errors_are_recorded_on_the_file() -> None:
    mit = {"license_expression_spdx": "MIT", "matches": [_match("MIT", 1, 2)]}
    document = _build(
        _scancode([_file("LICENSE", [mit]), _file("src/main.c", scan_errors=["ERROR: for scanner: licenses:\ntimeout\n"])])
    )
    files = {f["path"]: f for f in document["files"]}
    assert files["src/main.c"]["errors"] == [
        {"tool": {"name": scan.SCANCODE, "version": "33.0.0"}, "message": "ERROR: for scanner: licenses:\ntimeout"}
    ]
    assert "errors" not in files["LICENSE"]
    assert [d["expression"] for d in _detections(document, "LICENSE")] == ["MIT"]


def test_an_expression_outside_published_names_fails_the_scan() -> None:
    detection = {"license_expression_spdx": "LicenseRef-acme-1", "matches": [_match("LicenseRef-acme-1", 1, 1)]}
    with pytest.raises(scan.ScanError, match="outside SPDX"):
        _build(_scancode([_file("LICENSE", [detection])]))


def test_licensee_absent_from_path_does_not_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Any) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    assert scan.run_licensee(tmp_path) is None
