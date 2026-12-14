import hashlib
import json
import os
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

import pytest

import license_classification
from license_classification import evidence, licensefiles, scan, schema

REFERENCE = scan.ScanConfigs.load({})
REFERENCE_CORE = licensefiles.CoreConfig.from_json(REFERENCE.core)
SNAPSHOT = evidence.Snapshot("https://example.org/tiny", "0" * 40, "1" * 40)
SCANCODE_OUTPUT = Path(__file__).parent / "fixtures" / "scancode-output"
UNKNOWN_REF = "LicenseRef-scancode-unknown-license-reference"
FLAGS = {
    "mit.LICENSE": "is_license_text",
    "apache-2.0_7.RULE": "is_license_notice",
    "apache-2.0_ref.RULE": "is_license_reference",
    "gpl-3.0_ref.RULE": "is_license_reference",
    "proprietary_ref.RULE": "is_license_reference",
    "spdx-license-identifier-mit": "is_license_tag",
    "license-intro_2.RULE": "is_license_intro",
    "unknown-license-reference_9.RULE": "is_license_reference",
}


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _match(
    expression: str, start: int | None, end: int | None, rule: str = "mit.LICENSE", from_file: str | None = None
) -> dict[str, Any]:
    match: dict[str, Any] = {
        "license_expression_spdx": expression,
        "rule_identifier": rule,
        "score": 99.5,
        "matched_length": 4,
        "match_coverage": 100.0,
        "rule_relevance": 100,
        "from_file": from_file,
    }
    if start is not None:
        match |= {"start_line": start, "end_line": end}
    return match


def _detection(expression: str, *matches: dict[str, Any]) -> dict[str, Any]:
    return {"license_expression_spdx": expression, "matches": list(matches)}


def _entry(path: str, *detections: dict[str, Any], **extra: Any) -> dict[str, Any]:
    return {"path": f"tiny/{path}", "type": "file", "license_detections": list(detections), "scan_errors": [], **extra}


def _output(*entries: dict[str, Any]) -> dict[str, Any]:
    return {
        "license_references": [
            {"key": "mit", "spdx_license_key": "MIT", "is_unknown": False},
            {"key": "unknown-license-reference", "spdx_license_key": UNKNOWN_REF, "is_unknown": True},
        ],
        "license_rule_references": [
            {"identifier": rule, flag: True, "referenced_filenames": ["COPYING"] if "unknown" in rule else []}
            for rule, flag in FLAGS.items()
        ]
        + [{"identifier": f"spdx-license-identifier-mit-{'a' * 40}", "is_synthetic": True, "is_license_tag": True}],
        "summary": {"declared_license_expression": "mit"},
        "files": [{"path": "tiny", "type": "directory"}, *entries],
    }


def _tree(root: Path, contents: Mapping[str, str | bytes]) -> scan.SourceTree:
    for path, data in contents.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes(data.encode("utf-8") if isinstance(data, str) else data)
    return scan.SourceTree(root)


def _files(*rows: tuple[str, evidence.Kind]) -> dict[str, scan.Declaring]:
    return {path: scan.Declaring(kind, None if kind == "reference" else "x") for path, kind in rows}


def _answers(
    output: Mapping[str, Any], files: Mapping[str, scan.Declaring], source: scan.SourceTree
) -> scan.ScanCodeAnswers:
    return scan.scancode_answers(output, files, source, licensefiles.LicenseFiles(REFERENCE_CORE), REFERENCE.scancode)


def _verdicts(answers: scan.ScanCodeAnswers, path: str) -> list[tuple[str, str | None]]:
    return [(d.verdict, d.rule_of_evidence) for d in answers.findings[path]]


class FakeScanner:
    """A scanner whose files refer to the files a map gives, recording which files it scanned in which batch."""

    def __init__(self, references: Mapping[str, Sequence[str]]) -> None:
        self.references = references
        self.batches: list[list[str]] = []
        self.manifests: set[str] = set()

    def scan(self, paths: Sequence[str]) -> None:
        self.batches.append(list(paths))

    def referenced(self, path: str, manifest: bool) -> list[str]:
        if manifest:
            self.manifests.add(path)
        return list(self.references.get(path, ()))


def _declaring(
    regular: Sequence[str], references: Mapping[str, Sequence[str]]
) -> tuple[dict[str, tuple[str, str | None, tuple[str, ...]]], FakeScanner]:
    scanner = FakeScanner(references)
    declaring = licensefiles.DeclaringFiles(REFERENCE_CORE)
    rows = scan.row_files(sorted(regular), declaring)
    found = scan.declaring_files(scanner, rows, sorted(regular), declaring)
    return {p: (d.kind, d.pattern, d.referenced_by) for p, d in found.items()}, scanner


def test_references_are_followed_until_no_new_file_is_found() -> None:
    regular = ["README.md", "LICENSE", "bsd.txt", "png.h", "src/main.c", "docs/COPYING"]
    references = {"README.md": ["bsd.txt", "LICENSE"], "bsd.txt": ["png.h", "docs/COPYING"], "png.h": ["README.md"]}
    found, scanner = _declaring(regular, references)
    assert found == {
        "LICENSE": ("license", "licen[cs]e", ()),
        "README.md": ("readme", "/readme[-_.]?*", ()),
        "bsd.txt": ("reference", None, ("README.md",)),
        "docs/COPYING": ("license", "copying", ("bsd.txt",)),
        "png.h": ("reference", None, ("bsd.txt",)),
    }
    assert scanner.batches == [["LICENSE", "README.md"], ["bsd.txt"], ["png.h", "docs/COPYING"]]


def test_a_reference_reaches_only_a_regular_file_that_is_not_excluded_nor_the_file_itself() -> None:
    regular = ["README.md", "LICENSE-THIRD-PARTY", "notes.txt"]
    references = {"README.md": ["README.md", "LICENSE-THIRD-PARTY", "COPYING", "notes.txt"]}
    found, _ = _declaring(regular, references)
    assert found == {
        "README.md": ("readme", "/readme[-_.]?*", ()),
        "notes.txt": ("reference", None, ("README.md",)),
    }


def test_references_of_a_manifest_are_those_of_its_license_field() -> None:
    _, scanner = _declaring(["README.md", "package.json"], {})
    assert scanner.manifests == {"package.json"}


def test_every_referring_file_is_recorded_in_code_point_order() -> None:
    regular = ["README.md", "LICENSE", "a.txt", "gpl.txt"]
    references = {"README.md": ["gpl.txt"], "LICENSE": ["gpl.txt", "a.txt"], "a.txt": ["gpl.txt"]}
    found, _ = _declaring(regular, references)
    assert found["gpl.txt"] == ("reference", None, ("LICENSE", "README.md", "a.txt"))


def test_scancodes_answers_record_matches_verbatim_with_their_digests(tmp_path: Path) -> None:
    text = "# tiny\r\nLicensed under the MIT License.\r\nSee LICENSE.\n"
    source = _tree(tmp_path, {"README.md": text, "LICENSE": "MIT License\n"})
    notice = _match("MIT", 2, 3, rule="spdx-license-identifier-mit-" + "b" * 40)
    output = _output(_entry("README.md", _detection("MIT", notice)), _entry("LICENSE"))
    answers = _answers(output, _files(("README.md", "readme"), ("LICENSE", "license")), source)
    [detection] = answers.findings["README.md"]
    lines = "Licensed under the MIT License.\nSee LICENSE.\n"
    raw: dict[str, Any] = {
        "rule_identifier": "spdx-license-identifier-mit-" + "b" * 40,
        "score": "99.5",
        "matched_length": 4,
        "match_coverage": "100.0",
        "rule_relevance": 100,
        "is_license_text": False,
        "is_license_notice": False,
        "is_license_reference": False,
        "is_license_tag": True,
        "is_license_intro": False,
        "is_license_clue": False,
        "referenced_filenames": [],
    }
    match = evidence.Match("MIT", "README.md", _sha(lines), raw, 2, 3)
    assert detection == evidence.Detection("MIT", _sha(lines), "admitted", "S3", (match,))
    assert answers.findings["LICENSE"] == ()
    assert answers.unknown == () and answers.declared_expression == "MIT"


def test_a_match_whose_rule_scancode_does_not_describe_has_no_flags_and_no_names(tmp_path: Path) -> None:
    source = _tree(tmp_path, {"README": "MIT\n"})
    output = _output(_entry("README", _detection("MIT", _match("MIT", 1, 1, rule="mit_99.RULE"))))
    answers = _answers(output, _files(("README", "readme")), source)
    [detection] = answers.findings["README"]
    assert {k: v for k, v in detection.matches[0].raw.items() if k.startswith("is_") and v} == {}
    assert detection.matches[0].raw["referenced_filenames"] == []
    assert (detection.verdict, detection.rule_of_evidence) == ("excluded", "S4")


def test_a_match_in_a_license_file_has_the_digest_of_the_whole_file(tmp_path: Path) -> None:
    text = "Preamble\nMIT License\nPermission is granted\n"
    source = _tree(tmp_path, {"COPYING": text})
    output = _output(_entry("COPYING", _detection("MIT", _match("MIT", 2, 3))))
    [detection] = _answers(output, _files(("COPYING", "license")), source).findings["COPYING"]
    assert detection.text_sha256 == detection.matches[0].text_sha256 == _sha(text)


def test_a_license_file_referred_to_from_below_the_root_is_judged_as_a_license_file(tmp_path: Path) -> None:
    source = _tree(tmp_path, {"docs/LICENSE": "a\nb\n"})
    output = _output(_entry("docs/LICENSE", _detection("MIT", _match("MIT", 2, 2, rule="apache-2.0_ref.RULE"))))
    [detection] = _answers(output, _files(("docs/LICENSE", "license")), source).findings["docs/LICENSE"]
    assert (detection.text_sha256, detection.rule_of_evidence) == (_sha("a\nb\n"), "S2")


def test_copied_matches_keep_their_file_and_scancodes_expression(tmp_path: Path) -> None:
    source = _tree(tmp_path, {"README.md": "See COPYING.\n", "COPYING": "Apache\nLicense\n"})
    see = _match(UNKNOWN_REF, 1, 1, rule="unknown-license-reference_9.RULE", from_file="tiny/README.md")
    copied = _match("Apache-2.0", 1, 2, rule="apache-2.0_7.RULE", from_file="tiny/COPYING")
    output = _output(_entry("README.md", _detection("Apache-2.0", see, copied)), _entry("COPYING"))
    answers = _answers(output, _files(("README.md", "readme"), ("COPYING", "license")), source)
    [detection] = answers.findings["README.md"]
    assert detection.expression == "Apache-2.0"
    assert [(m.from_file, m.text_sha256) for m in detection.matches] == [
        ("README.md", _sha("See COPYING.\n")),
        ("COPYING", _sha("Apache\nLicense\n")),
    ]
    assert detection.matches[0].raw["referenced_filenames"] == ["COPYING"]
    assert (detection.verdict, detection.rule_of_evidence) == ("excluded", "S4")
    assert detection.text_sha256 == _sha("See COPYING.\n")
    assert answers.unknown == (UNKNOWN_REF,)


def test_a_detection_without_an_own_match_is_excluded_with_the_digest_of_its_matches(tmp_path: Path) -> None:
    source = _tree(tmp_path, {"package.json": '{"name": "x"}\n', "COPYING": "Apache\n", "NOTES": "MIT\n"})
    copied = _match("Apache-2.0", 1, 1, rule="apache-2.0_7.RULE", from_file="tiny/COPYING")
    other = _match("MIT", 1, 1, rule="apache-2.0_7.RULE", from_file="tiny/NOTES")
    package = {"extracted_license_statement": None, "license_detections": [_detection("Apache-2.0", copied, other)]}
    output = _output(_entry("package.json", package_data=[package]), _entry("COPYING"), _entry("NOTES"))
    files = _files(("package.json", "manifest"), ("COPYING", "license"), ("NOTES", "reference"))
    [detection] = _answers(output, files, source).findings["package.json"]
    assert (detection.verdict, detection.rule_of_evidence) == ("excluded", "S1")
    assert [m.start_line for m in detection.matches] == [1, 1]
    assert detection.text_sha256 == evidence.dig([_sha("Apache\n"), _sha("MIT\n")])


def test_a_manifest_records_its_license_field_without_lines_and_with_the_digest_of_the_field(tmp_path: Path) -> None:
    source = _tree(tmp_path, {"package.json": '{\n  "license": "MIT"\n}\n'})
    field = _match("MIT", 1, 1, rule="spdx-license-identifier-mit", from_file="tiny/package.json")
    package = {"extracted_license_statement": "MIT", "license_detections": [_detection("MIT", field)]}
    text_detection = _detection("GPL-3.0-only", _match("GPL-3.0-only", 2, 2, rule="gpl-3.0_ref.RULE"))
    output = _output(_entry("package.json", text_detection, package_data=[package]))
    [detection] = _answers(output, _files(("package.json", "manifest")), source).findings["package.json"]
    assert detection.expression == "MIT"
    assert (detection.matches[0].start_line, detection.matches[0].end_line) == (None, None)
    assert detection.text_sha256 == detection.matches[0].text_sha256 == _sha("MIT")
    assert (detection.verdict, detection.rule_of_evidence) == ("admitted", "S2")


def test_a_manifest_without_a_license_field_records_none_of_its_text_detections(tmp_path: Path) -> None:
    source = _tree(tmp_path, {"setup.py": "# Licensed under the Apache License 2.0\nsetup()\n", "LICENSE": "MIT\n"})
    text_detection = _detection("Apache-2.0", _match("Apache-2.0", 1, 1, rule="apache-2.0_7.RULE"))
    sibling = _detection("MIT", _match("MIT", 1, 1, from_file="tiny/LICENSE"))
    # ScanCode copies the manifest's text detections into a package whose license field is empty.
    package = {"extracted_license_statement": None, "license_detections": [text_detection, sibling]}
    output = _output(_entry("setup.py", text_detection, package_data=[package]), _entry("LICENSE"))
    answers = _answers(output, _files(("setup.py", "manifest"), ("LICENSE", "license")), source)
    [detection] = answers.findings["setup.py"]
    assert [m.from_file for m in detection.matches] == ["LICENSE"]
    assert (detection.verdict, detection.rule_of_evidence) == ("excluded", "S1")


def test_a_copied_match_of_a_license_field_has_no_lines_and_the_digest_of_the_field(tmp_path: Path) -> None:
    source = _tree(
        tmp_path,
        {"package.json": '{\n  "license": "MIT"\n}\n', "README.md": "# x\n\nSame license as the x package.\n"},
    )
    field = _match("MIT", 1, 1, rule="spdx-license-identifier-mit", from_file="tiny/package.json")
    package = {"extracted_license_statement": "MIT", "license_detections": [_detection("MIT", field)]}
    readme = _detection("MIT", _match(UNKNOWN_REF, 3, 3, rule="unknown-license-reference_9.RULE"), dict(field))
    output = _output(_entry("package.json", package_data=[package]), _entry("README.md", readme))
    answers = _answers(output, _files(("package.json", "manifest"), ("README.md", "readme")), source)
    [[own], [_, copy]] = [answers.findings[p][0].matches for p in ("package.json", "README.md")]
    assert (copy.start_line, copy.end_line) == (None, None)
    assert copy.text_sha256 == own.text_sha256 == _sha("MIT")


@pytest.mark.parametrize(
    ("matches", "verdict"),
    [
        ([("Apache-2.0", "apache-2.0_7.RULE")], ("admitted", "S3")),
        ([("Apache-2.0", "apache-2.0_ref.RULE")], ("excluded", "S4")),
        ([("Apache-2.0", "apache-2.0_7.RULE"), ("Apache-2.0", "apache-2.0_ref.RULE")], ("admitted", "S6")),
        ([("Apache-2.0", "apache-2.0_7.RULE"), (UNKNOWN_REF, "unknown-license-reference_9.RULE")], ("excluded", "S5")),
        (
            [("Apache-2.0", "apache-2.0_7.RULE"), ("LicenseRef-scancode-proprietary-license", "proprietary_ref.RULE")],
            ("contested", "S7"),
        ),
        ([("MIT WITH Classpath-exception-2.0", "mit.LICENSE"), ("MIT", "apache-2.0_ref.RULE")], ("contested", "S7")),
    ],
)
def test_the_reference_rules_judge_a_readme_detection_by_its_own_matches(
    tmp_path: Path, matches: list[tuple[str, str]], verdict: tuple[str, str]
) -> None:
    source = _tree(tmp_path, {"README.md": "\n".join(f"line {i}" for i in range(len(matches))) + "\n"})
    found = [_match(e, i + 1, i + 1, rule=r) for i, (e, r) in enumerate(matches)]
    output = _output(_entry("README.md", _detection(" AND ".join(e for e, _ in matches), *found)))
    answers = _answers(output, _files(("README.md", "readme")), source)
    assert _verdicts(answers, "README.md") == [verdict]


@pytest.mark.parametrize(
    ("expression", "verdict"),
    [("Apache-2.0", ("admitted", "S6")), (f"Apache-2.0 AND {UNKNOWN_REF}", ("excluded", "S5"))],
)
def test_an_unknown_match_excludes_a_readme_detection_only_when_its_expression_names_it(
    tmp_path: Path, expression: str, verdict: tuple[str, str]
) -> None:
    source = _tree(tmp_path, {"README.md": "Licensed as follows:\nApache-2.0\n"})
    intro = _match(UNKNOWN_REF, 1, 1, rule="license-intro_2.RULE")
    notice = _match("Apache-2.0", 2, 2, rule="apache-2.0_7.RULE")
    output = _output(_entry("README.md", _detection(expression, intro, notice)))
    answers = _answers(output, _files(("README.md", "readme")), source)
    assert _verdicts(answers, "README.md") == [verdict]


def test_an_unknown_part_does_not_exclude_a_license_file_or_a_manifest(tmp_path: Path) -> None:
    source = _tree(tmp_path, {"LICENSE": "Apache-2.0\nSee NOTICE.\n", "package.json": '{"license": "see NOTICE"}\n'})
    notice = _match("Apache-2.0", 1, 1, rule="apache-2.0_7.RULE")
    see = _match(UNKNOWN_REF, 2, 2, rule="unknown-license-reference_9.RULE")
    field = _match(UNKNOWN_REF, 1, 1, rule="unknown-license-reference_9.RULE", from_file="tiny/package.json")
    package = {"extracted_license_statement": "see NOTICE", "license_detections": [_detection(UNKNOWN_REF, field)]}
    output = _output(
        _entry("LICENSE", _detection(f"Apache-2.0 AND {UNKNOWN_REF}", notice, see)),
        _entry("package.json", package_data=[package]),
    )
    answers = _answers(output, _files(("LICENSE", "license"), ("package.json", "manifest")), source)
    assert _verdicts(answers, "LICENSE") == _verdicts(answers, "package.json") == [("admitted", "S2")]


def test_no_applying_rule_makes_a_detection_contested_without_a_rule(tmp_path: Path) -> None:
    source = _tree(tmp_path, {"README.md": "MIT\n"})
    output = _output(_entry("README.md", _detection("MIT", _match("MIT", 1, 1))))
    rules = [{"id": "X", "kinds": ["license"], "verdict": "admitted", "reason": "r"}]
    config = {**REFERENCE.scancode, "rules_of_evidence": rules}
    license_files = licensefiles.LicenseFiles(REFERENCE_CORE)
    answers = scan.scancode_answers(output, _files(("README.md", "readme")), source, license_files, config)
    assert _verdicts(answers, "README.md") == [("contested", None)]


def test_the_declaring_flags_come_from_scancodes_config(tmp_path: Path) -> None:
    source = _tree(tmp_path, {"README.md": "MIT\n"})
    output = _output(_entry("README.md", _detection("MIT", _match("MIT", 1, 1, rule="apache-2.0_ref.RULE"))))
    config = {**REFERENCE.scancode, "declaring_flags": ["is_license_reference"]}
    license_files = licensefiles.LicenseFiles(REFERENCE_CORE)
    answers = scan.scancode_answers(output, _files(("README.md", "readme")), source, license_files, config)
    assert _verdicts(answers, "README.md") == [("admitted", "S3")]


def test_an_unknown_reference_without_its_file_stays_in_the_evidence(tmp_path: Path) -> None:
    source = _tree(tmp_path, {"LICENSE": "See COPYING.\n"})
    see = _match(UNKNOWN_REF, 1, 1, rule="unknown-license-reference_9.RULE")
    answers = _answers(_output(_entry("LICENSE", _detection(UNKNOWN_REF, see))), _files(("LICENSE", "license")), source)
    assert [d.expression for d in answers.findings["LICENSE"]] == [UNKNOWN_REF]
    assert answers.unknown == (UNKNOWN_REF,)


@pytest.mark.parametrize("name", ["LicenseRef-Liferay-DXP-EULA-2.0.0-2023-06", "GPL-3.0", "LicenseRef-scancode-x"])
def test_identifiers_are_recorded_as_scancode_writes_them(tmp_path: Path, name: str) -> None:
    source = _tree(tmp_path, {"LICENSE": "x\n"})
    output = _output(_entry("LICENSE", _detection(name, _match(name, 1, 1))))
    [detection] = _answers(output, _files(("LICENSE", "license")), source).findings["LICENSE"]
    assert detection.expression == detection.matches[0].expression == name


@pytest.mark.parametrize("expression", ["MIT AND", "LicenseRef-sha256-abc", "MIT OR licenseref-SHA256-x"])
def test_a_malformed_or_reserved_expression_fails_the_scan(tmp_path: Path, expression: str) -> None:
    source = _tree(tmp_path, {"LICENSE": "x\n"})
    output = _output(_entry("LICENSE", _detection(expression, _match("MIT", 1, 1))))
    with pytest.raises(scan.ScanError):
        _answers(output, _files(("LICENSE", "license")), source)


def test_a_file_error_is_recorded_on_one_line_without_a_finding(tmp_path: Path) -> None:
    source = _tree(tmp_path, {"LICENSE.pdf": b"%PDF"})
    message = "ERROR: for scanner: licenses:\nTraceback (most recent call last):\n  File x\nTypeError: bad\n"
    output = _output({**_entry("LICENSE.pdf"), "scan_errors": [message]})
    answers = _answers(output, _files(("LICENSE.pdf", "license")), source)
    assert answers.findings == {}
    assert answers.errors == {"LICENSE.pdf": ("ERROR: for scanner: licenses: TypeError: bad",)}


def test_a_declaring_file_that_scancode_did_not_scan_fails_the_scan(tmp_path: Path) -> None:
    source = _tree(tmp_path, {"LICENSE": "x\n"})
    with pytest.raises(scan.ScanError, match="did not scan"):
        _answers(_output(), _files(("LICENSE", "license")), source)


def test_text_digests_make_line_ends_line_feeds_and_read_latin_1() -> None:
    assert scan.text_of(b"a\r\nb\rc\n") == "a\nb\nc\n"
    assert scan.text_of(b"caf\xe9\n") == "café\n"
    assert scan.lines_digest("a\nb\nc", 2, 3) == _sha("b\nc")
    assert scan.lines_digest("a\x0cb\nc\n", 1, 1) == _sha("a\x0cb\n")
    assert scan.lines_digest("a\n", 1, 9) == _sha("a\n")


def _fixture_evidence(name: str, files: Mapping[str, scan.Declaring]) -> dict[str, Any]:
    """Return the evidence built from a ScanCode Toolkit 33.0.0 output recorded over a fixture tree."""
    output: dict[str, Any] = json.loads((SCANCODE_OUTPUT / f"{name}.json").read_bytes())
    source = scan.SourceTree(SCANCODE_OUTPUT / f"{name}-tree")
    result = scan.build_evidence(SNAPSHOT, files, source, REFERENCE, ("33.0.0", output), None)
    scan.check(result)
    return result.to_json()


def _summary(document: Mapping[str, Any]) -> dict[str, list[tuple[str, str, str | None]]]:
    return {
        f["path"]: [(d["expression"], d["verdict"], d.get("rule_of_evidence")) for d in f["detections"]]
        for f in document["findings"]
    }


def test_a_license_that_points_to_another_is_admitted_with_the_license_scancode_resolved() -> None:
    files = {"LICENSE": scan.Declaring("license", "licen[cs]e"), "COPYING": scan.Declaring("license", "copying")}
    document = _fixture_evidence("see-copying", files)
    assert _summary(document) == {
        "COPYING": [("Apache-2.0", "admitted", "S2")],
        "LICENSE": [("Apache-2.0", "admitted", "S2")],
    }
    [scancode] = document["providers"]
    assert scancode["unknown"] == [UNKNOWN_REF] and scancode["declared_expression"] == "Apache-2.0"


def test_a_readme_that_only_points_to_license_files_is_excluded() -> None:
    files = {
        "COPYING": scan.Declaring("license", "copying"),
        "LICENSE": scan.Declaring("license", "licen[cs]e"),
        "README.md": scan.Declaring("readme", "/readme[-_.]?*"),
    }
    document = _fixture_evidence("two-references", files)
    assert _summary(document)["README.md"] == [("Apache-2.0 AND MIT", "excluded", "S4")]
    [readme] = [f for f in document["findings"] if f["path"] == "README.md"]
    assert [m["from_file"] for m in readme["detections"][0]["matches"]] == ["README.md", "COPYING", "LICENSE", "LICENSE"]


def test_manifests_record_only_their_license_field() -> None:
    names = {"Cargo.toml": "/cargo.toml", "package.json": "/package.json", "pyproject.toml": "/pyproject.toml"}
    files = {p: scan.Declaring("manifest", pattern) for p, pattern in {**names, "setup.py": "/setup.py"}.items()}
    document = _fixture_evidence("unassembled-manifests", files)
    assert _summary(document) == {
        "Cargo.toml": [("EUPL-1.2", "admitted", "S2")],
        "package.json": [("MIT", "admitted", "S2")],
        "pyproject.toml": [("Apache-2.0", "admitted", "S2")],
        "setup.py": [("Apache-2.0", "admitted", "S2")],
    }
    [setup] = [f for f in document["findings"] if f["path"] == "setup.py"]
    [match] = setup["detections"][0]["matches"]
    assert "start_line" not in match and match["text_sha256"] == _sha("license: Apache 2\n")


def _licensee_report(filename: str, license_name: str, content: str | None = None, **matcher: Any) -> dict[str, Any]:
    return {
        "filename": filename,
        "matched_license": license_name,
        "content": content,
        "matcher": matcher or {"name": "exact", "confidence": 100},
    }


def _licensee(
    tmp_path: Path, contents: Mapping[str, str], reports: Sequence[dict[str, Any]]
) -> dict[str, tuple[evidence.Detection, ...]]:
    source = _tree(tmp_path, contents)
    files = {p: scan.Declaring("license" if "LICENSE" in p else "readme", "x") for p in contents}
    return scan.licensee_answers({"matched_files": list(reports)}, files, source, REFERENCE.licensee)


def test_licensee_detections_are_judged_by_their_matcher(tmp_path: Path) -> None:
    answers = _licensee(
        tmp_path,
        {"LICENSE": "GPL\r\n", "README.md": "GPL v3\n"},
        [
            _licensee_report("LICENSE", "GPL-3.0", name="dice", confidence=98.25),
            _licensee_report("README.md", "GPL-3.0", name="reference"),
        ],
    )
    whole = _sha("GPL\n")
    match = evidence.Match("GPL-3.0", "LICENSE", whole, {"name": "dice", "confidence": "98.25"})
    assert answers["LICENSE"] == (evidence.Detection("GPL-3.0", whole, "admitted", "L1", (match,)),)
    assert [(d.verdict, d.rule_of_evidence) for d in answers["README.md"]] == [("excluded", "L2")]


@pytest.mark.parametrize("name", ["NOASSERTION", "none", "Other"])
def test_a_licensee_report_without_a_license_is_the_empty_answer(tmp_path: Path, name: str) -> None:
    answers = _licensee(tmp_path, {"LICENSE": "(c) me\n"}, [_licensee_report("LICENSE", name, name="copyright")])
    assert answers == {"LICENSE": ()}


def test_a_licensee_matcher_that_no_rule_names_is_contested(tmp_path: Path) -> None:
    answers = _licensee(tmp_path, {"LICENSE": "x\n"}, [_licensee_report("LICENSE", "MIT", name="new")])
    assert [(d.verdict, d.rule_of_evidence) for d in answers["LICENSE"]] == [("contested", None)]


def test_a_licensee_report_without_a_matcher_has_an_empty_description(tmp_path: Path) -> None:
    report = {**_licensee_report("LICENSE", "MIT"), "matcher": None}
    [detection] = _licensee(tmp_path, {"LICENSE": "x\n"}, [report])["LICENSE"]
    assert detection.matches[0].raw == {} and detection.verdict == "contested"


def test_licensee_reports_a_file_of_the_licenses_directory_by_its_name(tmp_path: Path) -> None:
    answers = _licensee(tmp_path, {"LICENSES/MIT.txt": "MIT\n"}, [_licensee_report("MIT.txt", "MIT")])
    assert list(answers) == ["LICENSES/MIT.txt"]


def test_a_name_at_the_root_and_in_the_licenses_directory_is_told_apart_by_content(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    contents = {"COPYING": "GPL\n", "LICENSES/COPYING": "MIT\n"}
    answers = _licensee(tmp_path / "a", contents, [_licensee_report("COPYING", "MIT", "MIT\n")])
    assert list(answers) == ["LICENSES/COPYING"]
    answers = _licensee(tmp_path / "b", contents, [_licensee_report("COPYING", "MIT", "other")])
    assert answers == {} and "may be either 'COPYING' or LICENSES/COPYING" in capsys.readouterr().err


def test_a_name_of_two_identical_files_is_recorded_for_both_only_when_licensee_reports_both(tmp_path: Path) -> None:
    contents = {"COPYING": "MIT\n", "LICENSES/COPYING": "MIT\n"}
    both = [_licensee_report("COPYING", "MIT", "MIT\n"), _licensee_report("COPYING", "MIT", "MIT\n")]
    assert sorted(_licensee(tmp_path / "a", contents, both)) == ["COPYING", "LICENSES/COPYING"]
    assert _licensee(tmp_path / "b", contents, both[:1]) == {}


@pytest.mark.parametrize(
    "report",
    [
        _licensee_report("NOTICE", "MIT"),
        _licensee_report("LICENSE", "MIT OR GPL-3.0"),
        _licensee_report("LICENSE", "LicenseRef-sha256-x"),
    ],
)
def test_a_licensee_report_that_the_evidence_cannot_record_fails_the_scan(tmp_path: Path, report: dict[str, Any]) -> None:
    with pytest.raises(scan.ScanError):
        _licensee(tmp_path, {"LICENSE": "x\n"}, [report])


def test_the_evidence_records_both_providers_with_their_configs(tmp_path: Path) -> None:
    source = _tree(tmp_path, {"LICENSE": "MIT License\n", "README.md": "# tiny\n"})
    files = {"LICENSE": scan.Declaring("license", "licen[cs]e"), "README.md": scan.Declaring("readme", "/readme[-_.]?*")}
    scancode = _output(_entry("LICENSE", _detection("MIT", _match("MIT", 1, 1))), _entry("README.md"))
    licensee = {"matched_files": [_licensee_report("LICENSE", "MIT", name="dice", confidence=95)]}
    result = scan.build_evidence(SNAPSHOT, files, source, REFERENCE, ("33.0.0", scancode), ("10.1.0", licensee))
    scan.check(result)
    document = result.to_json()
    assert [(p["name"], p["version"], p["config"]["sha256"]) for p in document["providers"]] == [
        ("licensee", "10.1.0", "31e2f1a510567a89e48f023c40e6c53095f200f2484f317522e92ff85c3c8875"),
        ("scancode-toolkit", "33.0.0", "691a43c6cff4cc752b3da75ee7d04ad0eda8bfbe754225d7e9b422cb946dbb90"),
    ]
    assert document["producer"]["name"] == "license-classification"
    assert document["producer"]["version"] == license_classification.__version__
    assert document["producer"]["config"]["sha256"] == "d26fe7fed97c736fd69b179caad3ce9080501aed2603c070c4df71b574a20257"
    assert document["files"][0] == {
        "kind": "license",
        "path": "LICENSE",
        "pattern": "licen[cs]e",
        "sha256": hashlib.sha256(b"MIT License\n").hexdigest(),
        "text_sha256": _sha("MIT License\n"),
    }
    assert [(f["path"], f["provider"]["name"]) for f in document["findings"]] == [
        ("LICENSE", "licensee"),
        ("LICENSE", "scancode-toolkit"),
        ("README.md", "scancode-toolkit"),
    ]
    assert schema.problems("license-evidence", document) == []


def test_scancode_gets_a_package_index_cache_unless_one_is_set(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    monkeypatch.delenv(scan.PACKAGE_INDEX_CACHE, raising=False)
    scan.set_package_index_cache()
    expected = tmp_path / "license-classification" / "scancode-package-index"
    assert Path(os.environ[scan.PACKAGE_INDEX_CACHE]) == expected
    monkeypatch.setenv(scan.PACKAGE_INDEX_CACHE, "/given")
    scan.set_package_index_cache()
    assert os.environ[scan.PACKAGE_INDEX_CACHE] == "/given"


def test_licensee_absent_from_path_does_not_run(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("PATH", str(tmp_path))
    assert scan.run_licensee(scan.SourceTree(tmp_path), {}, REFERENCE.licensee) is None


_MALFORMED: list[tuple[dict[str, Any], str]] = [
    ({"files": "x"}, "/files: 'x' is not of type 'array'"),
    ({"files": [{"path": "a", "type": "file", "license_detections": [{"matches": []}]}]}, "license_expression_spdx"),
]


@pytest.mark.parametrize(("output", "problem"), _MALFORMED)
def test_scancode_output_of_another_form_is_described(output: dict[str, Any], problem: str) -> None:
    assert any(problem in p for p in scan.output_problems(scan.SCANCODE_OUTPUT, output))


def test_licensee_output_of_another_form_is_described() -> None:
    problems = scan.output_problems(scan.LICENSEE_OUTPUT, {"matched_files": [{"filename": "LICENSE"}]})
    assert problems == ["/matched_files/0: 'matched_license' is a required property"]
