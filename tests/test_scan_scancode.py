import hashlib
import importlib.util
import shutil
from pathlib import Path

import pytest

from license_classification import canonical, cli, determine, evidence, spdx

pytestmark = [
    pytest.mark.scancode,
    pytest.mark.skipif(importlib.util.find_spec("scancode") is None, reason="needs the 'scan' extra"),
]

FIXTURE = Path(__file__).parent / "fixtures" / "tiny-project"
EXAMPLE_ROLES = Path(__file__).parent.parent / "examples" / "roles" / "conventional.json"
COMMIT = "0123456789abcdef0123456789abcdef01234567"


def _scan(source: Path, output: Path, *options: str) -> evidence.Evidence:
    argv = ["scan", str(source), "--commit", COMMIT, "--repository", "https://example.org/tiny", "-o", str(output)]
    assert cli.main([*argv, "--processes", "1", *options]) == cli.EXIT_OK
    return evidence.read(output)


def _scancode_findings(document: evidence.Evidence) -> dict[str, list[str]]:
    return {
        f.path: [d.expression if isinstance(d, evidence.LicenseDetection) else "unknown" for d in f.detections]
        for f in document.findings
        if f.tool.name == "scancode-toolkit"
    }


def _plain(tmp_path: Path) -> Path:
    """Return a copy of the fixture outside the repository's working tree, which scan takes as a plain directory."""
    return Path(shutil.copytree(FIXTURE, tmp_path / "tiny-project"))


def test_scan_reads_only_the_declaring_files_and_writes_deterministic_evidence(tmp_path: Path) -> None:
    outputs = [tmp_path / "first.json", tmp_path / "second.json"]
    source = _plain(tmp_path)
    for output in outputs:
        _scan(source, output)
    assert outputs[0].read_bytes() == outputs[1].read_bytes()
    assert canonical.is_canonical(outputs[0].read_bytes())
    document = evidence.read(outputs[0])
    assert not document.deep and document.roles_file is None
    declarations = {f.path: f.declaration.to_json() if f.declaration else None for f in document.files}
    assert declarations == {
        "LICENSE": {"by": "license_files", "pattern": "licen[cs]e"},
        "README.md": {"by": "declaring_files", "pattern": "/readme[-_.]?*"},
    }
    assert _scancode_findings(document) == {"LICENSE": ["MIT"]}
    [scancode] = [t for t in document.tools if t.name == "scancode-toolkit"]
    assert scancode.declared_expression == "MIT"
    assert ("licensee" in {t.name for t in document.tools}) == (shutil.which("licensee") is not None)


def test_a_deep_scan_adds_the_discovered_files_with_their_roles(tmp_path: Path) -> None:
    source = _plain(tmp_path)
    document = _scan(source, tmp_path / "deep.json", "--deep", f"--roles={EXAMPLE_ROLES}")
    assert document.deep and document.roles_file is not None
    assert document.roles_file.content == canonical.loads(EXAMPLE_ROLES.read_bytes())
    roles = {f.path: f.role for f in document.files}
    assert roles == {
        "LICENSE": "project",
        "README.md": "project",
        "extras/weird/LICENSE": "unclear",
        "lib/zstd/LICENSE": "vendored",
        "src/main.c": "project",
        "src/minizip/LICENSE": "unclear",
        "src/odd.c": "project",
        "tests/helper.c": "test",
        "vendor/bsdlib/LICENSE": "vendored",
    }
    assert {f.path for f in document.files if f.declaration is not None} == {"LICENSE", "README.md"}
    scancode = _scancode_findings(document)
    assert scancode["LICENSE"] == ["MIT"]
    assert scancode["vendor/bsdlib/LICENSE"] == ["BSD-3-Clause"]
    assert scancode["tests/helper.c"] == ["GPL-2.0-or-later"]
    assert scancode["src/minizip/LICENSE"] == ["Zlib"]
    assert scancode["src/odd.c"] == ["unknown"]
    labels = {
        f.path: [[m.labels for m in d.matches] for d in f.detections]
        for f in document.findings
        if f.tool.name == "scancode-toolkit"
    }
    assert labels["src/main.c"] == [[("tag",)]]
    assert labels["tests/helper.c"] == [[("notice",)]]
    assert labels["src/minizip/LICENSE"] == [[("text",)]]
    weird = [f for f in document.findings if f.path == "extras/weird/LICENSE"][0].detections
    digest = hashlib.sha256((FIXTURE / "extras/weird/LICENSE").read_bytes()).hexdigest()
    assert weird == (evidence.UnknownDetection(digest, {}),)
    shallow = _scan(source, tmp_path / "shallow.json")
    declared = {"LICENSE", "README.md"}
    assert [f for f in document.findings if f.path in declared] == list(shallow.findings)


def test_scan_follows_references_and_reads_reuse_licenses_and_manifests(tmp_path: Path) -> None:
    source = tmp_path / "chain"
    (source / "LICENSES").mkdir(parents=True)
    (source / "src").mkdir()
    (source / "LICENSES" / "MIT.txt").write_bytes((FIXTURE / "LICENSE").read_bytes())
    (source / "LICENSES" / "BSD-3-Clause.txt").write_bytes((FIXTURE / "vendor/bsdlib/LICENSE").read_bytes())
    (source / "README.md").write_text("# chain\n\nLicensed under the Simplified BSD License [see bsd.txt]\n")
    (source / "bsd.txt").write_text("For conditions of distribution and use, see copyright notice in png.h\n")
    (source / "png.h").write_text("/* png.h\n * SPDX-License-Identifier: Zlib\n */\nint png;\n")
    (source / "package.json").write_text('{"name": "chain", "version": "1.0.0", "license": "MIT"}\n')
    (source / "src" / "helper.c").write_bytes((FIXTURE / "tests/helper.c").read_bytes())
    (source / "LICENSE").symlink_to("LICENSES/MIT.txt")
    document = _scan(source, tmp_path / "evidence.json")
    declarations = {f.path: f.declaration.to_json() if f.declaration else None for f in document.files}
    assert declarations == {
        "LICENSES/BSD-3-Clause.txt": {"by": "license_files", "pattern": "licenses/"},
        "LICENSES/MIT.txt": {"by": "license_files", "pattern": "licenses/"},
        "README.md": {"by": "declaring_files", "pattern": "/readme[-_.]?*"},
        "bsd.txt": {"by": "reference", "referenced_by": ["README.md"]},
        "package.json": {"by": "manifests", "pattern": "/package.json"},
        "png.h": {"by": "reference", "referenced_by": ["bsd.txt"]},
    }
    scancode = _scancode_findings(document)
    assert scancode["LICENSES/MIT.txt"] == ["MIT"]
    assert scancode["LICENSES/BSD-3-Clause.txt"] == ["BSD-3-Clause"]
    assert scancode["package.json"] == ["MIT"]
    assert scancode["png.h"] == ["Zlib"]
    [tool] = [t for t in document.tools if t.name == "scancode-toolkit"]
    assert tool.declared_expression == "MIT"


def test_readme_detections_count_match_by_match(tmp_path: Path) -> None:
    source = tmp_path / "readmes"
    source.mkdir()
    (source / "README.md").write_text(
        "# merged\n\nLicensed under the Apache License, Version 2.0 (the \"License\"); you may not use this file except in"
        " compliance with the License. You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0"
        "\n\nNon Commercial\n"
    )
    (source / "README.txt").write_text("tagged\n\nLicense: MIT\n")
    (source / "README.rst").write_text("choice\n\nThis project is dual licensed under MIT OR GPL-2.0.\n")
    (source / "README").write_text("mention\n\nSee the GPL for details.\n")
    document = _scan(source, tmp_path / "evidence.json")
    rules = {
        f.path: [[(m.rule, m.labels) for m in d.matches] for d in f.detections]
        for f in document.findings
        if f.tool.name == "scancode-toolkit"
    }
    assert ("proprietary-license_544.RULE", ("reference",)) in rules["README.md"][0]
    assert [labels for detection in rules["README"] for _, labels in detection] == [("reference",)]
    contents = determine.file_contents(document)
    assert [spdx.render(n) for n in contents["README.md"].licenses] == ["Apache-2.0"]
    assert [spdx.render(n) for n in contents["README.txt"].licenses] == ["MIT"]
    assert [spdx.render(n) for n in contents["README.rst"].licenses] == ["GPL-1.0-or-later OR MIT"]
    assert contents["README"].licenses == ()


def _pdf_without_pages() -> bytes:
    """Return a well-formed PDF with no pages, on which ScanCode's text extraction fails."""
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [] /Count 0 >>"]
    data = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = []
    for number, body in enumerate(objects, 1):
        offsets.append(len(data))
        data += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    xref = len(data)
    data += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    data += b"".join(b"%010d 00000 n \n" % offset for offset in offsets)
    data += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, xref)
    return bytes(data)


def test_scan_records_a_declaring_file_scancode_fails_on_and_leaves_out_links(tmp_path: Path) -> None:
    source = tmp_path / "tree"
    (source / "LICENSES").mkdir(parents=True)
    (source / "COPYING").write_bytes((FIXTURE / "LICENSE").read_bytes())
    (source / "LICENSE").symlink_to("COPYING")
    (source / "LICENSES" / "BSD-3-Clause.txt").write_bytes((FIXTURE / "vendor/bsdlib/LICENSE").read_bytes())
    (source / "LICENSE.pdf").write_bytes(_pdf_without_pages())
    output = tmp_path / "evidence.json"
    status = cli.main(
        ["scan", str(source), "--commit", COMMIT, "--repository", "https://example.org/t", "-o", str(output),
         "--processes", "1"]
    )
    assert status == cli.EXIT_OK
    document = evidence.read(output)
    files = {f.path: f for f in document.files}
    assert set(files) == {"COPYING", "LICENSES/BSD-3-Clause.txt", "LICENSE.pdf"}
    [error] = files["LICENSE.pdf"].errors
    assert error.tool.name == "scancode-toolkit"
    assert error.message.endswith("TypeError: 'NoneType' object is not iterable")
    assert "Traceback" not in error.message
    findings = {(f.path, f.tool.name) for f in document.findings}
    assert ("LICENSE.pdf", "scancode-toolkit") not in findings
    if shutil.which("licensee") is not None:
        assert ("COPYING", "licensee") in findings
        assert ("LICENSES/BSD-3-Clause.txt", "licensee") in findings
    assert all(path != "LICENSE" for path, _ in findings)


def test_a_scan_records_the_license_of_manifests_whose_rules_scancode_does_not_describe(tmp_path: Path) -> None:
    tree = Path(__file__).parent / "fixtures" / "scancode-output" / "unassembled-manifests-tree"
    source = Path(shutil.copytree(tree, tmp_path / "manifests"))
    document = _scan(source, tmp_path / "evidence.json")
    assert _scancode_findings(document) == {
        "Cargo.toml": ["EUPL-1.2"],
        "package.json": ["MIT"],
        "pyproject.toml": ["Apache-2.0"],
        "setup.py": ["Apache-2.0"],
    }
