import hashlib
import importlib.util
import shutil
from pathlib import Path

import pytest

from license_classification import canonical, cli, evidence

pytestmark = [
    pytest.mark.scancode,
    pytest.mark.skipif(importlib.util.find_spec("scancode") is None, reason="needs the 'scan' extra"),
]

FIXTURE = Path(__file__).parent / "fixtures" / "tiny-project"
EXAMPLE_ROLES = Path(__file__).parent.parent / "examples" / "roles" / "conventional.json"
COMMIT = "0123456789abcdef0123456789abcdef01234567"


def test_scan_writes_valid_deterministic_evidence(tmp_path: Path) -> None:
    outputs = [tmp_path / "first.json", tmp_path / "second.json"]
    for output in outputs:
        status = cli.main(
            ["scan", str(FIXTURE), "--commit", COMMIT, "--repository", "https://example.org/tiny", "-o", str(output),
             "--processes", "1", f"--roles={EXAMPLE_ROLES}"]
        )
        assert status == cli.EXIT_OK
    assert outputs[0].read_bytes() == outputs[1].read_bytes()
    assert canonical.is_canonical(outputs[0].read_bytes())
    document = evidence.read(outputs[0])
    assert document.roles_file.content == canonical.loads(EXAMPLE_ROLES.read_bytes())

    roles = {f.path: f.role for f in document.files}
    assert roles == {
        "LICENSE": "project",
        "extras/weird/LICENSE": "unclear",
        "lib/zstd/LICENSE": "vendored",
        "src/main.c": "project",
        "src/minizip/LICENSE": "unclear",
        "src/odd.c": "project",
        "tests/helper.c": "test",
        "vendor/bsdlib/LICENSE": "vendored",
    }
    scancode = {
        f.path: [d.expression if isinstance(d, evidence.LicenseDetection) else "unknown" for d in f.detections]
        for f in document.findings
        if f.tool.name == "scancode-toolkit"
    }
    assert scancode["LICENSE"] == ["MIT"]
    assert scancode["vendor/bsdlib/LICENSE"] == ["BSD-3-Clause"]
    assert scancode["tests/helper.c"] == ["GPL-2.0-or-later"]
    assert scancode["src/minizip/LICENSE"] == ["Zlib"]
    assert scancode["src/odd.c"] == ["unknown"]
    flags = {
        f.path: [d.license_flags for d in f.detections] for f in document.findings if f.tool.name == "scancode-toolkit"
    }
    assert flags["src/main.c"] == [("is_license_tag",)]
    assert flags["tests/helper.c"] == [("is_license_notice",)]
    assert flags["src/minizip/LICENSE"] == [("is_license_text",)]
    weird = [f for f in document.findings if f.path == "extras/weird/LICENSE"][0].detections
    digest = hashlib.sha256((FIXTURE / "extras/weird/LICENSE").read_bytes()).hexdigest()
    assert weird == (evidence.UnknownDetection(digest, {}),)
    tools = {t.name for t in document.tools}
    assert "scancode-toolkit" in tools
    assert ("licensee" in tools) == (shutil.which("licensee") is not None)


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


def test_scan_records_a_file_scancode_fails_on_and_attributes_links_to_their_targets(tmp_path: Path) -> None:
    source = tmp_path / "tree"
    (source / "LICENSES").mkdir(parents=True)
    (source / "COPYING").write_bytes((FIXTURE / "LICENSE").read_bytes())
    (source / "LICENSE").symlink_to("COPYING")
    (source / "LICENSES" / "BSD-3-Clause.txt").write_bytes((FIXTURE / "vendor/bsdlib/LICENSE").read_bytes())
    (source / "empty.pdf").write_bytes(_pdf_without_pages())
    output = tmp_path / "evidence.json"
    status = cli.main(
        ["scan", str(source), "--commit", COMMIT, "--repository", "https://example.org/t", "-o", str(output),
         "--processes", "1"]
    )
    assert status == cli.EXIT_OK
    document = evidence.read(output)
    files = {f.path: f for f in document.files}
    assert set(files) == {"COPYING", "LICENSES/BSD-3-Clause.txt", "empty.pdf"}
    [error] = files["empty.pdf"].errors
    assert error.tool.name == "scancode-toolkit"
    assert error.message.endswith("TypeError: 'NoneType' object is not iterable")
    assert "Traceback" not in error.message
    findings = {(f.path, f.tool.name) for f in document.findings}
    if shutil.which("licensee") is not None:
        assert ("COPYING", "licensee") in findings
        assert ("LICENSES/BSD-3-Clause.txt", "licensee") in findings
    assert all(path != "LICENSE" for path, _ in findings)
