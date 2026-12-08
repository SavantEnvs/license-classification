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
COMMIT = "0123456789abcdef0123456789abcdef01234567"


def test_scan_writes_valid_deterministic_evidence(tmp_path: Path) -> None:
    outputs = [tmp_path / "first.json", tmp_path / "second.json"]
    for output in outputs:
        status = cli.main(
            ["scan", str(FIXTURE), "--commit", COMMIT, "--repository", "https://example.org/tiny", "-o", str(output),
             "--processes", "1"]
        )
        assert status == cli.EXIT_OK
    assert outputs[0].read_bytes() == outputs[1].read_bytes()
    assert canonical.is_canonical(outputs[0].read_bytes())
    document = evidence.read(outputs[0])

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
    tools = {t.name for t in document.tools or ()}
    assert "scancode-toolkit" in tools
    assert ("licensee" in tools) == (shutil.which("licensee") is not None)
