import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time
import types
from pathlib import Path
from typing import Any

import pytest

from license_classification import canonical, evidence, licensefiles, scan, tree

pytestmark = [
    pytest.mark.scancode,
    pytest.mark.skipif(importlib.util.find_spec("scancode") is None, reason="needs the 'scan' extra"),
]

FIXTURES = Path(__file__).parent / "fixtures"
FIXTURE = FIXTURES / "tiny-project"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
REFERENCE = scan.ScanConfigs.load({})
# The members of ScanCode's results that the in-process scan must give exactly as the command line gives them over a
# copy of the scanned files. A package's uid holds a random UUID, which differs between any two runs.
COMPARED = ("summary", "license_detections", "license_references", "license_rule_references", "packages", "dependencies")
_UUID = re.compile(r"uuid=[0-9a-f-]+")


def _scan(source: Path) -> evidence.Evidence:
    return scan.scan(source, COMMIT, "https://example.org/tiny", REFERENCE, processes=2)


def _scancode(document: evidence.Evidence) -> dict[str, list[tuple[str, str]]]:
    return {
        f.path: [(d.expression, d.verdict) for d in f.detections]
        for f in document.findings
        if f.provider.name == scan.SCANCODE
    }


def _chain(root: Path) -> Path:
    """Return a tree whose README refers to a file that refers to a source file, with REUSE licenses and a link."""
    (root / "LICENSES").mkdir(parents=True)
    (root / "LICENSES" / "MIT.txt").write_bytes((FIXTURE / "LICENSE").read_bytes())
    (root / "LICENSES" / "BSD-3-Clause.txt").write_bytes((FIXTURE / "vendor/bsdlib/LICENSE").read_bytes())
    (root / "README.md").write_text("# chain\n\nLicensed under the Simplified BSD License [see bsd.txt]\n")
    (root / "bsd.txt").write_text("For conditions of distribution and use, see copyright notice in png.h\n")
    (root / "png.h").write_text("/* png.h\n * SPDX-License-Identifier: Zlib\n */\nint png;\n")
    (root / "package.json").write_text('{"name": "chain", "version": "1.0.0", "license": "MIT"}\n')
    (root / "LICENSE").symlink_to("LICENSES/MIT.txt")
    return root


def test_a_scan_reads_only_the_declaring_files_and_writes_deterministic_evidence(tmp_path: Path) -> None:
    source = Path(shutil.copytree(FIXTURE, tmp_path / "tiny-project"))
    first, second = _scan(source), _scan(source)
    assert canonical.dumps(first.to_json()) == canonical.dumps(second.to_json())
    assert [(f.path, f.kind, f.pattern) for f in first.files] == [
        ("LICENSE", "license", "licen[cs]e"),
        ("README.md", "readme", "/readme[-_.]?*"),
    ]
    assert _scancode(first) == {"LICENSE": [("MIT", "admitted")], "README.md": []}
    [scancode] = [p for p in first.providers if p.name == scan.SCANCODE]
    assert (scancode.version, scancode.declared_expression) == ("33.0.0", "MIT")
    assert (scan.LICENSEE in {p.name for p in first.providers}) == (shutil.which("licensee") is not None)


def test_a_scan_follows_references_and_reads_reuse_licenses_and_manifests(tmp_path: Path) -> None:
    document = _scan(_chain(tmp_path / "chain"))
    assert {f.path: (f.kind, f.pattern, f.referenced_by) for f in document.files} == {
        "LICENSES/BSD-3-Clause.txt": ("license", "licenses/", ()),
        "LICENSES/MIT.txt": ("license", "licenses/", ()),
        "README.md": ("readme", "/readme[-_.]?*", ()),
        "bsd.txt": ("reference", None, ("README.md",)),
        "package.json": ("manifest", "/package.json", ()),
        "png.h": ("reference", None, ("bsd.txt",)),
    }
    found = _scancode(document)
    assert found["LICENSES/MIT.txt"] == [("MIT", "admitted")]
    assert found["package.json"] == [("MIT", "admitted")]
    assert found["png.h"] == [("Zlib", "admitted")]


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


def test_a_scan_records_a_file_that_scancode_fails_on(tmp_path: Path) -> None:
    source = tmp_path / "tree"
    source.mkdir()
    (source / "COPYING").write_bytes((FIXTURE / "LICENSE").read_bytes())
    (source / "LICENSE.pdf").write_bytes(_pdf_without_pages())
    document = _scan(source)
    files = {f.path: f for f in document.files}
    [error] = files["LICENSE.pdf"].errors
    assert error.provider.name == scan.SCANCODE
    assert error.message.endswith("TypeError: 'NoneType' object is not iterable")
    assert "Traceback" not in error.message
    assert ("LICENSE.pdf", scan.SCANCODE) not in {(f.path, f.provider.name) for f in document.findings}


def _crash(_: tuple[str, str]) -> Any:
    os._exit(3)


def _hang(_: tuple[str, str]) -> Any:
    time.sleep(60)


def test_a_file_whose_process_crashes_or_hangs_gets_an_error_and_costs_only_that_file() -> None:
    from license_classification import scancode_session

    session = types.SimpleNamespace(processes=2, timeout=0, memory_limit=4 << 30)
    work = [("a", "tiny/a"), ("b", "tiny/b")]
    crashed = list(scancode_session.Session._forked(session, _crash, work[:1]))  # type: ignore[arg-type]
    assert crashed == [("tiny/a", ["ERROR: the process that scanned the file ended with status 3"], {})]
    started = time.monotonic()
    hung = list(scancode_session.Session._forked(session, _hang, work[1:]))  # type: ignore[arg-type]
    assert hung == [("tiny/b", ["ERROR: the process that scanned the file was killed after 5 seconds"], {})]
    assert time.monotonic() - started < 30


def test_a_manifest_refers_only_from_its_license_field(tmp_path: Path) -> None:
    root = tmp_path / "manifest"
    root.mkdir()
    (root / "setup.py").write_text(
        '# This program is free software. See LICENSE for details.\nfrom setuptools import setup\n'
        'setup(name="x", license="MIT")\n'
    )
    (root / "LICENSE").write_bytes((FIXTURE / "LICENSE").read_bytes())
    core = {**REFERENCE.core, "license_files": ["/copying"]}
    configs = scan.ScanConfigs(core=core, scancode=REFERENCE.scancode, licensee=REFERENCE.licensee)
    document = scan.scan(root, COMMIT, "https://example.org/tiny", configs, processes=1)
    assert [f.path for f in document.files] == ["setup.py"]


def test_a_file_with_a_scan_error_refers_to_nothing(tmp_path: Path) -> None:
    from license_classification import scancode_session

    root = tmp_path / "refers"
    root.mkdir()
    (root / "README.md").write_text("# refers\n\nSee the file LICENSE for details.\n")
    (root / "LICENSE").write_bytes((FIXTURE / "LICENSE").read_bytes())
    session = scancode_session.Session(root.resolve(), 0, 60, 4 << 30, 1)
    session.scan(["README.md"])
    assert session.referenced("README.md", False) == ["LICENSE"]
    readme = session.codebase.get_resource(f"{session.root}/README.md")
    readme.scan_errors.append("ERROR: for scanner: packages: timeout")
    assert session.referenced("README.md", False) == []
    scancode_session.remove_temporary_files()


def test_a_file_whose_name_holds_a_backslash_does_not_stop_the_scan(tmp_path: Path) -> None:
    root = tmp_path / "backslash"
    (root / "data").mkdir(parents=True)
    (root / "LICENSE").write_bytes((FIXTURE / "LICENSE").read_bytes())
    (root / "data" / "spe\\cial1|").write_text("x\n")
    document = _scan(root)
    assert _scancode(document) == {"LICENSE": [("MIT", "admitted")]}


def test_a_file_whose_name_with_backslashes_as_separators_is_a_declaring_file_stops_the_scan(tmp_path: Path) -> None:
    root = tmp_path / "collision"
    (root / "LICENSES").mkdir(parents=True)
    (root / "LICENSES" / "MIT.txt").write_bytes((FIXTURE / "LICENSE").read_bytes())
    (root / "LICENSES\\MIT.txt").write_text("junk\n")
    with pytest.raises(scan.ScannerDefect, match=r"LICENSES\\MIT\.txt.*LICENSES/MIT\.txt"):
        _scan(root)


def test_a_declaring_file_whose_name_holds_a_backslash_stops_the_scan(tmp_path: Path) -> None:
    root = tmp_path / "declaring"
    root.mkdir()
    (root / "LICENSE-a\\b").write_bytes((FIXTURE / "LICENSE").read_bytes())
    with pytest.raises(scan.ScannerDefect, match=r"declaring file LICENSE-a\\b as a separator"):
        _scan(root)


def _allocate(_: tuple[str, str]) -> Any:
    return bytearray(1 << 30)


def test_a_file_whose_scan_needs_more_than_the_memory_limit_gets_an_error() -> None:
    from license_classification import scancode_session

    session = types.SimpleNamespace(processes=1, timeout=10, memory_limit=512 << 20)
    [(path, errors, results)] = scancode_session.Session._forked(session, _allocate, [("a", "big/a")])  # type: ignore[arg-type]
    assert (path, results) == ("big/a", {})
    assert errors[0].startswith("ERROR: the process that scanned the file ended with status")


def _post_scan_session(timeout: int, memory_limit: int, post_scan: Any) -> Any:
    """Return a session whose post-scan steps are the given function, without loading ScanCode's index."""
    from license_classification import scancode_session

    session = scancode_session.Session.__new__(scancode_session.Session)
    session.timeout, session.memory_limit = timeout, memory_limit
    session._post_scan = post_scan  # type: ignore[method-assign]
    return session


def test_post_scan_steps_that_need_more_than_the_memory_limit_stop_the_scan() -> None:
    from license_classification import scancode_session

    session = _post_scan_session(10, 512 << 20, lambda: {"files": bytearray(1 << 30)})
    with pytest.raises(scancode_session.SessionError, match="needed more than the memory limit of 536870912 bytes"):
        session.finish()


def test_post_scan_steps_that_hang_are_killed_and_stop_the_scan() -> None:
    from license_classification import scancode_session

    session = _post_scan_session(0, 4 << 30, lambda: time.sleep(60))
    started = time.monotonic()
    with pytest.raises(scancode_session.SessionError, match="post-scan steps were killed after 5 seconds"):
        session.finish()
    assert time.monotonic() - started < 30


def test_post_scan_steps_return_their_results_from_the_child_process() -> None:
    session = _post_scan_session(10, 4 << 30, lambda: {"files": [os.getpid()]})
    assert session.finish()["files"] != [os.getpid()]


def _normalized(value: Any) -> Any:
    return json.loads(_UUID.sub("uuid=X", json.dumps(value, sort_keys=True)))


@pytest.mark.parametrize(
    "name", ["see-copying", "see-missing-copying", "two-references", "unassembled-manifests", "rust-dual", "chain"]
)
def test_the_in_process_scan_gives_what_the_command_line_gives_over_a_copy(tmp_path: Path, name: str) -> None:
    if name == "chain":
        source = _chain(tmp_path / "trees" / name)
    else:
        source = Path(shutil.copytree(FIXTURES / "scancode-output" / f"{name}-tree", tmp_path / "trees" / name))
    regular = tree.directory_tree(source)[1]
    declaring = licensefiles.DeclaringFiles(licensefiles.CoreConfig.from_json(REFERENCE.core))
    rows = scan.row_files(regular, declaring)
    files, output = scan.run_scancode(source, rows, regular, declaring, REFERENCE.scancode, 2)
    copy = tmp_path / "copy" / name
    for path in files:
        (copy / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / path, copy / path)
    results = tmp_path / "cli.json"
    config = REFERENCE.scancode
    command = [
        sys.executable, "-I", "-m", "scancode.cli", "--license", "--classify",
        "--license-references", "--summary", "--package", "--license-score", str(config["license_score"]),
        "--timeout", str(config["timeout"]), "--processes", "1", "--json", str(results), str(copy),
    ]  # fmt: skip
    subprocess.run(command, cwd=tmp_path, check=True, capture_output=True)
    cli = json.loads(results.read_bytes())
    assert _normalized(output["files"]) == _normalized(cli["files"])
    for member in COMPARED:
        assert _normalized(output.get(member)) == _normalized(cli.get(member)), member
