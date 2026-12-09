from pathlib import Path
from typing import Any

import pytest

from license_classification import cli, scan
from license_classification import evidence as ev
from tests import helpers


def _plain_tree(tmp_path: Path) -> Path:
    source = tmp_path / "source"
    source.mkdir()
    (source / "LICENSE").write_text("MIT\n")
    return source


def _scan_args(tmp_path: Path, source: Path) -> list[str]:
    return [
        "scan",
        str(source),
        f"--commit={helpers.COMMIT}",
        "--repository=https://example.org/project",
        f"--output={tmp_path / 'evidence.json'}",
    ]


def test_scan_without_git_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source = _plain_tree(tmp_path)
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    assert cli.main(_scan_args(tmp_path, source)) == cli.EXIT_UNAVAILABLE
    assert "git is not installed" in capsys.readouterr().err


def test_scanned_evidence_that_fails_its_own_checks_is_an_internal_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source = _plain_tree(tmp_path)
    document = helpers.evidence()
    document["files"].append(dict(document["files"][0]))
    broken = ev.Evidence.from_json(document)

    def build(*args: Any) -> ev.Evidence:
        return broken

    def scancode(*args: Any) -> dict[str, Any]:
        return {}

    def licensee(*args: Any) -> None:
        return None

    monkeypatch.setattr(scan, "run_scancode", scancode)
    monkeypatch.setattr(scan, "run_licensee", licensee)
    monkeypatch.setattr(scan, "build_evidence", build)
    assert cli.main(_scan_args(tmp_path, source)) == cli.EXIT_INTERNAL
    err = capsys.readouterr().err
    assert "internal error" in err and "duplicate path" in err
    assert not (tmp_path / "evidence.json").exists()
