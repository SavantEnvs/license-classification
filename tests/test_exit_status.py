import os
from pathlib import Path
from typing import Any

import pytest

from license_classification import canonical, cli, determine, scan, sourcedata
from license_classification import determination as dt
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

    def scancode(*args: Any) -> tuple[dict[str, scan.Declaring], dict[str, Any]]:
        return {}, {}

    def nothing(*args: Any) -> None:
        return None

    monkeypatch.setattr(scan, "run_scancode", scancode)
    monkeypatch.setattr(scan, "scancode_version", nothing)
    monkeypatch.setattr(scan, "run_licensee", nothing)
    monkeypatch.setattr(scan, "build_evidence", build)
    assert cli.main(_scan_args(tmp_path, source)) == cli.EXIT_INTERNAL
    err = capsys.readouterr().err
    assert "internal error" in err and "a second file with the path" in err
    assert not (tmp_path / "evidence.json").exists()


def test_an_unexpected_exception_is_an_internal_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source = _plain_tree(tmp_path)

    def broken(*args: Any) -> ev.Evidence:
        raise AttributeError("'NoneType' object has no attribute 'path'")

    monkeypatch.setattr(scan, "scan", broken)
    assert cli.main(_scan_args(tmp_path, source)) == cli.EXIT_INTERNAL
    assert "license-classification scan: internal error: AttributeError" in capsys.readouterr().err


def test_a_determination_that_cannot_be_written_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    evidence = tmp_path / "evidence.json"
    ruleset = tmp_path / "ruleset.json"
    canonical.write(evidence, helpers.evidence())
    canonical.write(ruleset, helpers.ruleset())
    def determined(*args: Any) -> dt.Determination:
        return dt.Determination.from_json(helpers.determination())

    def opened(*args: Any) -> None:
        return None

    monkeypatch.setattr(determine, "determine", determined)
    monkeypatch.setattr(sourcedata, "open_index", opened)
    output = tmp_path / "missing" / "determination.json"
    assert cli.main(["determine", str(evidence), "--ruleset", str(ruleset), "-o", str(output)]) == cli.EXIT_UNAVAILABLE
    err = capsys.readouterr().err
    assert "cannot be written" in err and len(err.splitlines()) == 1


def test_evidence_that_cannot_be_written_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source = _plain_tree(tmp_path)
    result = ev.Evidence.from_json(helpers.evidence())
    def scanned(*args: Any) -> ev.Evidence:
        return result

    monkeypatch.setattr(scan, "scan", scanned)
    args = _scan_args(tmp_path, source)
    args[-1] = f"--output={tmp_path / 'missing' / 'evidence.json'}"
    assert cli.main(args) == cli.EXIT_UNAVAILABLE
    assert "cannot be written" in capsys.readouterr().err



def test_a_declaring_file_whose_name_is_not_utf8_is_refused_with_its_name(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = _plain_tree(tmp_path)
    (source / os.fsdecode(b"README.caf\xe9")).write_text("License: MIT\n")
    assert cli.main(_scan_args(tmp_path, source)) == cli.EXIT_INVALID
    err = capsys.readouterr().err
    assert "names are not UTF-8" in err and "b'README.caf\\xe9'" in err and "Traceback" not in err
    assert not (tmp_path / "evidence.json").exists()


@pytest.mark.parametrize("value", ["-1", "two"])
def test_a_negative_or_unreadable_number_of_processes_is_a_usage_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], value: str
) -> None:
    source = _plain_tree(tmp_path)
    with pytest.raises(SystemExit) as raised:
        cli.main([*_scan_args(tmp_path, source), f"--processes={value}"])
    assert raised.value.code == cli.EXIT_USAGE
    assert "--processes" in capsys.readouterr().err


@pytest.mark.parametrize(("value", "workers"), [("0", 0), ("3", 3), (None, os.cpu_count() or 1)])
def test_scancode_runs_with_the_number_of_processes_given(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str | None, workers: int
) -> None:
    source = _plain_tree(tmp_path)
    used: list[int] = []

    def scancode(source: Path, rows: Any, regular: Any, declaring: Any, config: Any, processes: int) -> Any:
        used.append(processes)
        raise scan.ScanError("stop")

    monkeypatch.setattr(scan, "run_scancode", scancode)
    options = [] if value is None else [f"--processes={value}"]
    assert cli.main([*_scan_args(tmp_path, source), *options]) == cli.EXIT_UNAVAILABLE
    assert used == [workers]
