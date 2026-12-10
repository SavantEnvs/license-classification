import os
import types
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

    def declaring(*args: Any) -> tuple[Any, dict[str, ev.Declaration]]:
        return None, {}

    def licensee(*args: Any) -> None:
        return None

    monkeypatch.setattr(scan, "scan_declaring_files", declaring)
    monkeypatch.setattr(scan, "run_licensee", licensee)
    monkeypatch.setattr(scan, "build_evidence", build)
    assert cli.main(_scan_args(tmp_path, source)) == cli.EXIT_INTERNAL
    err = capsys.readouterr().err
    assert "internal error" in err and "duplicate path" in err
    assert not (tmp_path / "evidence.json").exists()


def test_roles_without_a_deep_scan_is_a_usage_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(*args: Any) -> None:
        raise AssertionError("a tool ran")

    monkeypatch.setattr(scan, "run_scancode", fail)
    roles = tmp_path / "roles.json"
    canonical.write(roles, helpers.ROLES)
    args = [*_scan_args(tmp_path, _plain_tree(tmp_path)), f"--roles={roles}"]
    assert cli.main(args) == cli.EXIT_USAGE
    assert "--roles is only for a deep scan" in capsys.readouterr().err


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



def test_scancode_output_the_scan_cannot_read_is_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source = _plain_tree(tmp_path)

    def run(command: list[str], **kwargs: Any) -> Any:
        Path(command[command.index("--json") + 1]).write_text('{"files": [{"path": "copy/LICENSE"}]}')
        return types.SimpleNamespace(returncode=0)

    monkeypatch.setattr(scan, "subprocess", types.SimpleNamespace(run=run))
    monkeypatch.setattr(scan, "scancode_version", lambda: "33.0.0")
    assert cli.main(_scan_args(tmp_path, source)) == cli.EXIT_UNAVAILABLE
    assert "/files/0: 'type' is a required property" in capsys.readouterr().err


def test_a_declaring_file_whose_name_is_not_utf8_is_refused_with_its_name(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source = _plain_tree(tmp_path)
    (source / os.fsdecode(b"README.caf\xe9")).write_text("License: MIT\n")
    assert cli.main(_scan_args(tmp_path, source)) == cli.EXIT_INVALID
    err = capsys.readouterr().err
    assert "names are not UTF-8" in err and "b'README.caf\\xe9'" in err and "Traceback" not in err
    assert not (tmp_path / "evidence.json").exists()


def test_a_discovered_file_whose_name_is_not_utf8_is_refused_with_its_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    source = _plain_tree(tmp_path)
    document = helpers.evidence()
    document["files"][0]["path"] = os.fsdecode(b"src\xff.c")
    built = ev.Evidence.from_json(document)

    def declaring(*args: Any) -> tuple[Any, dict[str, ev.Declaration]]:
        return None, {}

    def nothing(*args: Any) -> None:
        return None

    def build(*args: Any) -> ev.Evidence:
        return built

    monkeypatch.setattr(scan, "scan_declaring_files", declaring)
    monkeypatch.setattr(scan, "run_licensee", nothing)
    monkeypatch.setattr(scan, "build_evidence", build)
    assert cli.main(_scan_args(tmp_path, source)) == cli.EXIT_INVALID
    assert "b'src\\xff.c'" in capsys.readouterr().err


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

    def declaring(source: Path, regular: Any, configs: Any, processes: int, copy: Path) -> Any:
        used.append(processes)
        raise scan.ScanError("stop")

    monkeypatch.setattr(scan, "scan_declaring_files", declaring)
    options = [] if value is None else [f"--processes={value}"]
    assert cli.main([*_scan_args(tmp_path, source), *options]) == cli.EXIT_UNAVAILABLE
    assert used == [workers]
