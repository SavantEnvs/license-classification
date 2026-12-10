import json
from pathlib import Path

import pytest

from license_classification import canonical, cli, configs, scan, schema, sourcedata
from license_classification import ruleset as rs
from tests import helpers


@pytest.fixture
def xdg(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Path]:
    """Return a user directory and two system directories, configured through the XDG variables."""
    places = {name: tmp_path / name for name in ("user", "system1", "system2", "data1", "data2")}
    for place in places.values():
        place.mkdir()
    monkeypatch.setenv("XDG_CONFIG_HOME", str(places["user"]))
    monkeypatch.setenv("XDG_CONFIG_DIRS", f"{places['system1']}:relative/dir::{places['system2']}")
    monkeypatch.setenv("XDG_DATA_DIRS", f"{places['data1']}:{places['data2']}")
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.chdir(tmp_path)
    return places


def _install(directory: Path, name: str, content: object) -> Path:
    path = directory / "license-classification" / f"{name}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(content))
    return path


def test_the_option_comes_first_then_the_user_then_each_system_directory_then_the_package(
    xdg: dict[str, Path], tmp_path: Path
) -> None:
    assert configs.locate("roles", None) == configs.Location("roles", configs.reference("roles"), "package")
    second = _install(xdg["system2"], "roles", helpers.ROLES)
    assert configs.locate("roles", None) == configs.Location("roles", second, "system")
    first = _install(xdg["system1"], "roles", helpers.ROLES)
    assert configs.locate("roles", None) == configs.Location("roles", first, "system")
    user = _install(xdg["user"], "roles", helpers.ROLES)
    assert configs.locate("roles", None) == configs.Location("roles", user, "user")
    given = tmp_path / "mine.json"
    given.write_text(json.dumps(helpers.ROLES))
    assert configs.locate("roles", Path("mine.json")) == configs.Location("roles", given, "option")
    assert configs.locate("core", None) == configs.Location("core", configs.reference("core"), "package")


def test_unset_or_empty_variables_take_their_defaults(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_CONFIG_HOME", "")
    monkeypatch.delenv("XDG_CONFIG_DIRS")
    monkeypatch.setenv("XDG_DATA_DIRS", "")
    assert configs.config_home() == tmp_path / ".config"
    assert configs.config_dirs() == [Path("/etc/xdg")]
    assert configs.data_dirs() == [Path("/usr/local/share"), Path("/usr/share")]
    monkeypatch.setenv("XDG_CONFIG_HOME", "relative")
    assert configs.config_home() == tmp_path / ".config"


def test_an_invalid_file_at_a_location_is_an_error_and_not_a_reason_to_fall_back(
    xdg: dict[str, Path], capsys: pytest.CaptureFixture[str]
) -> None:
    _install(xdg["system2"], "core", helpers.CORE)
    broken = _install(xdg["system1"], "core", {**helpers.CORE, "license_files": ["LICENSE"]})
    with pytest.raises(schema.DocumentError) as raised:
        scan.ScanConfigs.load({})
    assert raised.value.source == str(broken)
    assert cli.main(["validate", "--core", str(broken)]) == cli.EXIT_INVALID
    assert cli.main(["validate"]) == cli.EXIT_INVALID
    err = capsys.readouterr().err
    assert f"{broken}: /license_files/0: the pattern 'LICENSE' has a capital letter" in err


def test_an_unreadable_file_at_a_location_is_an_error(xdg: dict[str, Path], capsys: pytest.CaptureFixture[str]) -> None:
    path = xdg["user"] / "license-classification" / "scancode.json"
    path.mkdir(parents=True)
    assert configs.locate("scancode", None) == configs.Location("scancode", path, "user")
    assert cli.main(["validate", "--scancode", str(path)]) == cli.EXIT_INVALID
    assert cli.main(["validate"]) == cli.EXIT_INVALID
    assert f"{path}: cannot be read" in capsys.readouterr().err


def test_a_missing_file_named_by_an_option_is_an_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    missing = tmp_path / "missing.json"
    with pytest.raises(configs.ConfigNotFound):
        configs.resolve("licensee", missing)
    assert cli.main(["validate", "--licensee", str(missing)]) == cli.EXIT_INVALID
    assert f"{missing}: the licensee config given with --licensee does not exist" in capsys.readouterr().err
    assert cli.main(["determine", str(tmp_path / "e.json"), "--ruleset", str(missing)]) == cli.EXIT_INVALID


def test_a_scan_with_a_missing_or_invalid_config_runs_no_tool(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(*args: object) -> None:
        raise AssertionError("a tool ran")

    monkeypatch.setattr(scan, "run_scancode", fail)
    monkeypatch.setattr(scan, "run_licensee", fail)
    invalid = tmp_path / "licensee.json"
    invalid.write_text('{"schema_version": 1, "confidence": 101}')
    argv = ["scan", str(tmp_path), f"--commit={helpers.COMMIT}", "--repository=https://example.org/p"]
    assert cli.main([*argv, f"--licensee={invalid}"]) == cli.EXIT_INVALID
    assert cli.main([*argv, "--deep", f"--roles={tmp_path / 'none.json'}"]) == cli.EXIT_INVALID
    err = capsys.readouterr().err
    assert f"{invalid}: /confidence" in err and "none.json: the roles config given with --roles does not exist" in err


def test_validate_with_no_option_checks_every_config(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["validate"]) == cli.EXIT_OK
    assert capsys.readouterr().out.splitlines() == [
        f"{configs.reference(name)}: valid" for name in configs.CONFIG_NAMES
    ]


def test_validate_with_options_checks_only_those_files(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "scancode.json"
    canonical.write(path, helpers.SCANCODE_CONFIG)
    assert cli.main(["validate", f"--scancode={path}"]) == cli.EXIT_OK
    assert capsys.readouterr().out == f"{path}: valid\n"


def test_the_reference_configs_ship_in_canonical_form_with_their_digests() -> None:
    digests = {
        "ruleset": "c737706995f5895469803a01baef504bb4221a5c97cc64b1a82be4adc0b573c6",
        "core": "eff140c0cb4c70bfbab993560a40d925ff3829a6277125f6135b16d92b0078f6",
        "roles": "f5b1340d645159702700433e1a3ca590143698ee9b6e4fa5fb9f923b4c69ace0",
        "scancode": "75fec6a639ddbe580d614e404895a2cf3c4f14f8784ec5f162d36daa54a4831a",
        "licensee": "3243a3cc235ccb93956e6d432c985add3d2a4d38395a7bbb931165d15091ef09",
    }
    for name in configs.CONFIG_NAMES:
        data = configs.reference(name).read_bytes()
        assert canonical.is_canonical(data), name
        assert canonical.sha256(canonical.loads(data)) == digests[name], name


def test_the_config_command_shows_where_each_file_and_the_source_data_are_found(
    xdg: dict[str, Path], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    system = {name: _install(xdg["system1"], name, {}) for name in ("ruleset", "core", "scancode", "licensee")}
    roles = tmp_path / "conventional.json"
    roles.write_text("{}")
    assert cli.main(["config", "--roles=conventional.json"]) == cli.EXIT_OK
    assert capsys.readouterr().out.splitlines() == [
        f"ruleset: {system['ruleset']} (system)",
        f"core: {system['core']} (system)",
        f"roles: {roles} (option)",
        f"scancode: {system['scancode']} (system)",
        f"licensee: {system['licensee']} (system)",
        f"sources: {tmp_path / 'cache' / 'license-classification' / 'sources'} (cache)",
        f"sources: {xdg['data1'] / 'license-classification' / 'sources'} (data)",
        f"sources: {xdg['data2'] / 'license-classification' / 'sources'} (data)",
    ]


def test_the_config_command_reports_an_option_that_names_no_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv(sourcedata.CACHE_ENV, str(tmp_path / "env-cache"))
    assert cli.main(["--cache-dir=given", "config", "--core=missing.json"]) == cli.EXIT_INVALID
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == f"ruleset: {configs.reference('ruleset')} (package)"
    assert lines[1] == f"core: {tmp_path / 'missing.json'} (option, not found)"
    assert lines[5] == f"sources: {tmp_path / 'given'} (option)"
    assert len(lines) == 5 + 1 + len(configs.data_dirs())
    monkeypatch.setenv(sourcedata.CACHE_ENV, "env-cache")
    assert cli.main(["config"]) == cli.EXIT_OK
    assert capsys.readouterr().out.splitlines()[5] == f"sources: {tmp_path / 'env-cache'} (environment)"


def _spdx_only(data: bytes) -> rs.Ruleset:
    document = helpers.ruleset()
    del document["sources"]["scancode"]
    document["sources"]["spdx"]["files"][0]["sha256"] = canonical.sha256_bytes(data)
    return rs.Ruleset.from_json(document)


def _put(root: Path, ruleset: rs.Ruleset, data: bytes) -> Path:
    source = ruleset.sources["spdx"]
    path = sourcedata.cached_path(root / "license-classification" / "sources", source, source.files[0])
    path.parent.mkdir(parents=True)
    path.write_bytes(data)
    return path


def test_fetch_downloads_nothing_that_a_data_directory_holds(xdg: dict[str, Path], tmp_path: Path) -> None:
    data = b"pinned bytes"
    ruleset = _spdx_only(data)
    in_data = _put(xdg["data2"], ruleset, data)

    def download(url: str) -> bytes:
        raise AssertionError(f"downloaded {url}")

    url = ruleset.sources["spdx"].files[0].url
    assert sourcedata.fetch(ruleset, tmp_path / "cache-dir", download) == [
        sourcedata.Fetched("spdx", url, in_data, "cached")
    ]
    assert not (tmp_path / "cache-dir").exists()


def test_the_cache_is_searched_before_the_data_directories(xdg: dict[str, Path], tmp_path: Path) -> None:
    data = b"pinned bytes"
    ruleset = _spdx_only(data)
    _put(xdg["data1"], ruleset, data)
    cached = _put(tmp_path / "cache", ruleset, data)
    [found] = sourcedata.fetch(ruleset, None, lambda url: b"")
    assert found.path == cached


def test_a_copy_with_another_digest_is_skipped_and_fetch_writes_only_to_the_cache(
    xdg: dict[str, Path], tmp_path: Path
) -> None:
    data = b"pinned bytes"
    ruleset = _spdx_only(data)
    tampered = _put(xdg["data1"], ruleset, b"tampered")
    [found] = sourcedata.fetch(ruleset, tmp_path / "cache-dir", lambda url: data)
    assert found.outcome == "downloaded"
    assert found.path.is_relative_to(tmp_path / "cache-dir")
    assert tampered.read_bytes() == b"tampered"
    _put(xdg["data2"], ruleset, data)
    [again] = sourcedata.fetch(ruleset, tmp_path / "other-cache", lambda url: b"")
    assert again.path.is_relative_to(xdg["data2"])
