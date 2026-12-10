"""Tests of the source readers, the source cache, and the reference ruleset.

The fixtures under tests/fixtures/sources have the layout of the files the reference ruleset pins, but every entry in
them is invented: the licenses are fictional LicenseRef- and AdditionRef- identifiers with made-up names and
example.org URLs. fedora/data/ holds TOML files that the tests pack into a tarball. Only the network test reads the
real data, which it downloads.
"""

import functools
import hashlib
import http.client
import http.server
import io
import json
import os
import tarfile
import threading
import urllib.error
import urllib.request
from collections.abc import Iterator
from pathlib import Path

import pytest

from license_classification import canonical, cli, configs, sourcedata, sourceformats
from license_classification import ruleset as rs
from license_classification.validate import validate_ruleset
from tests import helpers

FIXTURES = Path(__file__).parent / "fixtures" / "sources"


def _fedora_tarball() -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for path in sorted((FIXTURES / "fedora" / "data").glob("*.toml")):
            archive.add(path, arcname=f"license-data-0.1/data/{path.name}")
        readme = b"not license data\n"
        info = tarfile.TarInfo("license-data-0.1/README.md")
        info.size = len(readme)
        archive.addfile(info, io.BytesIO(readme))
    return buffer.getvalue()


def _fixture(name: str) -> bytes:
    return (FIXTURES / name).read_bytes()


def test_spdx_license_list() -> None:
    entries = sourceformats.read("spdx-license-list", [_fixture("spdx/exceptions.json"), _fixture("spdx/licenses.json")])
    assert entries == {
        "licenseref-lantern-1.0": "osi-approved",
        "licenseref-tidewater-2.0-only": "osi-approved",
        "licenseref-driftwood": "listed",
        "additionref-harbor-exception-1.0": "exception",
    }


def test_spdx_license_list_needs_both_files() -> None:
    with pytest.raises(sourceformats.SourceFormatError, match="both"):
        sourceformats.read("spdx-license-list", [_fixture("spdx/licenses.json")])


@pytest.mark.parametrize(
    "names",
    [
        ["spdx/licenses.json", "spdx/licenses.json"],
        ["spdx/licenses.json", "spdx/exceptions.json", "spdx/exceptions.json"],
    ],
)
def test_spdx_license_list_needs_one_file_of_each_kind(names: list[str]) -> None:
    with pytest.raises(sourceformats.SourceFormatError, match="both"):
        sourceformats.read("spdx-license-list", [_fixture(name) for name in names])


def test_fsf_api_keys_by_spdx_identifier_and_skips_unrated_entries() -> None:
    assert sourceformats.read("fsf-api", [_fixture("fsf-api/licenses-full.json")]) == {
        "licenseref-lantern-1.0": "libre",
        "licenseref-driftwood": "non-free",
    }


def test_fedora_license_data_reads_the_toml_files_of_the_tarball() -> None:
    assert sourceformats.read("fedora-license-data", [_fedora_tarball()]) == {
        "licenseref-lantern-1.0": "allowed",
        "licenseref-driftwood": "not-allowed",
        "licenseref-mural-1.0": "allowed-content, allowed-documentation",
        "licenseref-tidewater-2.0-only with additionref-harbor-exception-1.0": "allowed",
    }


def test_fedora_license_data_that_is_not_a_tarball_fails() -> None:
    with pytest.raises(sourceformats.SourceFormatError, match="tarball"):
        sourceformats.read("fedora-license-data", [b"{}"])


def test_blue_oak_copyleft() -> None:
    assert sourceformats.read("blue-oak-copyleft", [_fixture("blue-oak/copyleft.json")]) == {
        "licenseref-weakling-1.0": "weak",
        "licenseref-weakling-1.1": "weak",
        "licenseref-tidewater-1.0-only": "strong",
        "licenseref-tidewater-1.0-or-later": "strong",
        "licenseref-wharf-1.0-only": "network",
        "licenseref-wharf-1.0-or-later": "network",
    }


def test_blue_oak_list() -> None:
    assert sourceformats.read("blue-oak-list", [_fixture("blue-oak/list.json")]) == {
        "licenseref-example-model-1.0": "Model",
        "licenseref-lantern-1.0": "Silver",
        "licenseref-driftwood": "Lead",
    }


def test_osadl_copyleft_rates_a_pair() -> None:
    entries = sourceformats.read("osadl-copyleft", [_fixture("osadl/copyleft.json")])
    assert entries["licenseref-tidewater-2.0-only with additionref-harbor-exception-1.0"] == "Yes (restricted)"
    assert entries["licenseref-lantern-1.0"] == "No"
    assert entries["licenseref-tidewater-2.0-only"] == "Yes"


def test_scancode_licensedb_maps_spdx_identifiers_and_licenseref_names_to_categories() -> None:
    entries = sourceformats.read("scancode-licensedb", [_fixture("scancode/index.json")])
    assert entries["licenseref-lantern-1.0"] == "Permissive"
    assert entries["licenseref-scancode-lantern"] == "Permissive"
    assert entries["licenseref-lantern-variant-b"] == "Permissive"
    assert entries["licenseref-tidewater-2.0"] == "Copyleft"
    assert entries["tidewater 2.0"] == "Copyleft"
    assert entries["licenseref-scancode-example-public-domain"] == "Public Domain"
    assert entries["licenseref-scancode-harbor-exception"] == "Copyleft Limited"
    assert entries["licenseref-scancode-harbor-interface-exception"] == "Copyleft Limited"
    assert entries["licenseref-scancode-tidewater-3.0-harbor"] == "Copyleft"
    assert entries["licenseref-scancode-example-commercial"] == "Commercial"


def test_scancode_licensedb_prefers_a_key_that_is_not_deprecated() -> None:
    def item(key: str, category: str, deprecated: bool) -> dict[str, object]:
        return {
            "license_key": key,
            "category": category,
            "spdx_license_key": "Example-1.0",
            "other_spdx_license_keys": [],
            "is_exception": False,
            "is_deprecated": deprecated,
        }

    data = json.dumps([item("a-old", "Commercial", True), item("b-new", "Permissive", False)]).encode()
    assert sourceformats.read("scancode-licensedb", [data])["example-1.0"] == "Permissive"


def test_exceptions_of_the_spdx_license_list_and_scancode_licensedb() -> None:
    spdx_files = [_fixture("spdx/exceptions.json"), _fixture("spdx/licenses.json")]
    assert "additionref-harbor-exception-1.0" in sourceformats.read_exceptions("spdx-license-list", spdx_files)
    assert "licenseref-lantern-1.0" not in sourceformats.read_exceptions("spdx-license-list", spdx_files)
    scancode = sourceformats.read_exceptions("scancode-licensedb", [_fixture("scancode/index.json")])
    assert {"licenseref-scancode-harbor-exception", "licenseref-scancode-tidewater-3.0-harbor"} <= scancode
    assert "licenseref-scancode-lantern" not in scancode
    assert all(name.startswith("licenseref-scancode-") for name in scancode)
    assert sourceformats.read_exceptions("osadl-copyleft", [b"{}"]) == frozenset()


def test_malformed_data_fails_with_the_format_named() -> None:
    with pytest.raises(sourceformats.SourceFormatError, match="osadl-copyleft"):
        sourceformats.read("osadl-copyleft", [b'{"not": "osadl"}'])


FIXTURE_FILES: dict[str, tuple[rs.SourceFormat, list[str], tuple[str, ...]]] = {
    "spdx": ("spdx-license-list", ["spdx/licenses.json", "spdx/exceptions.json"], ("osi-approved", "listed", "exception")),
    "osadl": ("osadl-copyleft", ["osadl/copyleft.json"], ("Yes", "Yes (restricted)", "No", "Questionable")),
    "scancode": (
        "scancode-licensedb",
        ["scancode/index.json"],
        ("Permissive", "Copyleft", "Copyleft Limited", "Public Domain", "Proprietary Free", "Commercial"),
    ),
}


def _source(format: rs.SourceFormat, files: list[tuple[str, bytes]], vocabulary: tuple[str, ...]) -> rs.Source:
    return rs.Source(
        title=format,
        format=format,
        version="1",
        data_license="CC0-1.0",
        files=tuple(rs.SourceFile(url=url, sha256=hashlib.sha256(data).hexdigest()) for url, data in files),
        vocabulary=vocabulary,
    )


def _ruleset(sources: dict[str, rs.Source]) -> rs.Ruleset:
    base = rs.Ruleset.from_json(helpers.ruleset())
    return rs.Ruleset(
        name=base.name,
        version=base.version,
        sources=sources,
        authorities=base.authorities,
        combination=base.combination,
        defaults=base.defaults,
    )


def _fixture_ruleset(base_url: str) -> tuple[rs.Ruleset, dict[str, bytes]]:
    served: dict[str, bytes] = {}
    sources: dict[str, rs.Source] = {}
    for name, (format, paths, vocabulary) in FIXTURE_FILES.items():
        files = [(f"{base_url}/{path}", _fixture(path)) for path in paths]
        served.update(files)
        sources[name] = _source(format, files, vocabulary)
    return _ruleset(sources), served


class _Server:
    def __init__(self, directory: Path) -> None:
        self.requests: list[str] = []
        requests = self.requests

        class Handler(http.server.SimpleHTTPRequestHandler):
            def do_GET(self) -> None:
                requests.append(self.path)
                super().do_GET()

            def log_message(self, format: str, *args: object) -> None:
                pass

        self.httpd = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), functools.partial(Handler, directory=str(directory))
        )
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def server() -> Iterator[_Server]:
    running = _Server(FIXTURES)
    yield running
    running.close()


def test_fetch_downloads_once_and_then_reads_the_cache(tmp_path: Path, server: _Server) -> None:
    ruleset, _ = _fixture_ruleset(server.url)
    first = sourcedata.fetch(ruleset, tmp_path)
    assert [f.outcome for f in first] == ["downloaded"] * 4
    assert len(server.requests) == 4
    second = sourcedata.fetch(ruleset, tmp_path)
    assert [f.outcome for f in second] == ["cached"] * 4
    assert len(server.requests) == 4
    index = sourcedata.open_index(ruleset, tmp_path)
    assert index.lookup("spdx", "licenseref-lantern-1.0") == "osi-approved"
    pair = "LicenseRef-Tidewater-2.0-only  WITH AdditionRef-Harbor-exception-1.0"
    assert index.lookup("osadl", pair) == "Yes (restricted)"
    assert index.lookup("spdx", "LicenseRef-scancode-unknown") is None
    assert index.is_exception("spdx", "AdditionRef-Harbor-exception-1.0")
    assert not index.is_exception("spdx", "LicenseRef-Lantern-1.0")
    assert not index.is_exception("osadl", "AdditionRef-Harbor-exception-1.0")


def test_fetch_refuses_data_that_does_not_match_its_digest(tmp_path: Path, server: _Server) -> None:
    files = [(f"{server.url}/osadl/copyleft.json", b"other bytes")]
    ruleset = _ruleset({"osadl": _source("osadl-copyleft", files, ("No",))})
    with pytest.raises(sourcedata.SourceDataUnavailable, match="pins"):
        sourcedata.fetch(ruleset, tmp_path)
    assert not any(p.is_file() for p in tmp_path.rglob("*"))


def test_fetch_replaces_a_corrupted_cached_file(tmp_path: Path, server: _Server) -> None:
    ruleset, _ = _fixture_ruleset(server.url)
    [osadl] = [f for f in sourcedata.fetch(ruleset, tmp_path) if f.source == "osadl"]
    osadl.path.write_bytes(b"corrupted")
    with pytest.raises(sourcedata.SourceDataUnavailable, match="no copy of .* with its pinned SHA-256"):
        sourcedata.open_index(ruleset, tmp_path)
    outcomes = {f.url: f.outcome for f in sourcedata.fetch(ruleset, tmp_path)}
    assert outcomes[osadl.url] == "downloaded"
    assert sourcedata.open_index(ruleset, tmp_path).lookup("osadl", "LicenseRef-Lantern-1.0") == "No"


def test_unreachable_data_fails_naming_the_url(tmp_path: Path, server: _Server) -> None:
    files = [(f"{server.url}/missing.json", b"{}")]
    ruleset = _ruleset({"osadl": _source("osadl-copyleft", files, ("No",))})
    with pytest.raises(sourcedata.SourceDataUnavailable, match="missing.json"):
        sourcedata.fetch(ruleset, tmp_path)


def _prefetched(root: Path) -> rs.Ruleset:
    ruleset, served = _fixture_ruleset("https://example.org/data")
    sourcedata.fetch(ruleset, root, download=served.__getitem__)
    return ruleset


def test_missing_data_names_the_fetch_command(tmp_path: Path) -> None:
    ruleset, _ = _fixture_ruleset("https://example.org/data")
    with pytest.raises(sourcedata.SourceDataUnavailable, match="license-classification fetch"):
        sourcedata.open_index(ruleset, tmp_path)


def test_cached_files_follow_the_umask(tmp_path: Path) -> None:
    previous = os.umask(0o022)
    try:
        _prefetched(tmp_path)
    finally:
        os.umask(previous)
    modes = {p.stat().st_mode & 0o777 for p in tmp_path.rglob("*") if p.is_file()}
    assert modes == {0o644}


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads files regardless of their mode")
def test_an_unreadable_cached_file_is_unavailable_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv(sourcedata.CACHE_ENV, raising=False)
    cache = tmp_path / "cache"
    ruleset = _prefetched(cache)
    unreadable = next(p for p in cache.rglob("*") if p.is_file())
    unreadable.chmod(0)
    try:
        with pytest.raises(sourcedata.SourceDataUnavailable, match="cannot be read"):
            sourcedata.open_index(ruleset, cache)
        path = tmp_path / "ruleset.json"
        document = ruleset.to_json()
        document["defaults"].append(helpers.license_default("LicenseRef-scancode-custom"))
        canonical.write(path, document)
        assert cli.main(["--cache-dir", str(cache), "validate", "--ruleset", str(path)]) == cli.EXIT_UNAVAILABLE
        assert "cannot be read" in capsys.readouterr().err
    finally:
        unreadable.chmod(0o644)


def test_values_outside_the_vocabulary_fail(tmp_path: Path) -> None:
    ruleset = _prefetched(tmp_path)
    osadl = ruleset.sources["osadl"]
    narrowed = rs.Source(osadl.title, osadl.format, osadl.version, osadl.data_license, osadl.files, ("Yes", "No"))
    with pytest.raises(sourcedata.SourceDataUnavailable, match="'Yes \\(restricted\\)'"):
        sourcedata.open_index(_ruleset({**ruleset.sources, "osadl": narrowed}), tmp_path)


def _prefetched_with(root: Path, name: str, contents: list[bytes]) -> rs.Ruleset:
    """Return the fixture ruleset, fetched into a cache, with one source's data files replaced by the given bytes."""
    ruleset, served = _fixture_ruleset("https://example.org/data")
    format, _, vocabulary = FIXTURE_FILES[name]
    files = [(f"https://example.org/replaced/{index}.json", data) for index, data in enumerate(contents)]
    served.update(files)
    replaced = _ruleset({**ruleset.sources, name: _source(format, files, vocabulary)})
    sourcedata.fetch(replaced, root, download=served.__getitem__)
    return replaced


def _scancode_element(**fields: object) -> dict[str, object]:
    element: dict[str, object] = {
        "license_key": "lantern",
        "spdx_license_key": "LicenseRef-Lantern-1.0",
        "other_spdx_license_keys": [],
        "is_deprecated": False,
        "is_exception": False,
        "category": "Permissive",
    }
    return {**element, **fields}


MALFORMED_VALUES: dict[str, tuple[str, list[bytes]]] = {
    "osadl list value": ("osadl", [json.dumps({"copyleft": {"LicenseRef-Lantern-1.0": ["No"]}}).encode()]),
    "scancode null and string categories": (
        "scancode",
        [
            json.dumps(
                [_scancode_element(category=None), _scancode_element(license_key="foo", spdx_license_key="LicenseRef-Foo", category="Foo")]
            ).encode()
        ],
    ),
}


@pytest.mark.parametrize(("name", "contents"), MALFORMED_VALUES.values(), ids=MALFORMED_VALUES.keys())
def test_a_value_that_is_not_a_string_makes_the_data_unavailable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], name: str, contents: list[bytes]
) -> None:
    cache = tmp_path / "cache"
    ruleset = _prefetched_with(cache, name, contents)
    with pytest.raises(sourcedata.SourceDataUnavailable, match="not a string"):
        sourcedata.open_index(ruleset, cache)
    path = tmp_path / "ruleset.json"
    document = ruleset.to_json()
    document["defaults"].append(helpers.license_default("LicenseRef-scancode-custom"))
    canonical.write(path, document)
    assert cli.main(["--cache-dir", str(cache), "validate", "--ruleset", str(path)]) == cli.EXIT_UNAVAILABLE
    assert "not a string" in capsys.readouterr().err


def _spdx_files(license: dict[str, object]) -> list[bytes]:
    return [
        json.dumps({"licenses": [{"licenseId": "LicenseRef-Lantern-1.0", **license}]}).encode(),
        json.dumps({"exceptions": [{"licenseExceptionId": "AdditionRef-Harbor-exception-1.0"}]}).encode(),
    ]


def _fsf_files(member: dict[str, object]) -> list[bytes]:
    return [json.dumps({"licenses": {"Lantern": member}}).encode()]


def _fedora_files(toml: bytes) -> list[bytes]:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        info = tarfile.TarInfo("license-data-0.1/data/LicenseRef-Lantern-1.0.toml")
        info.size = len(toml)
        archive.addfile(info, io.BytesIO(toml))
    return [buffer.getvalue()]


def _scancode_files(**fields: object) -> list[bytes]:
    return [json.dumps([_scancode_element(**fields)]).encode()]


MISTYPED_FIELDS: dict[str, tuple[rs.SourceFormat, list[bytes], str]] = {
    "spdx isOsiApproved missing": ("spdx-license-list", _spdx_files({}), "has no 'isOsiApproved'"),
    "spdx isOsiApproved a string": ("spdx-license-list", _spdx_files({"isOsiApproved": "false"}), "not true or false"),
    "fsf identifiers.spdx a string": (
        "fsf-api",
        _fsf_files({"tags": ["libre"], "identifiers": {"spdx": "LicenseRef-Lantern-1.0"}}),
        "not a list",
    ),
    "fsf tags a string": ("fsf-api", _fsf_files({"tags": "libre", "identifiers": {"spdx": ["LicenseRef-Lantern-1.0"]}}), "not a list"),
    "fsf identifiers a list": ("fsf-api", _fsf_files({"tags": ["libre"], "identifiers": ["LicenseRef-Lantern-1.0"]}), "not an object"),
    "fedora status a table": (
        "fedora-license-data",
        _fedora_files(b'[license]\nexpression = "LicenseRef-Lantern-1.0"\nstatus = { allowed = 1 }\n'),
        "not a list",
    ),
    "fedora expression missing": ("fedora-license-data", _fedora_files(b'[license]\nstatus = "allowed"\n'), "no 'expression'"),
    "blue oak id a number": (
        "blue-oak-list",
        [json.dumps({"ratings": [{"name": "Gold", "licenses": [{"id": 1}]}]}).encode()],
        "not a string",
    ),
    "osadl copyleft a list": ("osadl-copyleft", [json.dumps({"copyleft": ["LicenseRef-Lantern-1.0"]}).encode()], "not an object"),
    "scancode is_deprecated a string": ("scancode-licensedb", _scancode_files(is_deprecated="false"), "not true or false"),
    "scancode is_exception a string": ("scancode-licensedb", _scancode_files(is_exception="false"), "not true or false"),
    "scancode other_spdx_license_keys null": (
        "scancode-licensedb",
        _scancode_files(other_spdx_license_keys=None),
        "not a list",
    ),
    "scancode spdx_license_key a number": ("scancode-licensedb", _scancode_files(spdx_license_key=0), "not a string"),
    "scancode other key a number": ("scancode-licensedb", _scancode_files(other_spdx_license_keys=[0]), "not a string"),
    "scancode category missing": (
        "scancode-licensedb",
        [json.dumps([{k: v for k, v in _scancode_element().items() if k != "category"}]).encode()],
        "no 'category'",
    ),
}


@pytest.mark.parametrize(("format", "files", "message"), MISTYPED_FIELDS.values(), ids=MISTYPED_FIELDS.keys())
def test_a_field_of_the_wrong_type_is_a_layout_error(format: rs.SourceFormat, files: list[bytes], message: str) -> None:
    with pytest.raises(sourceformats.SourceFormatError, match=message) as raised:
        sourceformats.read(format, files)
    assert format in str(raised.value)
    if format == "scancode-licensedb":
        with pytest.raises(sourceformats.SourceFormatError, match=message):
            sourceformats.read_exceptions(format, files)


@pytest.mark.parametrize("order", [0, 1])
def test_an_spdx_file_with_both_members_is_a_layout_error(order: int) -> None:
    both = json.dumps({"licenses": [], "exceptions": []}).encode()
    licenses = json.dumps({"licenses": [{"licenseId": "LicenseRef-Lantern-1.0", "isOsiApproved": True}]}).encode()
    files = [both, licenses] if order == 0 else [licenses, both]
    with pytest.raises(sourceformats.SourceFormatError, match="both a licenses and an exceptions member"):
        sourceformats.read("spdx-license-list", files)


def _fedora_archive(files: list[tuple[str, bytes]]) -> list[bytes]:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return [buffer.getvalue()]


LANTERN_TOML = b'[license]\nexpression = "LicenseRef-Lantern-1.0"\nstatus = "allowed"\n'
SPDX_EXCEPTIONS = json.dumps({"exceptions": [{"licenseExceptionId": "AdditionRef-Harbor-exception-1.0"}]}).encode()
DUPLICATE_RECORD_KEYS: dict[str, tuple[rs.SourceFormat, list[bytes]]] = {
    "spdx licenseId": (
        "spdx-license-list",
        [json.dumps({"licenses": [{"licenseId": "LicenseRef-Lantern-1.0", "isOsiApproved": True}] * 2}).encode(), SPDX_EXCEPTIONS],
    ),
    "spdx licenseExceptionId": (
        "spdx-license-list",
        [
            _spdx_files({"isOsiApproved": True})[0],
            json.dumps({"exceptions": [{"licenseExceptionId": "AdditionRef-Harbor-exception-1.0"}] * 2}).encode(),
        ],
    ),
    "fsf-api member name": ("fsf-api", [b'{"licenses": {"Lantern": {"tags": ["libre"]}, "Lantern": {"tags": ["libre"]}}}']),
    "osadl member name": ("osadl-copyleft", [b'{"copyleft": {"LicenseRef-Lantern-1.0": "No", "LicenseRef-Lantern-1.0": "No"}}']),
    "fedora archive file": (
        "fedora-license-data",
        _fedora_archive([("license-data-0.1/data/LicenseRef-Lantern-1.0.toml", LANTERN_TOML)] * 2),
    ),
    "blue oak copyleft version id": (
        "blue-oak-copyleft",
        [json.dumps({"families": {"weak": [{"versions": [{"id": "LicenseRef-Weakling-2.0"}]}] * 2}}).encode()],
    ),
    "blue oak list license id": (
        "blue-oak-list",
        [json.dumps({"ratings": [{"name": "Gold", "licenses": [{"id": "LicenseRef-Lantern-1.0"}]}] * 2}).encode()],
    ),
    "scancode license_key": ("scancode-licensedb", [json.dumps([_scancode_element(), _scancode_element()]).encode()]),
}


@pytest.mark.parametrize(("format", "files"), DUPLICATE_RECORD_KEYS.values(), ids=DUPLICATE_RECORD_KEYS.keys())
def test_a_record_key_that_occurs_twice_is_malformed_data(format: rs.SourceFormat, files: list[bytes]) -> None:
    with pytest.raises(sourceformats.SourceFormatError, match="twice"):
        sourceformats.read(format, files)


def test_license_strings_that_are_not_record_keys_may_repeat() -> None:
    member = {"tags": ["libre"], "identifiers": {"spdx": ["LicenseRef-Lantern-1.0"]}}
    fsf = [json.dumps({"licenses": {"A": member, "B": member}}).encode()]
    assert sourceformats.read("fsf-api", fsf) == {"licenseref-lantern-1.0": "libre"}
    fedora = _fedora_archive([("x/data/a.toml", LANTERN_TOML), ("x/data/b.toml", LANTERN_TOML)])
    assert sourceformats.read("fedora-license-data", fedora) == {"licenseref-lantern-1.0": "allowed"}


def test_scancode_skips_null_and_empty_names() -> None:
    files = _scancode_files(spdx_license_key=None, other_spdx_license_keys=["", None, "LicenseRef-Lantern"])
    assert sourceformats.read("scancode-licensedb", files) == {
        "licenseref-scancode-lantern": "Permissive",
        "licenseref-lantern": "Permissive",
    }


def test_cache_precedence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(sourcedata.CACHE_ENV, str(tmp_path / "from-env"))
    assert sourcedata.cache(tmp_path / "given") == sourcedata.Root(tmp_path / "given", "option")
    assert sourcedata.cache() == sourcedata.Root(tmp_path / "from-env", "environment")
    monkeypatch.setenv(sourcedata.CACHE_ENV, "")
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg-cache"))
    assert sourcedata.cache() == sourcedata.Root(tmp_path / "xdg-cache" / "license-classification" / "sources", "cache")


def test_cache_keeps_versions_apart(tmp_path: Path) -> None:
    ruleset = _prefetched(tmp_path)
    source = ruleset.sources["osadl"]
    other = rs.Source(source.title, source.format, "2", source.data_license, source.files, source.vocabulary)
    assert sourcedata.cached_path(tmp_path, source, source.files[0]) != sourcedata.cached_path(
        tmp_path, other, other.files[0]
    )


@pytest.mark.parametrize(
    ("url", "name"),
    [
        ("https://x.org/a/b.json", "b.json"),
        ("https://x.org/a/b/", "data"),
        ("https://x.org/a//", "data"),
        ("https://x.org", "data"),
        ("https://x.org/a/.", "_"),
        ("https://x.org/a/..json?x=1", "json"),
    ],
)
def test_a_cached_file_is_named_by_the_last_component_of_its_urls_path(tmp_path: Path, url: str, name: str) -> None:
    source = _prefetched(tmp_path).sources["osadl"]
    file = rs.SourceFile(url, source.files[0].sha256)
    expected = tmp_path / source.format / source.version / f"{file.sha256[:16]}-{name}"
    assert sourcedata.cached_path(tmp_path, source, file) == expected


def test_an_unreadable_copy_is_skipped_for_a_matching_copy_in_a_later_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    data = tmp_path / "data"
    ruleset = _prefetched(data / "license-classification" / "sources")
    monkeypatch.setenv("XDG_DATA_DIRS", str(data))
    cache = tmp_path / "cache"
    for source in ruleset.sources.values():
        for file in source.files:
            sourcedata.cached_path(cache, source, file).mkdir(parents=True)
    index = sourcedata.open_index(ruleset, cache)
    assert sorted(index.entries("osadl")) != []
    assert [f.outcome for f in sourcedata.fetch(ruleset, cache)] == ["cached"] * sum(
        len(s.files) for s in ruleset.sources.values()
    )
    monkeypatch.setenv("XDG_DATA_DIRS", str(tmp_path / "none"))
    with pytest.raises(sourcedata.SourceDataUnavailable, match="cannot be read: Is a directory; run"):
        sourcedata.open_index(ruleset, cache)


def _write_ruleset(path: Path, ruleset: rs.Ruleset) -> Path:
    ruleset.write(path)
    return path


def test_cli_fetch_and_validate_use_the_cache_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv(sourcedata.CACHE_ENV, raising=False)
    cache = tmp_path / "cache"
    ruleset = _prefetched(cache)
    path = _write_ruleset(tmp_path / "ruleset.json", ruleset)
    assert cli.main(["--cache-dir", str(cache), "fetch", "--ruleset", str(path)]) == cli.EXIT_OK
    assert "osadl: cached" in capsys.readouterr().out

    document = ruleset.to_json()
    document["defaults"].append(helpers.license_default("LicenseRef-scancode-custom"))
    canonical.write(path, document)
    assert cli.main(["--cache-dir", str(cache), "validate", "--ruleset", str(path)]) == cli.EXIT_OK

    empty = tmp_path / "empty"
    assert cli.main(["--cache-dir", str(empty), "validate", "--ruleset", str(path)]) == cli.EXIT_UNAVAILABLE
    assert "license-classification fetch" in capsys.readouterr().err


def test_cli_fetch_of_an_invalid_ruleset_fails(tmp_path: Path) -> None:
    path = tmp_path / "ruleset.json"
    canonical.write(path, {**helpers.ruleset(), "name": "Not A Name"})
    assert cli.main(["--cache-dir", str(tmp_path), "fetch", "--ruleset", str(path)]) == cli.EXIT_INVALID


def test_a_ruleset_argument_is_a_path_and_never_a_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    assert cli.main(["validate", "--ruleset", "reference"]) == cli.EXIT_INVALID
    assert "reference: the ruleset config given with --ruleset does not exist" in capsys.readouterr().err


def test_reference_ruleset_is_valid_and_canonical() -> None:
    path = configs.reference("ruleset")
    assert canonical.is_canonical(path.read_bytes())
    reference = rs.read(path)
    assert (reference.name, reference.version, reference.defaults) == ("reference", "1.0.0", ())
    assert validate_ruleset(path, sourcedata.open_index) == []
    for name, source in reference.sources.items():
        assert source.data_license != "NOASSERTION", name
        assert all(f.url.startswith("https://") for f in source.files), name


@pytest.mark.network
@pytest.mark.skipif(
    os.environ.get("LICENSE_CLASSIFICATION_NETWORK_TESTS") != "1",
    reason="downloads the reference ruleset's data; set LICENSE_CLASSIFICATION_NETWORK_TESTS=1",
)
def test_reference_ruleset_data_downloads_and_answers(tmp_path: Path) -> None:
    path = configs.reference("ruleset")
    reference = rs.read(path)
    sourcedata.fetch(reference, tmp_path)
    index = sourcedata.open_index(reference, tmp_path)
    assert index.lookup("spdx", "MIT") == "osi-approved"
    assert index.lookup("blue-oak-copyleft", "AGPL-3.0-only") == "network"
    assert index.lookup("scancode", "LicenseRef-scancode-public-domain") == "Public Domain"
    assert index.lookup("fedora", "Apache-2.0 WITH LLVM-exception") == "allowed"

    document = reference.to_json()
    document["defaults"].append(helpers.license_default("MIT", "copyleft", "weak"))
    overriding = tmp_path / "overriding.json"
    canonical.write(overriding, document)
    assert any("'blue-oak-permissive'" in p for p in validate_ruleset(overriding, lambda r: sourcedata.open_index(r, tmp_path)))


def test_download_retries_a_transient_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    class Response(io.BytesIO):
        def __enter__(self) -> "Response":
            return self

        def __exit__(self, *_: object) -> None:
            return None

    def urlopen(request: urllib.request.Request, timeout: float) -> Response:
        calls.append(request.full_url)
        if len(calls) < 3:
            raise urllib.error.URLError("timed out")
        return Response(b"data")

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    def sleep(seconds: float) -> None:
        return None

    monkeypatch.setattr("time.sleep", sleep)
    assert sourcedata.download("https://example.org/a.json") == b"data"
    assert len(calls) == 3


def test_key_splits_at_unicode_white_space_only() -> None:
    assert sourceformats.key(" GPL-2.0-only\t WITH 　Classpath-exception-2.0\n") == (
        "gpl-2.0-only with classpath-exception-2.0"
    )
    assert sourceformats.key("a\u0085b c d") == "a b c d"
    for separator in "\u001c\u001d\u001e\u001f":
        assert sourceformats.key(f"A{separator}B") == f"a{separator}b"


def test_a_truncated_download_is_retried_and_then_fails_fetch_with_status_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    calls: list[str] = []

    class Truncated:
        def __enter__(self) -> "Truncated":
            return self

        def __exit__(self, *_: object) -> None:
            return None

        def read(self) -> bytes:
            raise http.client.IncompleteRead(b"par", 1000)

    def urlopen(request: urllib.request.Request, timeout: float) -> Truncated:
        calls.append(request.full_url)
        return Truncated()

    def sleep(seconds: float) -> None:
        return None

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)
    monkeypatch.setattr("time.sleep", sleep)
    monkeypatch.delenv(sourcedata.CACHE_ENV, raising=False)
    monkeypatch.setenv("XDG_DATA_DIRS", str(tmp_path / "no-data"))
    path = _write_ruleset(tmp_path / "ruleset.json", _prefetched(tmp_path / "elsewhere"))
    assert cli.main(["--cache-dir", str(tmp_path / "cache"), "fetch", "--ruleset", str(path)]) == cli.EXIT_UNAVAILABLE
    assert len(calls) == sourcedata.FETCH_ATTEMPTS
    assert "cannot be downloaded: IncompleteRead(3 bytes read, 1000 more expected)" in capsys.readouterr().err
