from pathlib import Path

import pytest

from license_classification import canonical, cli, configs, licensefiles, patterns, roles, schema
from tests import helpers

FIXTURE = Path(__file__).parent / "fixtures" / "tiny-project"
EXAMPLE = Path(__file__).parent.parent / "examples" / "roles" / "conventional.json"
REFERENCE_CORE = licensefiles.LicenseFiles(licensefiles.CoreConfig.from_json(helpers.reference_config("core")))


def _roles_file(*rules: dict[str, str]) -> roles.RolesFile:
    return roles.RolesFile.from_json({"schema_version": 1, "name": "test", "version": "1", "rules": list(rules)})


def _rule(pattern: str, role: str, reason: str = "a reason") -> dict[str, str]:
    return {"pattern": pattern, "role": role, "reason": reason}


def _kind(kind: str, role: str, reason: str = "a reason") -> dict[str, str]:
    return {"kind": kind, "role": role, "reason": reason}


def _assign(
    paths: list[str], *rules: dict[str, str], submodules: tuple[str, ...] = ()
) -> dict[str, roles.Assignment]:
    return roles.assign(paths, submodules, _roles_file(*rules), REFERENCE_CORE)


def _conventional() -> roles.RolesFile:
    return roles.RolesFile.from_json(configs.read("roles", EXAMPLE))


def _fixture_paths() -> list[str]:
    return sorted(str(p.relative_to(FIXTURE)) for p in FIXTURE.rglob("*") if p.is_file())


@pytest.mark.parametrize(
    ("pattern", "path", "directory", "expected"),
    [
        ("vendor/", "src/vendor", True, True),
        ("vendor/", "src/vendor", False, False),
        ("/scripts/", "scripts", True, True),
        ("/scripts/", "src/scripts", True, False),
        ("doc/man", "doc/man", True, True),
        ("doc/man", "src/doc/man", True, False),
        ("*.png", "img/logo.png", False, True),
        ("*.png", "img", True, False),
        ("a/**/b", "a/x/y/b", False, True),
        ("a/**/b", "a/b", False, True),
        ("x/**", "x/y/z", False, True),
        ("x/**", "x", True, False),
        ("**/x", "p/q/x", True, True),
        ("licen[cs]e", "Licence", False, True),
        ("notice", "src/notice/readme.md", False, False),
        ("*/", "src", True, True),
        ("\\#x", "#x", False, True),
    ],
)
def test_a_pattern_matches_a_path_itself_as_git_does(pattern: str, path: str, directory: bool, expected: bool) -> None:
    assert patterns.matches_itself(pattern, path, directory) is expected


@pytest.mark.parametrize(
    ("pattern", "reason"),
    [
        ("", "is empty"),
        ("Vendor/", "capital letter"),
        ("!vendor/", "starts with '!'"),
        ("#vendor", "starts with '#'"),
        ("vendor ", "ends with a space"),
        ("[z-a]", "not a pattern of the .gitignore format"),
        ("vendor\\", "not a pattern of the .gitignore format"),
    ],
)
def test_invalid_patterns_are_rejected(pattern: str, reason: str) -> None:
    problem = patterns.problem(pattern, negation=False)
    assert problem is not None and reason in problem


def test_only_the_core_config_accepts_negated_patterns() -> None:
    assert patterns.problem("!*.c", negation=True) is None
    assert patterns.problem("!*.c", negation=False) is not None
    assert patterns.problem("!", negation=True) == "is empty"
    assert patterns.problem("vendor\\ ", negation=False) is None


def test_the_last_matching_rule_wins_whatever_the_depth() -> None:
    paths = ["tests/vendor/helper.c", "vendor/zlib/tests/infcover.c"]
    tests_first = _assign(paths, _rule("tests/", "test"), _rule("vendor/", "vendored"))
    vendor_first = _assign(paths, _rule("vendor/", "vendored"), _rule("tests/", "test"))
    assert {p: a.role for p, a in tests_first.items()} == {p: "vendored" for p in paths}
    assert {p: a.role for p, a in vendor_first.items()} == {p: "test" for p in paths}


def test_the_example_of_the_assignment() -> None:
    paths = [
        "LICENSE",
        "src/main.c",
        "img/logo.png",
        "tests/logo.png",
        "src/minizip/LICENSE",
        "src/minizip/unzip.c",
        "vendor/zlib/LICENSE",
        "vendor/zlib/inflate.c",
        "vendor/zlib/tests/infcover.c",
        "tests/vendor/helper.c",
        "vendor/zlib/README.md",
    ]
    assigned = _assign(
        paths,
        _rule("*.png", "assets"),
        _kind("license-file", "unclear"),
        _rule("vendor/", "vendored"),
        _rule("tests/", "test"),
        _rule("*.md", "docs"),
    )
    assert {p: a.role for p, a in assigned.items()} == {
        "LICENSE": "project",
        "src/main.c": "project",
        "img/logo.png": "assets",
        "tests/logo.png": "test",
        "src/minizip/LICENSE": "unclear",
        "src/minizip/unzip.c": "unclear",
        "vendor/zlib/LICENSE": "vendored",
        "vendor/zlib/inflate.c": "vendored",
        "vendor/zlib/tests/infcover.c": "test",
        "tests/vendor/helper.c": "test",
        "vendor/zlib/README.md": "docs",
    }


def test_reasons_name_the_rule_and_where_it_matched() -> None:
    paths = ["Vendor/zlib/inflate.c", "src/Logo.PNG", "lib/zstd/zstd.c", "src/minizip/unzip.c", "src/minizip/LICENSE"]
    assigned = _assign(
        paths,
        _rule("vendor/", "vendored", "third-party code"),
        _rule("*.png", "assets", "an image"),
        _kind("submodule", "vendored", "a git submodule"),
        _kind("license-file", "unclear", "a nested license"),
        submodules=("/lib/zstd/",),
    )
    nested = "under src/minizip/, which has its own license file 'src/minizip/LICENSE': a nested license"
    assert {p: a.reason for p, a in assigned.items()} == {
        "Vendor/zlib/inflate.c": "under Vendor/, which matches 'vendor/': third-party code",
        "src/Logo.PNG": "named 'Logo.PNG', which matches '*.png': an image",
        "lib/zstd/zstd.c": "under lib/zstd/, a git submodule",
        "src/minizip/unzip.c": nested,
        "src/minizip/LICENSE": nested,
    }


def test_a_directory_rule_names_the_outermost_matching_directory() -> None:
    assigned = _assign(["vendor/a/vendor/b.c"], _rule("vendor/", "vendored"))
    assert assigned["vendor/a/vendor/b.c"].reason.startswith("under vendor/, ")


def test_no_rule_gives_the_project_role() -> None:
    assigned = _assign(["main.c", "src/main.c"])
    assert assigned == {
        "main.c": roles.Assignment("project", "at the root of the tree"),
        "src/main.c": roles.Assignment("project", "under no directory whose location gives it another role"),
    }


@pytest.mark.parametrize(
    ("license_file", "path", "expected"),
    [
        ("LICENSE", "src/main.c", "project"),
        ("LICENSES/MIT.txt", "src/main.c", "project"),
        ("LICENSES/old/MIT.txt", "src/main.c", "project"),
        ("src/minizip/LICENSE", "src/minizip/unzip.c", "unclear"),
        ("src/minizip/LICENSES/Zlib.txt", "src/minizip/unzip.c", "unclear"),
        ("src/minizip/LICENSES/Zlib.txt", "src/main.c", "project"),
        ("vendor/zlib/licenses/old/MIT.txt", "vendor/zlib/inflate.c", "unclear"),
        ("vendor/zlib/licenses/old/MIT.txt", "vendor/other.c", "project"),
        ("third_party/legal/notices/NOTICE", "third_party/legal/notices/x.c", "unclear"),
        ("third_party/legal/notices/NOTICE", "third_party/legal/x.c", "project"),
        ("src/notice/readme.md", "src/notice/x.c", "project"),
        ("pkg/a/b/COPYING", "pkg/a/b/c/d.c", "unclear"),
    ],
)
def test_a_license_file_rule_matches_the_files_of_the_directory_it_belongs_to(
    license_file: str, path: str, expected: str
) -> None:
    assigned = _assign([license_file, path], _kind("license-file", "unclear"))
    assert assigned[path].role == expected


def test_the_outermost_directory_with_its_own_license_file_is_named() -> None:
    paths = ["pkg/LICENSE", "pkg/sub/COPYING", "pkg/sub/LICENSE", "pkg/sub/x.c"]
    assigned = _assign(paths, _kind("license-file", "unclear", "nested"))
    assert assigned["pkg/sub/x.c"].reason == "under pkg/, which has its own license file 'pkg/LICENSE': nested"


def test_a_license_directory_is_decided_by_the_core_config() -> None:
    french = licensefiles.LicenseFiles(licensefiles.CoreConfig(("licence", "droits/"), (), ()))
    paths = ["pkg/droits/auteur.txt", "pkg/main.c", "other/licenses/MIT.txt", "other/x.c"]
    assigned = roles.assign(paths, (), _roles_file(_kind("license-file", "unclear")), french)
    assert assigned["pkg/main.c"].role == "unclear"
    assert assigned["other/x.c"].role == "project"


def test_a_submodule_rule_matches_only_declared_submodules() -> None:
    assigned = _assign(
        ["lib/zstd/zstd.c", "lib/other/a.c", "lib/zstd2/b.c"], _kind("submodule", "vendored"), submodules=("lib/zstd",)
    )
    assert {p: a.role for p, a in assigned.items()} == {
        "lib/zstd/zstd.c": "vendored",
        "lib/other/a.c": "project",
        "lib/zstd2/b.c": "project",
    }


def test_the_reference_roles_file_makes_every_file_project() -> None:
    reference = roles.RolesFile.from_json(helpers.reference_config("roles"))
    assigned = roles.assign(_fixture_paths(), ("lib/zstd",), reference, REFERENCE_CORE)
    assert {a.role for a in assigned.values()} == {"project"}
    digest = helpers.record(helpers.reference_config("roles"))["sha256"]
    assert digest == "f5b1340d645159702700433e1a3ca590143698ee9b6e4fa5fb9f923b4c69ace0"


def test_the_example_roles_file_gives_the_fixture_its_roles() -> None:
    assert canonical.loads(EXAMPLE.read_bytes())["name"] == "conventional"
    assigned = roles.assign(_fixture_paths(), ("lib/zstd",), _conventional(), REFERENCE_CORE)
    assert {path: a.role for path, a in assigned.items()} == {
        ".gitmodules": "project",
        "LICENSE": "project",
        "README.md": "project",
        "docs/guide.md": "docs",
        "extras/weird/LICENSE": "unclear",
        "lib/zstd/LICENSE": "vendored",
        "src/main.c": "project",
        "src/minizip/LICENSE": "unclear",
        "src/minizip/unzip.c": "unclear",
        "src/odd.c": "project",
        "tests/helper.c": "test",
        "vendor/bsdlib/LICENSE": "vendored",
        "vendor/bsdlib/lib.c": "vendored",
    }


@pytest.mark.parametrize(
    ("path", "role"),
    [
        ("third_party/zlib/inflate.c", "vendored"),
        ("src/vendor/x/y.go", "vendored"),
        ("node_modules/left-pad/index.js", "vendored"),
        ("tests/helper.c", "test"),
        ("src/foo/testdata/input.bin", "test"),
        ("fuzz/png_corpus/seed", "test"),
        ("docs/guide.md", "docs"),
        ("examples/hello.c", "example"),
        ("cmake/FindFoo.cmake", "build"),
        ("scripts/release.sh", "build"),
        ("src/scripts/init.lua", "project"),
        (".github/workflows/ci.yml", "build"),
        ("fonts/Sans.ttf", "assets"),
        ("contrib/tool/main.c", "unclear"),
        ("config.guess", "build"),
        ("win32/Makefile.gcc", "build"),
        ("CMakeLists.txt", "build"),
        ("src/logo.png", "assets"),
        ("tests/logo.png", "test"),
        ("vendor/zlib/Makefile", "vendored"),
        ("third_party/foo/tests/a.c", "test"),
        ("vendor/contrib/a.c", "vendored"),
        ("src/main.c", "project"),
    ],
)
def test_the_example_roles_file_follows_its_documented_order(path: str, role: str) -> None:
    assert roles.assign([path], (), _conventional(), REFERENCE_CORE)[path].role == role


def test_the_example_roles_file_validates_with_the_cli(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(["validate", f"--roles={EXAMPLE}"]) == cli.EXIT_OK
    assert capsys.readouterr().out == f"{EXAMPLE}: valid\n"


@pytest.mark.parametrize(
    "rule",
    [
        {"pattern": "vendor/", "role": "library", "reason": "r"},
        {"pattern": "vendor/", "kind": "submodule", "role": "vendored", "reason": "r"},
        {"kind": "directory", "role": "vendored", "reason": "r"},
        {"pattern": "vendor/", "role": "vendored"},
        {"pattern": "vendor/", "role": "vendored", "reason": ""},
    ],
)
def test_the_roles_schema_keeps_roles_and_rule_kinds_closed(rule: dict[str, str]) -> None:
    document = {"schema_version": 1, "name": "x", "version": "1", "rules": [rule]}
    assert schema.problems("roles", document) != []
