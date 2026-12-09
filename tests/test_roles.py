from pathlib import Path

import pytest

from license_classification import roles

FIXTURE = Path(__file__).parent / "fixtures" / "tiny-project"


def _role(path: str, others: tuple[str, ...] = (), submodules: tuple[str, ...] = ()) -> roles.Assignment:
    return roles.assign([path, *others], submodules)[path]


@pytest.mark.parametrize(
    ("path", "role", "pattern"),
    [
        ("third_party/zlib/inflate.c", "vendored", "'third_party'"),
        ("src/vendor/x/y.go", "vendored", "'vendor'"),
        ("deps/lua/lua.c", "vendored", "'deps'"),
        ("node_modules/left-pad/index.js", "vendored", "'node_modules'"),
        ("tests/helper.c", "test", "'tests'"),
        ("src/foo/testdata/input.bin", "test", "'testdata'"),
        ("fuzz/png_corpus/seed", "test", "'*_corpus'"),
        ("docs/guide.md", "docs", "'docs'"),
        ("examples/hello.c", "example", "'examples'"),
        ("cmake/FindFoo.cmake", "build", "'cmake'"),
        ("scripts/release.sh", "build", "'scripts'"),
        (".github/workflows/ci.yml", "build", "'.github'"),
        ("fonts/Sans.ttf", "assets", "'fonts'"),
        ("contrib/tool/main.c", "unclear", "'contrib'"),
    ],
)
def test_directory_rules(path: str, role: str, pattern: str) -> None:
    assignment = _role(path)
    assert assignment.role == role
    assert pattern in assignment.reason


@pytest.mark.parametrize(
    ("path", "role"),
    [
        ("config.guess", "build"),
        ("build-aux/ltmain.sh", "build"),
        ("m4/ax_check.m4", "build"),
        ("src/FindThing.cmake", "build"),
        ("src/logo.png", "assets"),
        ("win32/Makefile.gcc", "build"),
        ("CMakeLists.txt", "build"),
        ("src/rules.mk", "build"),
        ("main.c", "project"),
        ("src/main.c", "project"),
    ],
)
def test_file_rules_and_the_project_default(path: str, role: str) -> None:
    assert _role(path).role == role


def test_root_only_rules_do_not_apply_deeper() -> None:
    assert _role("src/scripts/init.lua").role == "project"
    assert _role("src/ci/x.c").role == "project"


def test_the_outermost_matching_directory_decides() -> None:
    assert _role("third_party/foo/tests/a.c").role == "vendored"
    assert _role("tests/third_party/foo/a.c").role == "test"
    assert _role("docs/examples/a.c").role == "docs"


def test_a_nested_license_inside_project_code_is_unclear() -> None:
    files = ("src/minizip/unzip.c", "src/minizip/LICENSE", "src/main.c", "LICENSE")
    assigned = roles.assign(files)
    assert assigned["src/minizip/unzip.c"].role == "unclear"
    assert assigned["src/minizip/LICENSE"].role == "unclear"
    assert "src/minizip/LICENSE" in assigned["src/minizip/unzip.c"].reason
    assert assigned["src/main.c"].role == "project"
    assert assigned["LICENSE"] == roles.Assignment("project", "at the root of the tree")


def test_a_nested_license_does_not_override_a_directory_rule() -> None:
    files = ("vendor/bsd/LICENSE", "vendor/bsd/lib.c", "tests/data/COPYING", "tests/data/x")
    assigned = roles.assign(files)
    assert assigned["vendor/bsd/lib.c"].role == "vendored"
    assert assigned["tests/data/x"].role == "test"


def test_an_outer_nested_license_wins_over_an_inner_rule() -> None:
    assert _role("src/minizip/test/a.c", ("src/minizip/LICENSE",)).role == "unclear"


def test_a_license_directory_belongs_to_its_parent() -> None:
    assert _role("LICENSES/MIT.txt").role == "project"
    assert _role("pkg/a/main.c", ("pkg/a/LICENSES/MIT.txt",)).role == "unclear"


def test_submodules_are_vendored() -> None:
    assignment = _role("lib/zstd/zstd.c", ("lib/zstd/LICENSE",), submodules=("lib/zstd",))
    assert assignment == roles.Assignment("vendored", "under lib/zstd/, " + roles.SUBMODULE_REASON)


@pytest.mark.parametrize(
    "name",
    ["LICENSE", "LICENSE.txt", "license.md", "COPYING", "COPYING.LESSER", "LICENSE-APACHE", "MIT-LICENSE", "NOTICE",
     "COPYRIGHT", "UNLICENSE", "PATENTS", "LICENSES/GPL-2.0.txt", "src/LICENCE"],
)
def test_license_files_are_recognized(name: str) -> None:
    assert roles.is_license_file(name)


@pytest.mark.parametrize("name", ["license.c", "src/license/check.py", "README.md", "licensed.txt", "notices.go", "LICENSE\n"])
def test_other_files_are_not_license_files(name: str) -> None:
    assert not roles.is_license_file(name)


def test_fixture_roles() -> None:
    paths = sorted(str(p.relative_to(FIXTURE)) for p in FIXTURE.rglob("*") if p.is_file())
    assigned = {path: a.role for path, a in roles.assign(paths, ("lib/zstd",)).items()}
    assert assigned == {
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
