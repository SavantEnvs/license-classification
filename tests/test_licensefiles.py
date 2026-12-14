import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest

from license_classification import canonical, configs, licensefiles, patterns
from tests import helpers

REFERENCE = licensefiles.CoreConfig.from_json(helpers.reference_config("core"))


def _core(license_files: Sequence[str]) -> licensefiles.CoreConfig:
    return licensefiles.CoreConfig(tuple(license_files), (), ())

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="compares the decisions with git's")

# Each path is a regular file of one tree; the directories on the paths are the tree's directories.
TREE = [
    "LICENSE",
    "License.md",
    "COPYING.LESSER",
    "LICENSE-MIT.txt",
    "NOTICE",
    "UNLICENSE",
    "EULA.txt",
    "LICENSE.old (copy).txt",
    "my-lib-license",
    "foo.c.license",
    "mit.license",
    "README",
    "license.py",
    "DROITS-D-AUTEUR.txt",
    "LICENSES/Apache-2.0.txt",
    "LICENSES/old/MIT.txt",
    "LICENSES/generate.py",
    "Licences/x.json",
    "src/licenses.c",
    "src/license.go",
    "src/notice/readme.md",
    "src/notice.d/x.txt",
    "src/minizip/LICENSE",
    "src/minizip/LICENSES/Zlib.txt",
    "vendor/json.c/LICENSE",
    "vendor/zlib/licenses/old/MIT.txt",
    "third_party/legal/notices/NOTICE",
    "third_party/legal/readme.md",
    "third_party/legal/NOTICE",
    "License/notes.md",
    "droits_d_auteur.py",
    "droits-d-auteur/x.c",
    "copyright/x.c",
]


def _directories(paths: Sequence[str]) -> list[str]:
    return sorted({d for p in paths for d in patterns.directories(p)})


def _git_tree(root: Path, lines: Sequence[str], paths: Sequence[str]) -> None:
    subprocess.run(["git", "init", "--quiet", str(root)], check=True)
    subprocess.run(["git", "-C", str(root), "config", "core.ignoreCase", "true"], check=True)
    (root / ".gitignore").write_text("".join(f"{line}\n" for line in lines))
    for path in paths:
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text("text\n")


def _git_ignored(root: Path) -> set[str]:
    """Return the files that git ignores, deciding each directory before the files in it."""
    listed = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--others", "--ignored", "--exclude-standard", "-z"],
        capture_output=True,
        check=True,
    ).stdout
    return {p.decode() for p in listed.split(b"\0") if p}


def _git_decisive(root: Path, paths: Sequence[str]) -> dict[str, str | None]:
    """Return, for each path, the pattern by which git check-ignore decides whether it is ignored."""
    completed = subprocess.run(
        ["git", "-C", str(root), "check-ignore", "--stdin", "-z", "--verbose", "--non-matching"],
        input=b"".join(p.encode() + b"\0" for p in paths),
        capture_output=True,
        check=False,
    )
    fields = completed.stdout.split(b"\0")
    found: dict[str, str | None] = {}
    for index in range(0, len(fields) - 1, 4):
        pattern, path = fields[index + 2].decode(), fields[index + 3].decode()
        found[path] = pattern or None
    return found


@needs_git
def test_the_deciding_pattern_is_the_one_git_check_ignore_reports(tmp_path: Path) -> None:
    _git_tree(tmp_path, REFERENCE.license_files, TREE)
    directories = _directories(TREE)
    reported = _git_decisive(tmp_path, [*TREE, *directories])
    tested = licensefiles.LicenseFiles(REFERENCE)

    def deciding(path: str, directory: bool) -> str | None:
        # git reports the pattern of the outermost license directory on the path, which decides everything under it.
        for outer in patterns.directories(path):
            if tested.is_license_directory(outer):
                return patterns.decisive(REFERENCE.license_files, outer, True)
        return patterns.decisive(REFERENCE.license_files, path, directory)

    ours = {p: deciding(p, False) for p in TREE} | {d: deciding(d, True) for d in directories}
    assert ours == reported


@needs_git
@pytest.mark.parametrize(
    "lines",
    [
        REFERENCE.license_files,
        ["licenses/", "!*.py"],
        ["notice", "!*.md"],
        ["*.txt", "!old/", "licenses/**"],
        ["/licenses/", "!licenses/old/"],
        ["licen[cs]e*", "!*/"],
        [*REFERENCE.license_files[:56], "droits[-_.]d[-_.]auteur*", *REFERENCE.license_files[56:]],
    ],
    ids=[
        "reference",
        "negation-after-directory",
        "name-and-directory",
        "re-included-directory",
        "anchored",
        "names-only",
        "reference-with-a-french-name",
    ],
)
def test_license_files_are_the_files_git_would_ignore(tmp_path: Path, lines: Sequence[str]) -> None:
    _git_tree(tmp_path, lines, TREE)
    tested = licensefiles.LicenseFiles(_core(tuple(lines)))
    assert {p for p in TREE if tested.is_license_file(p)} == _git_ignored(tmp_path)


def test_a_file_under_a_license_directory_stays_a_license_file_whatever_follows() -> None:
    tested = licensefiles.LicenseFiles(_core(("licenses/", "!*.py", "!generate.py")))
    assert tested.is_license_directory("LICENSES")
    assert tested.is_license_file("LICENSES/generate.py")
    assert tested.is_license_file("LICENSES/deep/er/generate.py")
    assert not tested.is_license_file("src/generate.py")


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("LICENSE", True),
        ("COPYING.LESSER", True),
        ("LICENSE-MIT.txt", True),
        ("NOTICE", True),
        ("UNLICENSE", True),
        ("EULA.txt", True),
        ("LICENSES/Apache-2.0.txt", True),
        ("LICENSES/generate.py", True),
        ("LICENSE.old (copy).txt", True),
        ("my-lib-license", True),
        ("vendor/json.c/LICENSE", True),
        ("license.py", False),
        ("src/licenses.c", False),
        ("README", False),
        ("src/notice/readme.md", False),
        ("DROITS-D-AUTEUR.txt", False),
        ("License/notes.md", True),
    ],
)
def test_the_reference_core_config(path: str, expected: bool) -> None:
    assert licensefiles.LicenseFiles(REFERENCE).is_license_file(path) is expected


@pytest.mark.parametrize("path", ["LICENSE", "License", "license", "LiCeNsE.TXT", "Licenses/MIT.txt", "COPYING.Lesser"])
def test_patterns_ignore_case(path: str) -> None:
    assert licensefiles.LicenseFiles(REFERENCE).is_license_file(path)


@pytest.mark.parametrize(
    ("directory", "expected"),
    [
        ("LICENSES", True),
        ("licences", True),
        ("License", True),
        ("src/minizip/LICENSES", True),
        ("LICENSES/old", True),
        ("src/notice", False),
        ("third_party/legal", False),
        ("copyright", False),
        ("src", False),
    ],
)
def test_only_the_reference_directory_names_make_license_directories(directory: str, expected: bool) -> None:
    assert licensefiles.LicenseFiles(REFERENCE).is_license_directory(directory) is expected


@pytest.mark.parametrize(
    ("path", "owner"),
    [
        ("LICENSE", ""),
        ("LICENSES/MIT.txt", ""),
        ("LICENSES/old/MIT.txt", ""),
        ("src/minizip/LICENSE", "src/minizip"),
        ("src/minizip/LICENSES/Zlib.txt", "src/minizip"),
        ("vendor/zlib/licenses/old/MIT.txt", "vendor/zlib"),
        ("third_party/legal/notices/NOTICE", "third_party/legal/notices"),
        ("third_party/legal/NOTICE", "third_party/legal"),
    ],
)
def test_a_license_file_belongs_to_the_nearest_directory_that_is_not_a_license_directory(path: str, owner: str) -> None:
    assert licensefiles.LicenseFiles(REFERENCE).owner(path) == owner


def test_license_directories_follow_from_the_patterns_alone() -> None:
    french = licensefiles.LicenseFiles(_core(("licence", "droits/")))
    assert french.is_license_directory("pkg/droits")
    assert french.owner("pkg/droits/auteur.txt") == "pkg"
    assert not french.is_license_directory("pkg/licenses")
    assert french.owner("pkg/licenses/MIT.txt") == "pkg/licenses"


def test_the_reference_core_config_has_the_stated_digest() -> None:
    record = helpers.record(helpers.reference_config("core"))
    assert record["sha256"] == "d26fe7fed97c736fd69b179caad3ce9080501aed2603c070c4df71b574a20257"
    assert canonical.is_canonical(configs.reference("core").read_bytes())


def test_a_name_inserted_before_the_first_negated_pattern_keeps_the_negations() -> None:
    lines = list(REFERENCE.license_files)
    first = next(i for i, line in enumerate(lines) if line.startswith("!"))
    assert lines[first] == "!*/" and first == 56
    tested = licensefiles.LicenseFiles(_core((*lines[:first], "droits[-_.]d[-_.]auteur*", *lines[first:])))
    assert tested.is_license_file("DROITS-D-AUTEUR.txt")
    assert not tested.is_license_file("droits_d_auteur.py")
    assert not tested.is_license_directory("droits-d-auteur")
    appended = licensefiles.LicenseFiles(_core((*lines, "droits[-_.]d[-_.]auteur*")))
    assert appended.is_license_file("droits_d_auteur.py")


# A root with the declaring files of several layouts, and files that look like them but declare nothing.
DECLARING_TREE = [
    "LICENSE",
    "COPYING.LESSER",
    "NOTICE",
    "README.md",
    "readme.rst",
    "README",
    "README-LICENSE",
    "LICENSES/MIT.txt",
    "LICENSES/old/BSD-3-Clause.txt",
    "package.json",
    "Cargo.toml",
    "foo.gemspec",
    "LICENSE-THIRD-PARTY",
    "THIRD_PARTY_LICENSES.md",
    "3rdparty-licenses.txt",
    "ThirdPartyNotices.txt",
    "LICENSE-binary",
    "NOTICE-binary.txt",
    "DEPENDENCIES",
    "package-lock.json",
    "requirements.txt",
    "license.py",
    "docs/README.md",
    "docs/licence.txt",
    "src/package.json",
    "src/minizip/LICENSE",
    "readme/index.md",
    "readme-assets/LICENSE",
    "third-party-licenses/zlib.txt",
    "third-party-licenses/LICENSE",
    "licenses-binary/LICENSE-bison.txt",
    "3rdparty/LICENSE",
    "NOTICES.txt",
    "THIRD-PARTY-NOTICES",
    "LICENSES/third_party/zlib.txt",
    "LICENSES/3rdparty/COPYING",
    "LICENSES/notices/x.txt",
    "LICENSES/dependencies.txt",
]


def _declarations(core: licensefiles.CoreConfig, paths: Sequence[str]) -> dict[str, tuple[str, str]]:
    tested = licensefiles.DeclaringFiles(core)
    found = {p: tested.row(p) for p in paths}
    return {p: d for p, d in found.items() if d is not None}


def test_the_reference_core_config_selects_the_declaring_files_at_the_root() -> None:
    assert _declarations(REFERENCE, DECLARING_TREE) == {
        "LICENSE": ("license", "licen[cs]e"),
        "COPYING.LESSER": ("license", "copying[-_.]?*"),
        "NOTICE": ("license", "notice"),
        "README.md": ("readme", "/readme[-_.]?*"),
        "readme.rst": ("readme", "/readme[-_.]?*"),
        "README": ("readme", "/readme"),
        "README-LICENSE": ("license", "?*[-_.]licen[cs]e"),
        "LICENSES/MIT.txt": ("license", "licenses/"),
        "LICENSES/old/BSD-3-Clause.txt": ("license", "licenses/"),
        "package.json": ("manifest", "/package.json"),
        "Cargo.toml": ("manifest", "/cargo.toml"),
        "foo.gemspec": ("manifest", "/*.gemspec"),
    }


@pytest.mark.parametrize(
    "path",
    [
        "LICENSE-THIRD-PARTY",
        "THIRD_PARTY_LICENSES.md",
        "3rdparty-licenses.txt",
        "ThirdPartyNotices.txt",
        "LICENSE-binary",
        "NOTICE-binary.txt",
        "DEPENDENCIES",
        "NOTICES.txt",
        "THIRD-PARTY-NOTICES",
        "third-party-licenses/LICENSE",
        "licenses-binary/LICENSE-bison.txt",
        "3rdparty/LICENSE",
        "LICENSES/third_party/zlib.txt",
        "LICENSES/3rdparty/COPYING",
        "LICENSES/notices/x.txt",
        "LICENSES/dependencies.txt",
        "readme/index.md",
        "readme-assets/LICENSE",
    ],
)
def test_the_reference_core_config_excludes_the_listings_of_bundled_components(path: str) -> None:
    tested = licensefiles.DeclaringFiles(REFERENCE)
    assert tested.excluded(path)
    assert tested.row(path) is None


def test_an_excluded_root_license_file_would_otherwise_declare() -> None:
    core = licensefiles.CoreConfig(REFERENCE.license_files, (), REFERENCE.manifests)
    assert _declarations(core, ["LICENSE-THIRD-PARTY"]) == {"LICENSE-THIRD-PARTY": ("license", "licen[cs]e[-_.]?*")}


def test_an_excluded_directory_takes_every_file_under_it() -> None:
    tested = licensefiles.DeclaringFiles(REFERENCE)
    assert tested.declaring.decisive("third-party-licenses", True) == "!*third[-_.]party*"
    assert tested.declaring.decisive("third-party-licenses/LICENSE", False) is None
    assert tested.excluded("third-party-licenses/LICENSE")
    assert tested.excluded("LICENSES/third_party/deep/er/MIT.txt")
    root_licenses = licensefiles.CoreConfig(REFERENCE.license_files, ("!*third[-_.]party*",), ())
    assert _declarations(root_licenses, ["LICENSES/third_party/zlib.txt"]) == {}
    without = licensefiles.CoreConfig(REFERENCE.license_files, (), ())
    assert _declarations(without, ["LICENSES/third_party/zlib.txt"]) == {
        "LICENSES/third_party/zlib.txt": ("license", "licenses/")
    }


@pytest.mark.parametrize("directory", ["LICENSES", "licenses", "Licences", "license", "LICENCE"])
def test_a_root_license_directory_of_any_case_stays_declaring_beside_the_exclusions(directory: str) -> None:
    tested = licensefiles.DeclaringFiles(REFERENCE)
    assert not tested.excluded(f"{directory}/MIT.txt")
    assert _declarations(REFERENCE, [f"{directory}/MIT.txt", f"{directory}/third-party/zlib.txt"]) == {
        f"{directory}/MIT.txt": ("license", f"{directory.lower()}/")
    }


def test_a_directory_named_like_a_readme_declares_nothing() -> None:
    tested = licensefiles.DeclaringFiles(REFERENCE)
    assert tested.declaring.decisive("readme", True) == "!/readme/"
    assert not tested.declaring.selects_file("readme/index.md")
    assert tested.declaring.decisive("NOTICE", False) is None
    assert not tested.excluded("NOTICE")


def _git_excluded(root: Path, paths: Sequence[str]) -> set[str]:
    """Return the files that git decides, or decides a directory on whose path, by a negated pattern."""
    reported = _git_decisive(root, [*paths, *_directories(paths)])

    def negated(path: str) -> bool:
        return (reported[path] or "").startswith("!")

    return {p for p in paths if negated(p) or any(negated(d) for d in patterns.directories(p))}


@needs_git
def test_the_excluded_files_are_those_git_decides_by_a_negated_pattern(tmp_path: Path) -> None:
    _git_tree(tmp_path, REFERENCE.declaring_files, DECLARING_TREE)
    tested = licensefiles.DeclaringFiles(REFERENCE)
    excluded = {p for p in DECLARING_TREE if tested.excluded(p)}
    assert excluded == _git_excluded(tmp_path, DECLARING_TREE)
    assert "LICENSES/MIT.txt" not in excluded and "third-party-licenses/zlib.txt" in excluded


def test_the_first_row_that_makes_a_file_declaring_gives_its_kind_and_pattern() -> None:
    core = licensefiles.CoreConfig(("licen[cs]e*",), ("/readme*", "/license.md"), ("/license.md",))
    assert _declarations(core, ["LICENSE.md", "README", "license.md"]) == {
        "LICENSE.md": ("license", "licen[cs]e*"),
        "README": ("readme", "/readme*"),
        "license.md": ("license", "licen[cs]e*"),
    }
    readme_first = licensefiles.CoreConfig((), ("/notes.txt",), ("/notes.txt",))
    assert _declarations(readme_first, ["notes.txt"]) == {"notes.txt": ("readme", "/notes.txt")}


def test_a_referred_file_is_of_kind_license_when_it_is_a_license_file_anywhere() -> None:
    tested = licensefiles.DeclaringFiles(REFERENCE)
    assert tested.referred_kind("vendor/zlib/LICENSE") == ("license", "licen[cs]e")
    assert tested.referred_kind("docs/LICENSES/MIT.txt") == ("license", "licenses/")
    assert tested.referred_kind("GNU_GPL-2.0") == ("reference", None)
    assert tested.referred_kind("png.h") == ("reference", None)


def test_a_core_config_can_make_a_file_below_the_root_declaring() -> None:
    lines = list(REFERENCE.declaring_files)
    first = next(i for i, line in enumerate(lines) if line.startswith("!"))
    patterns_inserted = (*lines[:first], "/docs/licen[cs]e.txt", *lines[first:])
    core = licensefiles.CoreConfig(REFERENCE.license_files, patterns_inserted, REFERENCE.manifests)
    assert _declarations(core, ["docs/licence.txt", "docs/README.md"]) == {
        "docs/licence.txt": ("readme", "/docs/licen[cs]e.txt")
    }


@needs_git
@pytest.mark.parametrize("member", ["declaring_files", "manifests"])
def test_the_declaring_and_manifest_lists_select_the_files_git_would_ignore(tmp_path: Path, member: str) -> None:
    lines: tuple[str, ...] = getattr(REFERENCE, member)
    _git_tree(tmp_path, lines, DECLARING_TREE)
    selection = licensefiles.Selection(lines)
    assert {p for p in DECLARING_TREE if selection.selects_file(p)} == _git_ignored(tmp_path)
    reported = _git_decisive(tmp_path, DECLARING_TREE)
    selected = {p: selection.selecting_pattern(p) for p in DECLARING_TREE if selection.selects_file(p)}
    assert selected == {p: reported[p] for p in selected}


@needs_git
def test_a_path_with_a_newline_in_a_directory_name_is_matched_as_git_matches_it(tmp_path: Path) -> None:
    paths = ["a\nb/LICENSE", "a\nb/c\nd/notes.txt", "ab/LICENSE", "x/y\nz.txt"]
    lines = ["licen[cs]e", "**/c*d/", "x/**/*.txt"]
    _git_tree(tmp_path, lines, paths)
    tested = licensefiles.LicenseFiles(_core(tuple(lines)))
    selected = {p for p in paths if tested.is_license_file(p)}
    assert selected == {"a\nb/LICENSE", "a\nb/c\nd/notes.txt", "ab/LICENSE", "x/y\nz.txt"}
    assert selected == _git_ignored(tmp_path)


@needs_git
def test_a_pattern_that_ends_in_an_escaped_backslash_and_a_space_is_invalid(tmp_path: Path) -> None:
    pattern = "abc\\\\ "
    assert patterns.problem(pattern, negation=False) == (
        "ends with a space, which the .gitignore format drops; write it as '\\ '"
    )
    assert patterns.problem("abc\\ ", negation=False) is None
    assert patterns.problem("abc\\\\\\ ", negation=False) is None
    _git_tree(tmp_path, [pattern], [])
    (tmp_path / "abc\\").write_text("x\n")
    (tmp_path / "abc\\ ").write_text("x\n")
    assert _git_ignored(tmp_path) == {"abc\\"}


def test_pathspec_marks_the_directory_part_of_its_expressions() -> None:
    """The test of whether a pattern matches a path itself reads this group of pathspec's expressions."""
    for body in ("a", "a/b", "*.c", "a/**/b", "/a"):
        expression = patterns.regex(body)
        assert expression is not None and "ps_d" in expression.groupindex, body
    assert patterns.matches_itself("notice", "src/notice", True)
    assert not patterns.matches_itself("notice", "src/notice/readme.md", False)
    assert patterns.matches_itself("x/**", "x/a/b", False)
