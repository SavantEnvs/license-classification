"""The role of each file of a snapshot, inferred from its location by one ordered table of rules.

A file takes the role of the outermost directory of its path that a rule matches; where rules match the same
directory, the earlier rule in the table wins. A directory that no rule matches but that holds its own license file
makes the code under it unclear. A file under no matched directory takes the role of the first file rule its name
matches, and otherwise the project role.
"""

import fnmatch
import posixpath
import re
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from typing import Literal

from license_classification.evidence import Role

Scope = Literal["anywhere", "root"]


@dataclass(frozen=True)
class DirectoryRule:
    """Directories whose name matches one of the patterns hold code of the given role."""

    role: Role
    patterns: tuple[str, ...]
    scope: Scope
    reason: str


@dataclass(frozen=True)
class FileRule:
    """Files whose name matches one of the patterns have the given role."""

    role: Role
    patterns: tuple[str, ...]
    reason: str


@dataclass(frozen=True)
class Assignment:
    """The role of a file and why it has it."""

    role: Role
    reason: str


# Patterns are fnmatch patterns over one lowercase path segment. A pattern that is ambiguous deeper in a tree, such
# as scripts/ or ci/, applies only at the root, so that code shipped from a nested directory of that name keeps the
# project role.
DIRECTORY_RULES: tuple[DirectoryRule, ...] = (
    DirectoryRule(
        "vendored",
        (
            "third_party",
            "third-party",
            "thirdparty",
            "3rdparty",
            "3rd_party",
            "3rd-party",
            "vendor",
            "vendored",
            "external",
            "externals",
            "extern",
            "deps",
            "bundled",
            "node_modules",
        ),
        "anywhere",
        "a directory of third-party code",
    ),
    DirectoryRule(
        "test",
        (
            "test",
            "tests",
            "testdata",
            "test_data",
            "test-data",
            "testing",
            "__tests__",
            "corpus",
            "corpora",
            "*_corpus",
            "*-corpus",
        ),
        "anywhere",
        "a directory of tests, test data, or fuzzing corpora",
    ),
    DirectoryRule("docs", ("doc", "docs", "documentation", "man"), "anywhere", "a directory of documentation"),
    DirectoryRule("example", ("example", "examples", "sample", "samples"), "anywhere", "a directory of examples"),
    DirectoryRule("build", ("cmake", "m4", "build-aux"), "anywhere", "a directory of build-system modules"),
    DirectoryRule(
        "build",
        ("scripts", "ci", ".ci", ".github", ".circleci", ".gitlab", ".buildkite", ".azure-pipelines"),
        "root",
        "a top-level directory of build, release, or continuous-integration tooling",
    ),
    DirectoryRule("assets", ("assets", "fonts", "font"), "anywhere", "a directory of fonts or other data files"),
    DirectoryRule(
        "unclear",
        ("contrib",),
        "anywhere",
        "a directory of contributed code, which a project may ship, bundle from elsewhere, or not build at all",
    ),
)

FILE_RULES: tuple[FileRule, ...] = (
    FileRule(
        "build",
        (
            "configure",
            "config.guess",
            "config.sub",
            "ltmain.sh",
            "install-sh",
            "depcomp",
            "missing",
            "compile",
            "ar-lib",
            "test-driver",
            "mkinstalldirs",
            "ylwrap",
            "py-compile",
            "aclocal.m4",
            "*.m4",
        ),
        "a build script that Autotools generates or installs",
    ),
    FileRule(
        "build",
        (
            "makefile",
            "makefile.*",
            "gnumakefile",
            "*.mk",
            "configure.ac",
            "configure.in",
            "cmakelists.txt",
            "meson.build",
            "meson_options.txt",
        ),
        "a build-system file",
    ),
    FileRule("build", ("*.cmake",), "a CMake module"),
    FileRule("build", ("gradlew", "gradlew.bat", "mvnw", "mvnw.cmd"), "a build-tool wrapper script"),
    FileRule(
        "assets",
        (
            "*.ttf",
            "*.otf",
            "*.woff",
            "*.woff2",
            "*.eot",
            "*.png",
            "*.jpg",
            "*.jpeg",
            "*.gif",
            "*.bmp",
            "*.ico",
            "*.svg",
            "*.webp",
            "*.tif",
            "*.tiff",
            "*.wav",
            "*.mp3",
            "*.ogg",
            "*.flac",
        ),
        "a font, image, or sound file",
    ),
)

SUBMODULE_REASON = "a git submodule declared in .gitmodules"
NESTED_LICENSE_REASON = (
    "has its own license file {license!r}: a nested license file inside project code suggests a bundled copy, "
    "but the location does not decide it"
)

_LICENSE_NAME = re.compile(
    r"(?:[a-z0-9.+]+[-_.])?(?:un)?(?:licen[cs]e|licen[cs]es|licensing|copying|copyright|copyrights|notice|patents)"
    r"(?:[-_.][a-z0-9.+_-]+)?"
)
_LICENSE_DIRECTORIES = frozenset({"licenses", "licences", "license", "licence"})
_CODE_EXTENSIONS = frozenset(
    {"c", "h", "cc", "cpp", "cxx", "hpp", "hh", "py", "go", "rs", "js", "ts", "java", "rb", "php", "cs", "m", "mm"}
    | {"swift", "kt", "scala", "sh", "pl", "pm", "lua", "json", "yml", "yaml", "toml", "xml", "o", "a", "so"}
)


def is_license_file(path: str) -> bool:
    """Return whether a path names a license, copying, copyright, notice, or patents file."""
    directory, name = posixpath.split(path.lower())
    if "." in name and name.rsplit(".", 1)[-1] in _CODE_EXTENSIONS:
        return False
    return posixpath.basename(directory) in _LICENSE_DIRECTORIES or _LICENSE_NAME.fullmatch(name) is not None


def _license_owner(path: str) -> str:
    """Return the directory a license file covers: its own, or the parent of a directory of license texts."""
    directory = posixpath.dirname(path)
    if posixpath.basename(directory).lower() in _LICENSE_DIRECTORIES:
        directory = posixpath.dirname(directory)
    return directory


def _matches(name: str, patterns: Iterable[str]) -> str | None:
    lowered = name.lower()
    for pattern in patterns:
        if fnmatch.fnmatchcase(lowered, pattern):
            return pattern
    return None


@dataclass(frozen=True)
class _Candidate:
    depth: int
    rank: int
    assignment: Assignment


def _directory_candidates(
    directories: tuple[str, ...], submodules: Collection[str], nested: Mapping[str, str]
) -> Iterable[_Candidate]:
    for depth in range(len(directories)):
        prefix = "/".join(directories[: depth + 1])
        if prefix in submodules:
            yield _Candidate(depth, -1, Assignment("vendored", f"under {prefix}/, {SUBMODULE_REASON}"))
        for rank, rule in enumerate(DIRECTORY_RULES):
            if rule.scope == "root" and depth > 0:
                continue
            pattern = _matches(directories[depth], rule.patterns)
            if pattern is not None:
                reason = f"under {prefix}/, which matches {pattern!r}: {rule.reason}"
                yield _Candidate(depth, rank, Assignment(rule.role, reason))
        if prefix in nested:
            reason = f"under {prefix}/, which " + NESTED_LICENSE_REASON.format(license=nested[prefix])
            yield _Candidate(depth, len(DIRECTORY_RULES), Assignment("unclear", reason))


def assign(paths: Collection[str], submodules: Collection[str] = ()) -> dict[str, Assignment]:
    """Return the role of every file of a snapshot, given all its file paths and its submodule paths."""
    nested: dict[str, str] = {}
    for path in sorted(paths):
        if is_license_file(path):
            owner = _license_owner(path)
            if owner:
                nested.setdefault(owner, path)
    result: dict[str, Assignment] = {}
    for path in paths:
        *directories, name = path.split("/")
        candidates = list(_directory_candidates(tuple(directories), submodules, nested))
        if candidates:
            result[path] = min(candidates, key=lambda c: (c.depth, c.rank)).assignment
            continue
        result[path] = _file_assignment(name, at_root=not directories)
    return result


def _file_assignment(name: str, at_root: bool) -> Assignment:
    for rule in FILE_RULES:
        pattern = _matches(name, rule.patterns)
        if pattern is not None:
            return Assignment(rule.role, f"named {name!r}, which matches {pattern!r}: {rule.reason}")
    if at_root:
        return Assignment("project", "at the root of the tree")
    return Assignment("project", "under no directory whose location gives it another role")
