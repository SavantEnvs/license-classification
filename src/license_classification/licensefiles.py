"""Which files of a tree are license files and which declare the project's license, under a core config."""

import posixpath
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from license_classification import evidence, patterns

_NAMED_GROUP = re.compile(r"\(\?P<\w+>")


@dataclass(frozen=True)
class CoreConfig:
    """The configuration of the tool's own core: the ordered pattern lists that select the license files, the other
    declaring files, and the package manifests."""

    license_files: tuple[str, ...]
    declaring_files: tuple[str, ...]
    manifests: tuple[str, ...]

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "CoreConfig":
        """Build from a schema-valid JSON form."""
        return cls(
            license_files=tuple(data["license_files"]),
            declaring_files=tuple(data["declaring_files"]),
            manifests=tuple(data["manifests"]),
        )


class Selection:
    """The paths that a pattern list selects, as a .gitignore file at the root of the tree that holds the list would
    ignore them."""

    def __init__(self, pattern_list: Sequence[str]) -> None:
        self._patterns = tuple(pattern_list)
        self._directories: dict[str, bool] = {}
        # One search over all the patterns' expressions rules out most paths of a large tree at once: a path that no
        # expression even searches into has no decisive pattern.
        expressions: list[str] = []
        for pattern in self._patterns:
            regex = patterns.regex(patterns.body(pattern).removesuffix("/"))
            if regex is not None:
                expressions.append(_NAMED_GROUP.sub("(?:", regex.pattern))
        self._any = re.compile("|".join(f"(?:{e})" for e in expressions), re.DOTALL) if expressions else None

    def decisive(self, path: str, directory: bool) -> str | None:
        """Return the last pattern of the list, negated or not, that matches a path itself, or None."""
        if self._any is None or self._any.search(path.lower()) is None:
            return None
        return patterns.decisive(self._patterns, path, directory)

    def _decided(self, path: str, directory: bool) -> bool:
        pattern = self.decisive(path, directory)
        return pattern is not None and not pattern.startswith(patterns.NEGATION)

    def selects_directory(self, directory: str) -> bool:
        """Return whether the list selects a directory: one inside a selected directory, or one whose decisive
        pattern is not negated."""
        if directory not in self._directories:
            parent = posixpath.dirname(directory)
            inside = bool(parent) and self.selects_directory(parent)
            self._directories[directory] = inside or self._decided(directory, True)
        return self._directories[directory]

    def selects_file(self, path: str) -> bool:
        """Return whether the list selects a file: one in a selected directory, or one whose decisive pattern is not
        negated."""
        parent = posixpath.dirname(path)
        if parent and self.selects_directory(parent):
            return True
        return self._decided(path, False)

    def selecting_pattern(self, path: str) -> str | None:
        """Return the pattern that selects a file: the decisive pattern of the outermost selected directory on its
        path, or of the file itself, or None when the list does not select the file."""
        for directory in patterns.directories(path):
            if self.selects_directory(directory):
                return self.decisive(directory, True)
        return self.decisive(path, False) if self._decided(path, False) else None


class LicenseFiles:
    """The license-file test of a core config, applied to the paths of one tree."""

    def __init__(self, config: CoreConfig) -> None:
        self.selection = Selection(config.license_files)

    def is_license_directory(self, directory: str) -> bool:
        """Return whether a directory is a license directory: one that the license-file patterns select."""
        return self.selection.selects_directory(directory)

    def is_license_file(self, path: str) -> bool:
        """Return whether a file is a license file: one that the license-file patterns select."""
        return self.selection.selects_file(path)

    def owner(self, path: str) -> str:
        """Return the directory to which a license file belongs: the nearest directory on its path that is not a
        license directory, or '' for the root of the tree."""
        for directory in reversed(patterns.directories(path)):
            if not self.is_license_directory(directory):
                return directory
        return ""


class DeclaringFiles:
    """The declaring-file test of a core config by its rows of license files, declaring files, and manifests, applied
    to the paths of one tree."""

    def __init__(self, config: CoreConfig, license_files: LicenseFiles | None = None) -> None:
        self.license_files = LicenseFiles(config) if license_files is None else license_files
        self.declaring = Selection(config.declaring_files)
        self.manifests = Selection(config.manifests)

    def excluded(self, path: str) -> bool:
        """Return whether the decisive pattern in the declaring-file list of the file itself, or of a directory on its
        path, is negated, which keeps the file from being a declaring file by any row."""
        decisive = [self.declaring.decisive(d, True) for d in patterns.directories(path)]
        decisive.append(self.declaring.decisive(path, False))
        return any(p is not None and p.startswith(patterns.NEGATION) for p in decisive)

    def row(self, path: str) -> tuple[evidence.Kind, str] | None:
        """Return the kind and the selecting pattern of the first row other than a reference that makes a file a
        declaring file, or None when none does."""
        if self.excluded(path):
            return None
        if self.license_files.is_license_file(path) and not self.license_files.owner(path):
            return "license", self._license_pattern(path)
        pattern = self.declaring.selecting_pattern(path)
        if pattern is not None:
            return "readme", pattern
        pattern = self.manifests.selecting_pattern(path)
        if pattern is not None:
            return "manifest", pattern
        return None

    def referred_kind(self, path: str) -> tuple[evidence.Kind, str | None]:
        """Return the kind and the selecting pattern of a file that a declaring file refers to and that no other row
        makes a declaring file: a license file, wherever it lies, or else a reference without a pattern."""
        if self.license_files.is_license_file(path):
            return "license", self._license_pattern(path)
        return "reference", None

    def _license_pattern(self, path: str) -> str:
        pattern = self.license_files.selection.selecting_pattern(path)
        assert pattern is not None, "a license file has a selecting pattern"
        return pattern
