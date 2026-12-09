"""Which files of a tree are license files under a core config, and the directory to which each license file belongs."""

import posixpath
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from license_classification import patterns


@dataclass(frozen=True)
class CoreConfig:
    """The configuration of the tool's own core: the ordered patterns that decide which files are license files."""

    license_files: tuple[str, ...]

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "CoreConfig":
        """Build from a schema-valid JSON form."""
        return cls(license_files=tuple(data["license_files"]))


class LicenseFiles:
    """The license-file test of a core config, applied to the paths of one tree."""

    def __init__(self, config: CoreConfig) -> None:
        self._patterns: Sequence[str] = config.license_files
        self._directories: dict[str, bool] = {}

    def _decided(self, path: str, directory: bool) -> bool:
        pattern = patterns.decisive(self._patterns, path, directory)
        return pattern is not None and not pattern.startswith(patterns.NEGATION)

    def is_license_directory(self, directory: str) -> bool:
        """Return whether a directory is a license directory: one inside a license directory, or one whose last
        matching pattern is not negated."""
        if directory not in self._directories:
            parent = posixpath.dirname(directory)
            inside = bool(parent) and self.is_license_directory(parent)
            self._directories[directory] = inside or self._decided(directory, True)
        return self._directories[directory]

    def is_license_file(self, path: str) -> bool:
        """Return whether a file is a license file: one in a license directory, or one whose last matching pattern
        is not negated."""
        parent = posixpath.dirname(path)
        if parent and self.is_license_directory(parent):
            return True
        return self._decided(path, False)

    def owner(self, path: str) -> str:
        """Return the directory to which a license file belongs: the nearest directory on its path that is not a
        license directory, or '' for the root of the tree."""
        for directory in reversed(patterns.directories(path)):
            if not self.is_license_directory(directory):
                return directory
        return ""
