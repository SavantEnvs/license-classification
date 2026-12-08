"""Access to the pinned data of a ruleset's sources."""

from typing import Protocol

from license_classification.ruleset import Ruleset


class SourceIndex(Protocol):
    """The entries of a ruleset's sources, keyed by source name and license."""

    def lookup(self, source: str, license_id: str) -> str | None:
        """Return the source's vocabulary value for a license, 'X' or 'X WITH Y', or None when the source has no entry
        for it and is not-applicable."""
        ...


class SourceDataUnavailable(Exception):
    """The data of a ruleset's sources cannot be opened."""


def open_index(ruleset: Ruleset) -> SourceIndex:
    """Return an index over the pinned data of a ruleset's sources."""
    raise SourceDataUnavailable("reading source data is not implemented yet")
