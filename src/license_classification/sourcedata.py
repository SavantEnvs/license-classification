"""Access to the pinned data of a ruleset's sources, kept by source version in a cache and in data directories."""

import hashlib
import http.client
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Protocol

import platformdirs

from license_classification import __version__, canonical, configs, sourceformats
from license_classification.ruleset import Ruleset, Source, SourceFile

CACHE_ENV = "LICENSE_CLASSIFICATION_CACHE_DIR"
FETCH_TIMEOUT = 120
FETCH_ATTEMPTS = 4


class SourceIndex(Protocol):
    """The entries of a ruleset's sources, keyed by source name and license, and the identifiers the sources mark."""

    def lookup(self, source: str, license_id: str) -> str | None:
        """Return the source's vocabulary value for a license, 'X' or 'X WITH Y', or None when the source has no entry
        for it and is not-applicable."""
        ...

    def is_listed(self, name: str) -> bool:
        """Return whether some source of the ruleset has an entry for a name."""
        ...

    def is_spdx(self, identifier: str) -> bool:
        """Return whether an SPDX License List source of the ruleset lists an identifier, as a license or an
        exception."""
        ...

    def is_exception(self, identifier: str) -> bool:
        """Return whether some source of the ruleset names an identifier as a license exception."""
        ...

    def is_unknown(self, identifier: str) -> bool:
        """Return whether some source of the ruleset marks an identifier as unknown."""
        ...

    def is_deprecated(self, identifier: str) -> bool:
        """Return whether an SPDX License List source of the ruleset marks an identifier as deprecated."""
        ...


class SourceDataUnavailable(Exception):
    """The data of a ruleset's sources cannot be opened."""


RootKind = Literal["option", "environment", "cache", "data"]


@dataclass(frozen=True)
class Root:
    """A directory that holds the data files of sources, and how it was found."""

    path: Path
    kind: RootKind

    def render(self) -> str:
        """Return the line by which the config command shows the directory."""
        return f"sources: {self.path} ({self.kind})"


def _absolute(path: Path) -> Path:
    """Return a path joined to the working directory when it is relative, without resolving symbolic links."""
    return path if path.is_absolute() else Path.cwd() / path


def cache(override: Path | None = None) -> Root:
    """Return the cache: the override, else the directory named by the environment, else the user cache."""
    if override is not None:
        return Root(_absolute(override), "option")
    configured = os.environ.get(CACHE_ENV)
    if configured:
        return Root(_absolute(Path(configured)), "environment")
    return Root(platformdirs.user_cache_path(configs.APPLICATION) / "sources", "cache")


def roots(override: Path | None = None) -> list[Root]:
    """Return every directory that may hold source data, in the order searched: the cache, then the data
    directories."""
    data = [Root(directory / configs.APPLICATION / "sources", "data") for directory in configs.data_dirs()]
    return [cache(override), *data]


def _segment(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._+-]", "_", text).lstrip(".") or "_"


def cached_path(root: Path, source: Source, file: SourceFile) -> Path:
    """Return where a data file of a source version is kept in the cache."""
    name = urllib.parse.urlsplit(file.url).path.rsplit("/", 1)[-1] or "data"
    return root / source.format / _segment(source.version) / f"{file.sha256[:16]}-{_segment(name)}"


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_verified(path: Path, file: SourceFile, unreadable: list[str]) -> bytes | None:
    """Return the bytes of a copy of a data file when its digest is the pinned one, and None otherwise, noting why a
    copy that is there cannot be read."""
    try:
        data = path.read_bytes()
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as error:
        unreadable.append(f"{path} cannot be read: {error.strerror}")
        return None
    return data if _digest(data) == file.sha256 else None


def download(url: str) -> bytes:
    """Download a URL, retrying with a growing delay, and return its bytes."""
    request = urllib.request.Request(url, headers={"User-Agent": f"license-classification/{__version__}"})
    for attempt in range(1, FETCH_ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(request, timeout=FETCH_TIMEOUT) as response:
                data: bytes = response.read()
            return data
        except (urllib.error.URLError, OSError, http.client.HTTPException) as error:
            permanent = isinstance(error, urllib.error.HTTPError) and error.code < 500
            if permanent or attempt == FETCH_ATTEMPTS:
                raise SourceDataUnavailable(
                    f"{url}: cannot be downloaded: {error}"
                ) from None
            time.sleep(5 * 2 ** (attempt - 1))
    raise AssertionError("unreachable")


def _store(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    canonical.replace_bytes(path, data)


FetchOutcome = Literal["cached", "downloaded"]
Downloader = Callable[[str], bytes]


@dataclass(frozen=True)
class Fetched:
    """A data file of a source, where it is cached, and whether it was already there."""

    source: str
    url: str
    path: Path
    outcome: FetchOutcome


def _find(
    source: Source, file: SourceFile, searched: list[Root], unreadable: list[str] | None = None
) -> tuple[Path, bytes] | None:
    """Return the first copy of a data file, in the order of the roots, whose digest is the pinned one, skipping
    copies that cannot be read and noting why."""
    for root in searched:
        path = cached_path(root.path, source, file)
        data = _read_verified(path, file, [] if unreadable is None else unreadable)
        if data is not None:
            return path, data
    return None


def fetch(ruleset: Ruleset, root: Path | None = None, download: Downloader = download) -> list[Fetched]:
    """Download into the cache every data file of a ruleset's sources that no root holds, checking each against its
    digest."""
    searched = roots(root)
    base = searched[0].path
    result: list[Fetched] = []
    for name, source in sorted(ruleset.sources.items()):
        for file in source.files:
            found = _find(source, file, searched)
            if found is not None:
                result.append(Fetched(name, file.url, found[0], "cached"))
                continue
            path = cached_path(base, source, file)
            data = download(file.url)
            actual = _digest(data)
            if actual != file.sha256:
                raise SourceDataUnavailable(
                    f"source {name!r}: {file.url} has SHA-256 {actual}, but the ruleset pins {file.sha256}"
                )
            _store(path, data)
            result.append(Fetched(name, file.url, path, "downloaded"))
    return result


class PinnedIndex:
    """A source index over the entries and marks read from the cached data of a ruleset's sources."""

    def __init__(
        self,
        entries: Mapping[str, sourceformats.Entries],
        marks: Mapping[str, sourceformats.Marks] | None = None,
        spdx_sources: frozenset[str] = frozenset(),
    ) -> None:
        self._entries = dict(entries)
        marked = list((marks or {}).values())
        self._exceptions = frozenset(k for m in marked for k in m.exceptions)
        self._unknown = frozenset(k for m in marked for k in m.unknown)
        self._deprecated = frozenset(k for m in marked for k in m.deprecated)
        self._spdx_sources = spdx_sources

    def lookup(self, source: str, license_id: str) -> str | None:
        """Return the source's value for a license, or None when the source has no entry for it and is
        not-applicable."""
        return self._entries[source].get(sourceformats.key(license_id))

    def is_listed(self, name: str) -> bool:
        """Return whether some source of the ruleset has an entry for a name."""
        return any(sourceformats.key(name) in entries for entries in self._entries.values())

    def is_spdx(self, identifier: str) -> bool:
        """Return whether an SPDX License List source of the ruleset lists an identifier."""
        return any(sourceformats.key(identifier) in self._entries[name] for name in self._spdx_sources)

    def is_exception(self, identifier: str) -> bool:
        """Return whether some source of the ruleset names an identifier as a license exception."""
        return sourceformats.key(identifier) in self._exceptions

    def is_unknown(self, identifier: str) -> bool:
        """Return whether some source of the ruleset marks an identifier as unknown."""
        return sourceformats.key(identifier) in self._unknown

    def is_deprecated(self, identifier: str) -> bool:
        """Return whether an SPDX License List source of the ruleset marks an identifier as deprecated."""
        return sourceformats.key(identifier) in self._deprecated

    def entries(self, source: str) -> Mapping[str, str]:
        """Return every entry of a source, keyed by the license in lowercase."""
        return self._entries[source]


def _source_data(name: str, source: Source, searched: list[Root]) -> tuple[sourceformats.Entries, sourceformats.Marks]:
    contents: list[bytes] = []
    for file in source.files:
        unreadable: list[str] = []
        found = _find(source, file, searched, unreadable)
        if found is None:
            places = ", ".join(str(root.path) for root in searched)
            causes = "".join(f"; {cause}" for cause in unreadable)
            raise SourceDataUnavailable(
                f"source {name!r} version {source.version}: no copy of {file.url} with its pinned SHA-256 is in "
                f"{places}{causes}; run 'license-classification fetch' with this ruleset to download it"
            )
        contents.append(found[1])
    try:
        entries = sourceformats.read(source.format, contents)
        marks = sourceformats.read_marks(source.format, contents)
    except sourceformats.SourceFormatError as error:
        raise SourceDataUnavailable(f"source {name!r} version {source.version}: {error}") from None
    unknown = sorted(set(entries.values()) - set(source.vocabulary))
    if unknown:
        raise SourceDataUnavailable(
            f"source {name!r} version {source.version} gives values its vocabulary does not list: "
            + ", ".join(repr(v) for v in unknown)
        )
    return entries, marks


def open_index(ruleset: Ruleset, root: Path | None = None) -> PinnedIndex:
    """Return an index over the local data of a ruleset's sources, each file found in the cache or a data directory
    and checked against its pinned digest, and each source checked against its declared vocabulary."""
    searched = roots(root)
    data = {name: _source_data(name, source, searched) for name, source in ruleset.sources.items()}
    return PinnedIndex(
        {n: d[0] for n, d in data.items()},
        {n: d[1] for n, d in data.items()},
        frozenset(n for n, source in ruleset.sources.items() if source.format == "spdx-license-list"),
    )
