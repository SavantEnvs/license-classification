"""Identifying the snapshot a source tree holds: its repository, its commit, and its git tree object id."""

import os
import re
import subprocess
import tempfile
import urllib.parse
from collections.abc import Mapping, Sequence
from pathlib import Path

from license_classification.evidence import Snapshot

_OBJECT_ID = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_SHOWN_PATHS = 10
_REGULAR_MODES = (b"100644", b"100755")


class TreeError(Exception):
    """A source tree that cannot be identified as the snapshot it is claimed to be."""


class GitUnavailable(Exception):
    """git is not installed or not on PATH."""


_NO_GIT = "git is not installed or not on PATH"


def _git_bytes(args: Sequence[str], cwd: Path, env: Mapping[str, str] | None = None) -> bytes:
    try:
        completed = subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, check=False)
    except FileNotFoundError:
        raise GitUnavailable(_NO_GIT) from None
    if completed.returncode != 0:
        message = completed.stderr.decode("utf-8", "replace").strip() or f"exit status {completed.returncode}"
        raise TreeError(f"git {' '.join(args)} failed in {cwd}: {message}")
    return completed.stdout


def _git(args: Sequence[str], cwd: Path, env: Mapping[str, str] | None = None) -> str:
    return _git_bytes(args, cwd, env).decode("utf-8")


def _regular_files(tree_id: str, cwd: Path, env: Mapping[str, str]) -> list[str]:
    """Return the paths of the regular files that a git tree holds as blobs, without symbolic links and the
    directories that it records as submodules or nested repositories, in code-point order."""
    listing = _git_bytes(["ls-tree", "-r", "-z", "--full-tree", tree_id], cwd, env)
    files: list[str] = []
    for entry in listing.split(b"\0"):
        if not entry:
            continue
        header, path = entry.split(b"\t", 1)
        mode = header.split(b" ", 1)[0]
        if mode in _REGULAR_MODES:
            files.append(os.fsdecode(path))
    return sorted(files)


def _clean_environment() -> dict[str, str]:
    """Return the environment without git's variables, so that git finds the repository from its directory."""
    return {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}


def _isolated_environment() -> dict[str, str]:
    """Return an environment in which git reads no system or user configuration."""
    env = _clean_environment()
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    return env


def is_checkout(tree: Path) -> bool:
    """Return whether a directory is the top level of a git working tree or lies inside one."""
    if (tree / ".git").exists():
        return True
    try:
        inside = _git(["rev-parse", "--is-inside-work-tree"], tree, _clean_environment())
    except TreeError:
        return False
    return inside.strip() == "true"


def directory_tree(tree: Path, object_format: str = "sha1") -> tuple[str, list[str]]:
    """Return the git tree object id of every file in a directory, computed with a temporary repository and index,
    and the regular files of that tree."""
    with tempfile.TemporaryDirectory(prefix="license-classification-") as scratch:
        env = _isolated_environment()
        repository = str(Path(scratch) / "repository")
        _git(["init", "--quiet", "--bare", f"--object-format={object_format}", repository], Path(scratch), env)
        env["GIT_DIR"] = repository
        env["GIT_INDEX_FILE"] = str(Path(scratch) / "index")
        env["GIT_WORK_TREE"] = str(tree.resolve())
        _git(["-c", "core.autocrlf=false", "add", "--all", "--force", "--", "."], tree, env)
        tree_id = _git(["write-tree"], tree, env).strip()
        return tree_id, _regular_files(tree_id, tree, env)


def _remove_credentials(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    if parts.username is None and parts.password is None:
        return url
    host = parts.hostname or ""
    netloc = f"{host}:{parts.port}" if parts.port is not None else host
    return urllib.parse.urlunsplit(parts._replace(netloc=netloc))


def _checkout_snapshot(tree: Path, commit: str, repository: str | None) -> tuple[Snapshot, list[str]]:
    env = _clean_environment()
    top = Path(_git(["rev-parse", "--show-toplevel"], tree, env).strip())
    if top.resolve() != tree.resolve():
        raise TreeError(
            f"{tree} is inside the git working tree {top}, not at its top level; scan the top level at the commit, "
            "or copy the directory out of the working tree to scan it as a plain directory"
        )
    try:
        full = _git(["rev-parse", "--verify", "--quiet", "--end-of-options", f"{commit}^{{commit}}"], tree, env).strip()
    except TreeError:
        raise TreeError(f"commit {commit!r} is not in the repository at {tree}") from None
    tree_id = _git(["rev-parse", "--verify", f"{full}^{{tree}}"], tree, env).strip()
    head_tree = _git(["rev-parse", "--verify", "HEAD^{tree}"], tree, env).strip()
    if head_tree != tree_id:
        raise TreeError(f"the checkout at {tree} is not at commit {full}: its HEAD has a different tree")
    status = _git(["status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignored=matching"], tree, env)
    changed = [entry[3:] for entry in status.split("\0") if len(entry) > 3]
    if changed:
        shown = ", ".join(changed[:_SHOWN_PATHS]) + (", ..." if len(changed) > _SHOWN_PATHS else "")
        raise TreeError(
            f"the checkout at {tree} has {len(changed)} modified, untracked, or ignored paths that commit {full} "
            f"does not hold ({shown}); scan a clean checkout"
        )
    if repository is None:
        try:
            repository = _remove_credentials(_git(["remote", "get-url", "origin"], tree, env).strip())
        except TreeError:
            raise TreeError(f"the checkout at {tree} has no remote named origin; give the repository") from None
    return Snapshot(repository=repository, commit=full, tree=tree_id), _regular_files(tree_id, tree, env)


def snapshot(tree: Path, commit: str, repository: str | None) -> tuple[Snapshot, list[str]]:
    """Return the snapshot a source tree holds and the regular files of its tree, in code-point order, or raise
    TreeError if the tree does not hold that commit.

    A git checkout must be scanned at its top level, clean, and at the commit; a plain directory is taken to hold the
    commit as given.
    """
    if not tree.is_dir():
        raise TreeError(f"{tree} is not a directory")
    if is_checkout(tree):
        return _checkout_snapshot(tree, commit, repository)
    if not _OBJECT_ID.fullmatch(commit):
        raise TreeError(f"{tree} is not a git checkout, so the commit must be a full lowercase object id: {commit!r}")
    if repository is None:
        raise TreeError(f"{tree} is not a git checkout, so the repository must be given")
    object_format = "sha256" if len(commit) == 64 else "sha1"
    tree_id, files = directory_tree(tree, object_format)
    return Snapshot(repository=repository, commit=commit, tree=tree_id), files
