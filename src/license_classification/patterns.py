"""Patterns in the format of a .gitignore file, matched without regard to case against the paths of a tree."""

import functools
import re
from collections.abc import Mapping, Sequence
from typing import Any, cast

from pathspec.patterns.gitignore import GitIgnorePatternError
from pathspec.patterns.gitignore.spec import GitIgnoreSpecPattern

NEGATION = "!"
_DIRECTORY_MARK = "ps_d"


class PatternError(Exception):
    """A pattern that the .gitignore format cannot read."""


@functools.cache
def regex(body: str) -> re.Pattern[str] | None:
    """Return pathspec's regular expression for a pattern without '!' or a trailing '/', or None when it matches
    nothing."""
    try:
        compiled = GitIgnoreSpecPattern(body)
    except (GitIgnorePatternError, re.error) as error:
        raise PatternError(str(error)) from None
    return cast("re.Pattern[str] | None", compiled.regex)  # pyright: ignore[reportUnknownMemberType]


def problem(pattern: str, negation: bool) -> str | None:
    """Return why a string is not a valid pattern, or a valid negated one when negation is allowed, or None."""
    body = pattern[1:] if negation and pattern.startswith(NEGATION) else pattern
    if not body:
        return "is empty"
    if body != body.lower():
        return "has a capital letter, so it can never match the lowercased paths it is matched against"
    if body[0] in "!#":
        return f"starts with {body[0]!r}; write it as '\\{body[0]}' to match a name that starts with it"
    if body.endswith(" ") and not body.endswith("\\ "):
        return "ends with a space, which the .gitignore format drops; write it as '\\ '"
    try:
        regex(_strip_directory(body)[0])
    except PatternError as error:
        return f"is not a pattern of the .gitignore format: {error}"
    return None


CORE_LISTS = ("license_files", "declaring_files", "manifests")


def core_problems(data: Mapping[str, Any]) -> list[str]:
    """Return the problems of a schema-valid core config that its schema cannot express: its invalid patterns."""
    found: list[str] = []
    for name in CORE_LISTS:
        for index, pattern in enumerate(data[name]):
            reason = problem(pattern, negation=True)
            if reason is not None:
                found.append(f"/{name}/{index}: the pattern {pattern!r} {reason}")
    return found


def roles_problems(data: Mapping[str, Any]) -> list[str]:
    """Return the problems of a schema-valid roles file that its schema cannot express: its invalid patterns."""
    found: list[str] = []
    for index, rule in enumerate(data["rules"]):
        reason = problem(rule["pattern"], negation=False) if "pattern" in rule else None
        if reason is not None:
            found.append(f"/rules/{index}/pattern: the pattern {rule['pattern']!r} {reason}")
    return found


def _strip_directory(body: str) -> tuple[str, bool]:
    """Return a pattern without its trailing '/', and whether it had one and so matches only directories."""
    if body.endswith("/"):
        return body[:-1], True
    return body, False


def matches_itself(pattern: str, path: str, directory: bool) -> bool:
    """Return whether a valid pattern without '!' matches a path itself, a file or a directory, ignoring case."""
    body, directories_only = _strip_directory(pattern)
    if directories_only and not directory:
        return False
    expression = regex(body)
    if expression is None:
        return False
    lowered = path.lower()
    # pathspec's expressions also match the paths under a matched directory. One with a directory marker matches the
    # path itself only when it matches the whole path; one without it, as for 'x/**', matches every path under a
    # directory, each of them itself.
    if _DIRECTORY_MARK in expression.groupindex:
        return expression.fullmatch(lowered) is not None
    return expression.search(lowered) is not None


def directories(path: str) -> list[str]:
    """Return the directories on a path, outermost first, without the root of the tree."""
    parts = path.split("/")
    return ["/".join(parts[: i + 1]) for i in range(len(parts) - 1)]


def matched_directory(pattern: str, path: str) -> str | None:
    """Return the outermost directory on a file's path that a valid pattern without '!' matches itself, or None."""
    for directory in directories(path):
        if matches_itself(pattern, directory, True):
            return directory
    return None


def decisive(patterns: Sequence[str], path: str, directory: bool) -> str | None:
    """Return the last pattern of a list, negated or not, that matches a path itself, or None."""
    for pattern in reversed(patterns):
        body = pattern[1:] if pattern.startswith(NEGATION) else pattern
        if matches_itself(body, path, directory):
            return pattern
    return None
