"""The role of each file of a tree, assigned from its path by the ordered rules of a roles file."""

import posixpath
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from typing import Any, Literal, TypeAlias

from license_classification import patterns
from license_classification.evidence import Role
from license_classification.licensefiles import LicenseFiles

RuleKind = Literal["submodule", "license-file"]


@dataclass(frozen=True)
class PatternRule:
    """Files that a pattern matches, by their own path or by a directory on it, have the given role."""

    pattern: str
    role: Role
    reason: str


@dataclass(frozen=True)
class KindRule:
    """Files under a git submodule, or under a directory to which a license file belongs, have the given role."""

    kind: RuleKind
    role: Role
    reason: str


Rule: TypeAlias = PatternRule | KindRule


@dataclass(frozen=True)
class RolesFile:
    """A named, versioned, ordered list of rules, of which the last that matches a file gives its role."""

    name: str
    version: str
    rules: tuple[Rule, ...]

    @classmethod
    def from_json(cls, data: Mapping[str, Any]) -> "RolesFile":
        """Build from a schema-valid JSON form."""
        rules: list[Rule] = []
        for rule in data["rules"]:
            if "pattern" in rule:
                rules.append(PatternRule(rule["pattern"], rule["role"], rule["reason"]))
            else:
                rules.append(KindRule(rule["kind"], rule["role"], rule["reason"]))
        return cls(name=data["name"], version=data["version"], rules=tuple(rules))


@dataclass(frozen=True)
class Assignment:
    """The role of a file and why it has it."""

    role: Role
    reason: str


class _Tree:
    """The facts about a tree that the rules of a roles file ask about, computed once per tree."""

    def __init__(self, paths: Collection[str], submodules: Collection[str], license_files: LicenseFiles) -> None:
        self.submodules = frozenset(s.strip("/") for s in submodules)
        self.owned: dict[str, str] = {}
        for path in sorted(paths):
            if license_files.is_license_file(path):
                owner = license_files.owner(path)
                if owner:
                    self.owned.setdefault(owner, path)
        self._matched: dict[tuple[str, str], bool] = {}

    def directory_matches(self, pattern: str, directory: str) -> bool:
        """Return whether a pattern matches a directory itself."""
        key = (pattern, directory)
        if key not in self._matched:
            self._matched[key] = patterns.matches_itself(pattern, directory, True)
        return self._matched[key]


def _reason(rule: Rule, path: str, tree: _Tree) -> str | None:
    """Return the reason a rule gives a file its role, or None when the rule does not match the file."""
    directories = patterns.directories(path)
    if isinstance(rule, PatternRule):
        for directory in directories:
            if tree.directory_matches(rule.pattern, directory):
                return f"under {directory}/, which matches '{rule.pattern}': {rule.reason}"
        if patterns.matches_itself(rule.pattern, path, False):
            return f"named '{posixpath.basename(path)}', which matches '{rule.pattern}': {rule.reason}"
        return None
    if rule.kind == "submodule":
        for directory in directories:
            if directory in tree.submodules:
                return f"under {directory}/, {rule.reason}"
        return None
    for directory in directories:
        if directory in tree.owned:
            return f"under {directory}/, which has its own license file '{tree.owned[directory]}': {rule.reason}"
    return None


def assign(
    paths: Collection[str], submodules: Collection[str], roles_file: RolesFile, license_files: LicenseFiles
) -> dict[str, Assignment]:
    """Return the role of every file of a tree, given the paths of all its regular files and its submodules."""
    tree = _Tree(paths, submodules, license_files)
    result: dict[str, Assignment] = {}
    for path in paths:
        for rule in reversed(roles_file.rules):
            reason = _reason(rule, path, tree)
            if reason is not None:
                result[path] = Assignment(rule.role, reason)
                break
        else:
            at_root = "/" not in path
            reason = "at the root of the tree" if at_root else "under no directory whose location gives it another role"
            result[path] = Assignment("project", reason)
    return result
