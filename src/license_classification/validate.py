"""Validation of a ruleset, including the checks of its defaults that need the data of its sources."""

from collections.abc import Callable
from pathlib import Path

from license_classification import ruleset as rs
from license_classification import schema
from license_classification.sourcedata import SourceIndex

OpenIndex = Callable[[rs.Ruleset], SourceIndex]
LICENSEREF = "LicenseRef-"


def _typing_problems(where: str, license_id: str, index: SourceIndex) -> list[str]:
    """Return why a default on a license or a pair has a subject that no walk asks about."""
    names = license_id.split(" WITH ")
    found = [
        f"{where}: {name!r} is an unknown identifier of the ruleset's sources, which stands for a text the provider "
        "could not identify, so it is never a license subject; give the default for the text's digest instead"
        for name in names
        if index.is_unknown(name)
    ]
    if len(names) == 1 and index.is_exception(license_id):
        found.append(
            f"{where}: {license_id!r} is a license exception according to the ruleset's sources, a clause added to a "
            f"license and not a license, so no question is asked about it; give the default for "
            f"'X WITH {license_id}' or for X instead"
        )
    return found


def _name_problems(where: str, license_id: str, index: SourceIndex) -> list[str]:
    """Return a problem for every LicenseRef- name of a default's subject that no source of the ruleset lists."""
    return [
        f"{where}: {name!r} is not a name that any source of the ruleset lists"
        for name in license_id.split(" WITH ")
        if name.startswith(LICENSEREF) and not index.is_listed(name)
    ]


def _coverage_problems(
    where: str, default: rs.Default, license_id: str, ruleset: rs.Ruleset, index: SourceIndex
) -> list[str]:
    """Return a problem for every step of the default's question that already answers for its license."""
    found: list[str] = []
    for step in ruleset.authorities[default.question].order:
        value = index.lookup(step.source, license_id)
        mapped = None if value is None else step.answer(value)
        if value is not None and mapped is not None:
            found.append(
                f"{where}: default {default.id!r} covers what an authority answers: "
                f"source {step.source!r} answers {default.question!r} for {license_id!r} "
                f"with {mapped[1]!r} (value {value!r})"
            )
    return found


def source_problems(ruleset: rs.Ruleset, index: SourceIndex) -> list[str]:
    """Return the problems of a ruleset's defaults that need its source data: a subject of the wrong type, a
    LicenseRef- name that no source lists, and a default on what an authority already answers."""
    found: list[str] = []
    for position, default in enumerate(ruleset.defaults):
        if not isinstance(default.applies_to, rs.LicenseSubject):
            continue
        license_id = default.applies_to.license
        where = f"/{rs.DEFAULTS}/{position}"
        typing = _typing_problems(where, license_id, index)
        found.extend(typing + _name_problems(where, license_id, index))
        if not typing:
            found.extend(_coverage_problems(where, default, license_id, ruleset, index))
    return found


def validate_ruleset(path: Path, open_index: OpenIndex) -> list[str]:
    """Return every problem of a ruleset file; the source index is opened only if a default on a license needs it."""
    try:
        ruleset = rs.read(path)
    except (schema.DocumentError, rs.RulesetError) as error:
        return list(error.problems)
    if not any(isinstance(g.applies_to, rs.LicenseSubject) for g in ruleset.defaults):
        return []
    return source_problems(ruleset, open_index(ruleset))
