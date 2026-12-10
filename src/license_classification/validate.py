"""Validation of a ruleset, including the rule that a default applies only where no authority answers."""

from collections.abc import Callable
from pathlib import Path

from license_classification import ruleset as rs
from license_classification import schema
from license_classification.sourcedata import SourceIndex

OpenIndex = Callable[[rs.Ruleset], SourceIndex]


def _exception_problem(where: str, license_id: str, source: str) -> str:
    return (
        f"{where}: {license_id!r} is a license exception according to source {source!r}, a clause added to a license and "
        f"not a license, so no question is asked about it; give the default for 'X WITH {license_id}' or for X instead"
    )


def coverage_problems(ruleset: rs.Ruleset, index: SourceIndex) -> list[str]:
    """Return a problem for every default on an identifier that a source names as a license exception, and for every
    default on a license and question that an authority already answers for that same license."""
    found: list[str] = []
    for position, default in enumerate(ruleset.defaults):
        if not isinstance(default.applies_to, rs.LicenseSubject):
            continue
        license_id = default.applies_to.license
        where = f"/{rs.DEFAULTS}/{position}"
        named = [n for n in ruleset.sources if index.is_exception(n, license_id)]
        if named:
            found.append(_exception_problem(where, license_id, named[0]))
            continue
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


def validate_ruleset(path: Path, open_index: OpenIndex) -> list[str]:
    """Return every problem of a ruleset file; the source index is opened only if a default on a license needs it."""
    try:
        ruleset = rs.read(path)
    except (schema.DocumentError, rs.RulesetError) as error:
        return list(error.problems)
    if not any(isinstance(g.applies_to, rs.LicenseSubject) for g in ruleset.defaults):
        return []
    return coverage_problems(ruleset, open_index(ruleset))
