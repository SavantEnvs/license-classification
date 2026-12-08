"""Validation of a ruleset, including the rule that a default applies only where no authority answers."""

from collections.abc import Callable
from pathlib import Path

from license_classification import ruleset as rs
from license_classification import schema
from license_classification.sourcedata import SourceIndex

OpenIndex = Callable[[rs.Ruleset], SourceIndex]


def coverage_problems(ruleset: rs.Ruleset, index: SourceIndex) -> list[str]:
    """Return a problem for every default on a license and question that an authority already answers for that same
    license, which for a default on 'X WITH Y' is the pair itself."""
    found: list[str] = []
    for position, default in enumerate(ruleset.defaults):
        if not isinstance(default.applies_to, rs.LicenseSubject):
            continue
        license_id = default.applies_to.license
        for step in ruleset.authorities[default.question].order:
            value = index.lookup(step.source, license_id)
            mapped = None if value is None else step.answer(value)
            if value is not None and mapped is not None:
                found.append(
                    f"/{rs.DEFAULTS}/{position}: default {default.id!r} covers what an authority answers: "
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
