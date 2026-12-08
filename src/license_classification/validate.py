"""Validation of a ruleset, including the rule that a default applies only where no authority answers."""

from collections.abc import Callable
from pathlib import Path

from license_classification import ruleset as rs
from license_classification import schema, spdx
from license_classification.sourcedata import SourceIndex

OpenIndex = Callable[[rs.Ruleset], SourceIndex]


def coverage_problems(ruleset: rs.Ruleset, index: SourceIndex) -> list[str]:
    """Return a problem for every default on a license and question that an authority already answers."""
    found: list[str] = []
    for position, default in enumerate(ruleset.defaults):
        if not isinstance(default.applies_to, rs.LicenseSubject):
            continue
        authority = ruleset.authorities[default.question]
        license_id = default.applies_to.license
        looked_up = [license_id]
        base = spdx.base_license(license_id)
        if base != license_id and ruleset.combination.exception_rule == "class_of_base_license":
            looked_up.append(base)
        for step in authority.order:
            for key in looked_up:
                value = index.lookup(step.source, key)
                mapped = None if value is None else step.answer(value)
                if value is not None and mapped is not None:
                    found.append(
                        f"/{rs.DEFAULTS}/{position}: default {default.id!r} covers what an authority answers: source {step.source!r} "
                        f"answers {default.question!r} for {key!r} with {mapped[1]!r} (value {value!r})"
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
