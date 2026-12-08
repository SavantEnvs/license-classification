"""Parsing of SPDX license expressions."""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal, TypeAlias

from license_expression import (
    AND,
    OR,
    ExpressionError,
    LicenseExpression,
    Licensing,
    LicenseSymbol,
    LicenseWithExceptionSymbol,
)

_LICENSING = Licensing()

Operator = Literal["AND", "OR"]


class ExpressionSyntaxError(ValueError):
    """A string that is not a well-formed SPDX license expression."""


@dataclass(frozen=True)
class License:
    """One license of an expression, 'X' or 'X WITH Y'."""

    id: str


@dataclass(frozen=True)
class Operation:
    """Licenses or expressions joined by one operator."""

    operator: Operator
    operands: tuple["Node", ...]


Node: TypeAlias = License | Operation


def _parse(expression: str) -> LicenseExpression:
    try:
        parsed = _LICENSING.parse(expression, validate=False, strict=False)
    except ExpressionError as error:
        raise ExpressionSyntaxError(f"{expression!r}: {error}") from None
    if parsed is None:
        raise ExpressionSyntaxError(f"{expression!r}: empty expression")
    return parsed


def licenses(expression: str) -> list[str]:
    """Return the licenses of an expression in order of appearance, each as 'X' or 'X WITH Y'."""
    result: list[str] = []
    for symbol in _LICENSING.license_symbols(_parse(expression), unique=True, decompose=False):
        if isinstance(symbol, LicenseWithExceptionSymbol):
            result.append(f"{symbol.license_symbol.key} WITH {symbol.exception_symbol.key}")
        else:
            result.append(symbol.key)
    return result


def base_license(license_id: str) -> str:
    """Return the license of 'X WITH Y', or the identifier itself when it has no exception."""
    return license_id.split(" WITH ", 1)[0]


def _tree(parsed: LicenseExpression) -> Node:
    if isinstance(parsed, LicenseWithExceptionSymbol):
        return License(f"{parsed.license_symbol.key} WITH {parsed.exception_symbol.key}")
    if isinstance(parsed, LicenseSymbol):
        return License(parsed.key)
    if isinstance(parsed, AND):
        return combine("AND", [_tree(a) for a in parsed.args])
    if isinstance(parsed, OR):
        return combine("OR", [_tree(a) for a in parsed.args])
    raise ExpressionSyntaxError(f"unexpected element {parsed!r}")


def parse(expression: str) -> Node:
    """Return the tree of an expression, in the normal form that combine gives."""
    return _tree(_parse(expression))


def combine(operator: Operator, operands: Iterable[Node]) -> Node:
    """Join nodes with an operator, flattening nested uses of it, removing duplicates, and sorting the operands."""
    flat: set[Node] = set()
    for operand in operands:
        if isinstance(operand, Operation) and operand.operator == operator:
            flat.update(operand.operands)
        else:
            flat.add(operand)
    if not flat:
        raise ValueError("an operation needs at least one operand")
    if len(flat) == 1:
        return next(iter(flat))
    return Operation(operator, tuple(sorted(flat, key=render)))


def render(node: Node) -> str:
    """Return the SPDX expression of a tree, with parentheses only around nested operations."""
    if isinstance(node, License):
        return node.id
    parts = [f"({render(o)})" if isinstance(o, Operation) else render(o) for o in node.operands]
    return f" {node.operator} ".join(parts)


def leaves(node: Node) -> list[str]:
    """Return the licenses of a tree, without duplicates, in sorted order."""
    if isinstance(node, License):
        return [node.id]
    return sorted({leaf for operand in node.operands for leaf in leaves(operand)})
