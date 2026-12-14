"""Parsing of SPDX license expressions."""

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Literal, TypeAlias

import license_expression

Operator = Literal["AND", "OR"]

_CHARACTERS = re.compile(r"[A-Za-z0-9.+()-]+(?: +[A-Za-z0-9.+()-]+)*")
_EMPTY_PARENTHESES = re.compile(r"\( *\)")
KEYWORDS = frozenset({"AND", "OR", "WITH"})
LICENSEREF = "LicenseRef-"
TEXT_PREFIX = "LicenseRef-sha256-"
WORD = re.compile(r"[A-Za-z0-9.+-]+")
_LICENSING = license_expression.Licensing()


class ExpressionSyntaxError(ValueError):
    """A string that is not a well-formed SPDX license expression."""


@dataclass(frozen=True)
class License:
    """One license of an expression, 'X' or 'X WITH Y'."""

    id: str


@dataclass(frozen=True)
class Text:
    """An unknown text, by the SHA-256 digest that names it."""

    sha256: str


@dataclass(frozen=True)
class Operation:
    """Licenses or expressions joined by one operator."""

    operator: Operator
    operands: tuple["Node", ...]


Node: TypeAlias = License | Text | Operation

_Term: TypeAlias = License | tuple[Operator, list["_Term"]]


def _invalid(expression: str, reason: str) -> ExpressionSyntaxError:
    return ExpressionSyntaxError(f"{expression!r} is not a license expression: {reason}")


def _identifier(expression: str, symbol: license_expression.LicenseSymbol) -> str:
    if not WORD.fullmatch(symbol.key):
        raise _invalid(expression, f"{symbol.key!r} is not a license identifier")
    return symbol.key


def _term(expression: str, node: license_expression.LicenseExpression) -> _Term:
    if isinstance(node, license_expression.LicenseWithExceptionSymbol):
        base = _identifier(expression, node.license_symbol)
        return License(f"{base} WITH {_identifier(expression, node.exception_symbol)}")
    if isinstance(node, license_expression.LicenseSymbol):
        return License(_identifier(expression, node))
    if isinstance(node, license_expression.AND):
        return ("AND", [_term(expression, arg) for arg in node.args])
    if isinstance(node, license_expression.OR):
        return ("OR", [_term(expression, arg) for arg in node.args])
    raise _invalid(expression, f"{type(node).__name__} is not part of the grammar")


def _infix(term: _Term) -> list[str]:
    """Return the identifiers and keywords of a term in written order, without parentheses."""
    if isinstance(term, License):
        return term.id.split(" ")
    words = _infix(term[1][0])
    for operand in term[1][1:]:
        words += [term[0], *_infix(operand)]
    return words


def _parse(expression: str) -> _Term:
    """Parse an expression with license-expression, after checking the lexical rules it does not enforce: the
    characters, spaces only between tokens, and no empty parentheses."""
    if not _CHARACTERS.fullmatch(expression):
        raise _invalid(expression, "only A-Z a-z 0-9 . + - ( ) and spaces between tokens are allowed")
    if _EMPTY_PARENTHESES.search(expression):
        raise _invalid(expression, "empty parentheses")
    try:
        node = _LICENSING.parse(expression, validate=False, strict=False, simple=False)
    # license-expression raises AssertionError on some malformed input, such as '(OR X'.
    except (license_expression.ExpressionError, AssertionError) as error:
        raise _invalid(expression, str(error)) from None
    if node is None:
        raise _invalid(expression, "empty expression")
    term = _term(expression, node)
    written = [word.upper() if word.upper() in KEYWORDS else word for word in WORD.findall(expression)]
    if written != _infix(term):
        raise _invalid(expression, "an operator does not stand between two operands")
    return term


def _written(term: _Term) -> list[str]:
    if isinstance(term, License):
        return [term.id]
    return [leaf for operand in term[1] for leaf in _written(operand)]


def licenses(expression: str) -> list[str]:
    """Return the licenses of an expression in order of appearance, each as 'X' or 'X WITH Y'."""
    return list(dict.fromkeys(_written(_parse(expression))))


def base_license(license_id: str) -> str:
    """Return the license of 'X WITH Y', or the identifier itself when it has no exception."""
    return license_id.split(" WITH ", 1)[0]


def _tree(term: _Term) -> Node:
    if isinstance(term, License):
        return term
    return combine(term[0], [_tree(operand) for operand in term[1]])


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
    """Return the SPDX expression of a tree, with parentheses only around nested operations and each text named
    LicenseRef-sha256- followed by its digest."""
    if isinstance(node, License):
        return node.id
    if isinstance(node, Text):
        return TEXT_PREFIX + node.sha256
    parts = [f"({render(o)})" if isinstance(o, Operation) else render(o) for o in node.operands]
    return f" {node.operator} ".join(parts)


def leaves(node: Node) -> list[str]:
    """Return the licenses of a tree, without duplicates, in sorted order."""
    if isinstance(node, License):
        return [node.id]
    if isinstance(node, Text):
        return []
    return sorted({leaf for operand in node.operands for leaf in leaves(operand)})


def texts(node: Node) -> list[str]:
    """Return the digests of the texts of a tree, without duplicates, in sorted order."""
    if isinstance(node, Text):
        return [node.sha256]
    if isinstance(node, License):
        return []
    return sorted({text for operand in node.operands for text in texts(operand)})


def ids(expression: str) -> frozenset[str]:
    """Return the identifiers of an expression or of a license: its tokens other than keywords and parentheses."""
    return frozenset(word for word in WORD.findall(expression) if word.upper() not in KEYWORDS)


def substitute(node: Node, leaf: Callable[[License], Node]) -> Node:
    """Return a tree with every license replaced by what a function gives for it, in normal form."""
    if isinstance(node, License):
        return leaf(node)
    if isinstance(node, Text):
        return node
    return combine(node.operator, [substitute(operand, leaf) for operand in node.operands])
