"""Parsing of SPDX license expressions."""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal, NoReturn, TypeAlias

Operator = Literal["AND", "OR"]

_TOKEN = re.compile(r"\(|\)|[A-Za-z0-9.+-]+| +|.", re.DOTALL)
_KEYWORDS = frozenset({"AND", "OR", "WITH"})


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

_Term: TypeAlias = License | tuple[Operator, list["_Term"]]


class _Parser:
    """A recursive-descent parser of the expression grammar, keeping the operands in their written order."""

    def __init__(self, expression: str) -> None:
        self.expression = expression
        self.tokens: list[str] = []
        for match in _TOKEN.finditer(expression):
            token = match.group()
            if token.startswith(" "):
                if match.start() == 0 or match.end() == len(expression):
                    self.fail("leading or trailing space")
                continue
            if not (token in "()" or re.fullmatch(r"[A-Za-z0-9.+-]+", token)):
                self.fail(f"character {token!r} at offset {match.start()} is not allowed")
            self.tokens.append(token)
        self.position = 0

    def fail(self, reason: str) -> NoReturn:
        raise ExpressionSyntaxError(f"{self.expression!r}: {reason}")

    def peek(self) -> str | None:
        return self.tokens[self.position] if self.position < len(self.tokens) else None

    def keyword(self, word: str) -> bool:
        token = self.peek()
        if token is not None and token.upper() == word:
            self.position += 1
            return True
        return False

    def identifier(self) -> str:
        token = self.peek()
        if token is None:
            self.fail("ends where a license identifier is expected")
        if token in "()" or token.upper() in _KEYWORDS:
            self.fail(f"{token!r} where a license identifier is expected")
        self.position += 1
        return token

    def expression_(self) -> _Term:
        operands = [self.disjunct()]
        while self.keyword("OR"):
            operands.append(self.disjunct())
        return operands[0] if len(operands) == 1 else ("OR", operands)

    def disjunct(self) -> _Term:
        operands = [self.term()]
        while self.keyword("AND"):
            operands.append(self.term())
        return operands[0] if len(operands) == 1 else ("AND", operands)

    def term(self) -> _Term:
        if self.peek() == "(":
            self.position += 1
            inner = self.expression_()
            if self.peek() != ")":
                self.fail("a parenthesis is not closed")
            self.position += 1
            return inner
        license_id = self.identifier()
        if self.keyword("WITH"):
            return License(f"{license_id} WITH {self.identifier()}")
        return License(license_id)

    def parse(self) -> _Term:
        if not self.tokens:
            self.fail("empty expression")
        result = self.expression_()
        token = self.peek()
        if token is not None:
            self.fail(f"unexpected {token!r} after a complete expression")
        return result


def _parse(expression: str) -> _Term:
    return _Parser(expression).parse()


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
