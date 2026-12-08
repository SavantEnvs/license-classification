"""Parsing of SPDX license expressions."""

from license_expression import ExpressionError, Licensing, LicenseWithExceptionSymbol

_LICENSING = Licensing()


class ExpressionSyntaxError(ValueError):
    """A string that is not a well-formed SPDX license expression."""


def licenses(expression: str) -> list[str]:
    """Return the licenses of an expression in order of appearance, each as 'X' or 'X WITH Y'."""
    try:
        parsed = _LICENSING.parse(expression, validate=False, strict=False)
    except ExpressionError as error:
        raise ExpressionSyntaxError(f"{expression!r}: {error}") from None
    if parsed is None:
        raise ExpressionSyntaxError(f"{expression!r}: empty expression")
    result: list[str] = []
    for symbol in _LICENSING.license_symbols(parsed, unique=True, decompose=False):
        if isinstance(symbol, LicenseWithExceptionSymbol):
            result.append(f"{symbol.license_symbol.key} WITH {symbol.exception_symbol.key}")
        else:
            result.append(symbol.key)
    return result


def base_license(license_id: str) -> str:
    """Return the license of 'X WITH Y', or the identifier itself when it has no exception."""
    return license_id.split(" WITH ", 1)[0]
