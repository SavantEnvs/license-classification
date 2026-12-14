from collections.abc import Iterable

class ExpressionError(Exception): ...
class ExpressionParseError(ExpressionError): ...

class LicenseExpression: ...

class LicenseSymbol(LicenseExpression):
    key: str

class LicenseWithExceptionSymbol(LicenseExpression):
    license_symbol: LicenseSymbol
    exception_symbol: LicenseSymbol

class AND(LicenseExpression):
    args: tuple[LicenseExpression, ...]

class OR(LicenseExpression):
    args: tuple[LicenseExpression, ...]

class Licensing:
    def __init__(self, symbols: Iterable[LicenseSymbol] = ...) -> None: ...
    def parse(
        self,
        expression: str,
        validate: bool = ...,
        strict: bool = ...,
        simple: bool = ...,
    ) -> LicenseExpression | None: ...
    def license_symbols(
        self,
        expression: LicenseExpression,
        unique: bool = ...,
        decompose: bool = ...,
    ) -> list[LicenseSymbol | LicenseWithExceptionSymbol]: ...
