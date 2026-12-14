"""The canonical JSON form in which every document is written and hashed.

The canonical form is UTF-8 JSON with keys sorted, two-space indentation, no
floating-point numbers, and a trailing newline.
"""

import hashlib
import json
import os
import secrets
from pathlib import Path
from typing import Any, cast


MAX_INTEGER_DIGITS = 4300
"""The most decimal digits an integer may have, which is also Python's default limit on integer conversion."""
_INTEGER_BOUND = 10**MAX_INTEGER_DIGITS


class CanonicalError(ValueError):
    """A value with no canonical JSON form, or JSON text that is not strict JSON."""


def _check_string(text: str, where: str) -> None:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError as error:
        raise CanonicalError(
            f"{where}: a string holds the lone surrogate U+{ord(text[error.start]):04X}, which is not a Unicode character"
        ) from None


def _check(value: object, where: str) -> None:
    pending: list[tuple[object, str]] = [(value, where)]
    while pending:
        value, where = pending.pop()
        if value is None or isinstance(value, bool):
            continue
        if isinstance(value, int):
            if abs(value) >= _INTEGER_BOUND:
                raise CanonicalError(f"{where}: an integer has more than {MAX_INTEGER_DIGITS} digits")
            continue
        if isinstance(value, str):
            _check_string(value, where)
            continue
        if isinstance(value, float):
            raise CanonicalError(f"{where}: floating-point numbers have no canonical form")
        if isinstance(value, dict):
            items: list[tuple[object, str]] = []
            for key, item in cast(dict[object, object], value).items():
                if not isinstance(key, str):
                    raise CanonicalError(f"{where}: object key {key!r} is not a string")
                _check_string(key, where)
                items.append((item, f"{where}.{key}"))
            pending.extend(reversed(items))
            continue
        if isinstance(value, (list, tuple)):
            pending.extend(reversed([(item, f"{where}[{index}]") for index, item in enumerate(cast(list[object], value))]))
            continue
        raise CanonicalError(f"{where}: {type(value).__name__} is not a JSON value")


def dumps(value: object) -> bytes:
    """Return the canonical form of a JSON value as bytes."""
    _check(value, "$")
    text = json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False, separators=(",", ": "))
    return (text + "\n").encode("utf-8")


def write(path: Path, value: object) -> None:
    """Write a JSON value to a file in canonical form, replacing a regular file only once the whole value is written."""
    replace_bytes(path, dumps(value))


def replace_bytes(path: Path, data: bytes) -> None:
    """Write bytes to a file through a temporary file beside it, so that a failed write leaves an existing file whole;
    a path that names something other than a regular file, such as /dev/stdout, is written directly."""
    if path.exists() and not path.is_file():
        path.write_bytes(data)
        return
    temporary = path.parent / f".{path.name}.partial-{secrets.token_hex(8)}"
    # Mode 0o666 lets the process umask decide who may read the file, unlike mkstemp's 0o600.
    handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(data)
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def sha256(value: object) -> str:
    """Return the SHA-256 digest of a JSON value's canonical form, in lowercase hexadecimal."""
    return hashlib.sha256(dumps(value)).hexdigest()


def sha256_bytes(data: bytes) -> str:
    """Return the SHA-256 digest of raw bytes, in lowercase hexadecimal."""
    return hashlib.sha256(data).hexdigest()


def _parse_int(text: str) -> int:
    if len(text.lstrip("-")) > MAX_INTEGER_DIGITS:
        raise CanonicalError(f"an integer has {len(text.lstrip('-'))} digits, more than {MAX_INTEGER_DIGITS}")
    return int(text)


def _reject_float(text: str) -> float:
    raise CanonicalError(f"floating-point number {text} is not allowed")


def _reject_constant(text: str) -> float:
    raise CanonicalError(f"{text} is not JSON")


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CanonicalError(f"duplicate object key {key!r}")
        result[key] = value
    return result


def loads(data: bytes) -> Any:
    """Parse UTF-8 JSON, rejecting floating-point numbers, NaN and infinities, integers of more than 4300 digits,
    duplicate keys, and strings with lone surrogates."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise CanonicalError(f"not UTF-8: {error}") from None
    try:
        value = json.loads(
            text,
            parse_int=_parse_int,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
            object_pairs_hook=_unique_keys,
        )
    except json.JSONDecodeError as error:
        raise CanonicalError(f"not JSON: {error}") from None
    except RecursionError:
        raise CanonicalError("arrays or objects are nested too deeply") from None
    _check(value, "$")
    return value


def is_canonical(data: bytes) -> bool:
    """Return whether bytes are a JSON value written in canonical form."""
    try:
        return dumps(loads(data)) == data
    except CanonicalError:
        return False
