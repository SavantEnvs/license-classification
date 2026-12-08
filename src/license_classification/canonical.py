"""The canonical JSON form in which every document is written and hashed.

The canonical form is UTF-8 JSON with keys sorted, two-space indentation, no
floating-point numbers, and a trailing newline.
"""

import hashlib
import json
from pathlib import Path
from typing import Any, cast


class CanonicalError(ValueError):
    """A value with no canonical JSON form, or JSON text that is not strict JSON."""


def _check(value: object, where: str) -> None:
    if value is None or isinstance(value, (bool, int, str)):
        return
    if isinstance(value, float):
        raise CanonicalError(f"{where}: floating-point numbers have no canonical form")
    if isinstance(value, dict):
        for key, item in cast(dict[object, object], value).items():
            if not isinstance(key, str):
                raise CanonicalError(f"{where}: object key {key!r} is not a string")
            _check(item, f"{where}.{key}")
        return
    if isinstance(value, (list, tuple)):
        for index, item in enumerate(cast(list[object], value)):
            _check(item, f"{where}[{index}]")
        return
    raise CanonicalError(f"{where}: {type(value).__name__} is not a JSON value")


def dumps(value: object) -> bytes:
    """Return the canonical form of a JSON value as bytes."""
    _check(value, "$")
    text = json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False, separators=(",", ": "))
    return (text + "\n").encode("utf-8")


def write(path: Path, value: object) -> None:
    """Write a JSON value to a file in canonical form."""
    path.write_bytes(dumps(value))


def sha256(value: object) -> str:
    """Return the SHA-256 digest of a JSON value's canonical form, in lowercase hexadecimal."""
    return hashlib.sha256(dumps(value)).hexdigest()


def sha256_bytes(data: bytes) -> str:
    """Return the SHA-256 digest of raw bytes, in lowercase hexadecimal."""
    return hashlib.sha256(data).hexdigest()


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
    """Parse UTF-8 JSON, rejecting floating-point numbers, NaN and infinities, and duplicate keys."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise CanonicalError(f"not UTF-8: {error}") from None
    try:
        return json.loads(
            text,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
            object_pairs_hook=_unique_keys,
        )
    except json.JSONDecodeError as error:
        raise CanonicalError(f"not JSON: {error}") from None


def is_canonical(data: bytes) -> bool:
    """Return whether bytes are a JSON value written in canonical form."""
    try:
        return dumps(loads(data)) == data
    except CanonicalError:
        return False
