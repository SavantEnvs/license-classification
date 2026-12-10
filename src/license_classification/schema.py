"""Loading the shipped JSON Schemas and checking documents against them."""

import functools
import importlib.resources
import json
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any, Literal

from jsonschema import Draft202012Validator, ValidationError
from referencing import Registry, Resource

from license_classification import canonical

SchemaName = Literal["license-evidence", "ruleset", "determination", "core", "roles", "scancode", "licensee"]
SCHEMA_NAMES: tuple[SchemaName, ...] = (
    "license-evidence",
    "ruleset",
    "determination",
    "core",
    "roles",
    "scancode",
    "licensee",
)


class DocumentError(Exception):
    """A document that is not valid, with every problem found in it."""

    def __init__(self, source: str, problems: Sequence[str]) -> None:
        self.source = source
        self.problems = tuple(problems)
        super().__init__(f"{source}: " + "; ".join(self.problems))


@functools.cache
def schema(name: SchemaName) -> dict[str, Any]:
    """Return the parsed JSON Schema of the named document type."""
    resource = importlib.resources.files("license_classification") / "schemas" / f"{name}.schema.json"
    loaded: dict[str, Any] = json.loads(resource.read_text(encoding="utf-8"))
    return loaded


@functools.cache
def _registry() -> Registry[Any]:
    """Return the registry of every shipped schema by its id, so that one schema can refer to another."""
    resources = [(schema(name)["$id"], Resource.from_contents(schema(name))) for name in SCHEMA_NAMES]
    return Registry[Any]().with_resources(resources)


@functools.cache
def _validator(name: SchemaName) -> Draft202012Validator:
    return Draft202012Validator(
        schema(name), registry=_registry(), format_checker=Draft202012Validator.FORMAT_CHECKER
    )


def _pointer(parts: Sequence[str | int]) -> str:
    return "/" + "/".join(str(part).replace("~", "~0").replace("/", "~1") for part in parts)


def problems(name: SchemaName, document: Any) -> list[str]:
    """Return the schema violations of a document, as sorted 'pointer: message' strings."""
    errors: Iterable[ValidationError] = _validator(name).iter_errors(document)  # pyright: ignore[reportUnknownMemberType]
    return sorted({f"{_pointer(list(error.absolute_path))}: {error.message}" for error in errors})


def check(name: SchemaName, document: Any, source: str) -> None:
    """Raise DocumentError if a document does not conform to the named schema."""
    found = problems(name, document)
    if found:
        raise DocumentError(source, found)


def read(path: Path, name: SchemaName) -> Any:
    """Read a JSON document strictly and check it against the named schema."""
    try:
        document = canonical.loads(path.read_bytes())
    except canonical.CanonicalError as error:
        raise DocumentError(str(path), [str(error)]) from None
    check(name, document, str(path))
    return document
