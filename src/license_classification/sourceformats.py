"""Readers that turn the data files of a source into its entries: a license, 'X' or 'X WITH Y', and the value the
source gives it."""

import dataclasses
import io
import json
import re
import tarfile
import tomllib
from collections.abc import Callable, Mapping, Sequence
from typing import Any, cast

from license_classification.ruleset import SourceFormat

Entries = dict[str, str]
"""A source's entries, keyed by the license in lowercase, since SPDX identifiers match case-insensitively."""

LICENSEREF_SCANCODE = "LicenseRef-scancode-"
SPDX_EXCEPTION = "exception"


class SourceFormatError(ValueError):
    """Data files that do not have the layout their format describes."""


WHITE_SPACE = re.compile("[\t-\r \x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+")
"""A run of characters with the Unicode White_Space property."""


def key(license_id: str) -> str:
    """Return the key under which a license, 'X' or 'X WITH Y', is looked up."""
    return " ".join(word for word in WHITE_SPACE.split(license_id) if word).lower()


def _unique_members(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, value in pairs:
        if name in result:
            raise SourceFormatError(f"an object has the member {name!r} twice")
        result[name] = value
    return result


def _json(data: bytes, what: str) -> Any:
    try:
        return json.loads(data, object_pairs_hook=_unique_members)
    except SourceFormatError as error:
        raise SourceFormatError(f"{what}: {error}") from None
    except (ValueError, RecursionError) as error:
        raise SourceFormatError(f"{what} is not JSON: {error!s:.200}") from None


def _one(files: Sequence[bytes], what: str) -> bytes:
    if len(files) != 1:
        raise SourceFormatError(f"{what} is one file, not {len(files)}")
    return files[0]


def _show(value: object) -> str:
    return f"{value!r:.80}"


def _string(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise SourceFormatError(f"{what} is {_show(value)}, which is not a string")
    return value


def _optional_string(value: object, what: str) -> str | None:
    return None if value is None else _string(value, what)


def _boolean(value: object, what: str) -> bool:
    if not isinstance(value, bool):
        raise SourceFormatError(f"{what} is {_show(value)}, which is not true or false")
    return value


def _list(value: object, what: str) -> list[Any]:
    if not isinstance(value, list):
        raise SourceFormatError(f"{what} is {_show(value)}, which is not a list")
    return cast(list[Any], value)  # type: ignore[redundant-cast]


def _strings(value: object, what: str) -> list[str]:
    return [_string(item, what) for item in _list(value, what)]


def _object(value: object, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise SourceFormatError(f"{what} is {_show(value)}, which is not an object")
    return cast(dict[str, Any], value)


def _field(document: Mapping[str, Any], name: str, what: str) -> Any:
    if name not in document:
        raise SourceFormatError(f"{what} has no {name!r}")
    return document[name]


def _record(seen: set[str], record_key: object, what: str) -> str:
    name = _string(record_key, what)
    if name in seen:
        raise SourceFormatError(f"{what} {name!r} occurs twice")
    seen.add(name)
    return name


def _add(entries: Entries, license_id: object, value: object, what: str) -> None:
    name = _string(license_id, f"a license of {what}")
    text = _string(value, f"the value {what} gives {name!r}")
    previous = entries.setdefault(key(name), text)
    if previous != text:
        raise SourceFormatError(f"{what} gives {name!r} both {previous!r} and {text!r}")


@dataclasses.dataclass(frozen=True)
class Marks:
    """The keys of the identifiers that a source marks as license exceptions, as unknown, and as deprecated."""

    exceptions: frozenset[str] = frozenset()
    unknown: frozenset[str] = frozenset()
    deprecated: frozenset[str] = frozenset()


def _spdx_license_list(files: Sequence[bytes]) -> tuple[Entries, Marks]:
    what = "the SPDX License List"
    if len(files) != 2:
        raise SourceFormatError(
            f"the SPDX License List needs both licenses.json and exceptions.json, not {len(files)} files"
        )
    licenses: list[Any] | None = None
    exceptions: list[Any] | None = None
    for data in files:
        parsed: Any = _json(data, "an SPDX License List file")
        document = cast(dict[str, Any], parsed) if isinstance(parsed, dict) else {}
        if "licenses" in document and "exceptions" in document:
            raise SourceFormatError("an SPDX License List file has both a licenses and an exceptions member")
        if "licenses" in document:
            if licenses is not None:
                raise SourceFormatError("the SPDX License List needs both licenses.json and exceptions.json, one of each")
            licenses = _list(document["licenses"], f"{what}'s licenses")
        elif "exceptions" in document:
            if exceptions is not None:
                raise SourceFormatError("the SPDX License List needs both licenses.json and exceptions.json, one of each")
            exceptions = _list(document["exceptions"], f"{what}'s exceptions")
        else:
            raise SourceFormatError("an SPDX License List file is neither licenses.json nor exceptions.json")
    if licenses is None or exceptions is None:
        raise SourceFormatError("the SPDX License List needs both licenses.json and exceptions.json, one of each")
    entries: Entries = {}
    marked: set[str] = set()
    deprecated: set[str] = set()
    lists = (
        (licenses, "licenseId", "license", "a license"),
        (exceptions, "licenseExceptionId", "exception", "an exception"),
    )
    for elements, id_field, kind, element_name in lists:
        seen: set[str] = set()
        for element in elements:
            item = _object(element, f"{element_name} of {what}")
            name = _record(seen, _field(item, id_field, f"{element_name} of {what}"), f"the {id_field} of {what}")
            where = f"{what}'s {name!r}"
            if _boolean(_field(item, "isDeprecatedLicenseId", where), f"isDeprecatedLicenseId of {where}"):
                deprecated.add(key(name))
            if kind == "exception":
                marked.add(key(name))
                _add(entries, name, SPDX_EXCEPTION, what)
            else:
                approved = _boolean(_field(item, "isOsiApproved", where), f"{what}'s isOsiApproved")
                _add(entries, name, "osi-approved" if approved else "listed", what)
    return entries, Marks(exceptions=frozenset(marked), deprecated=frozenset(deprecated))


def spdx_license_list(files: Sequence[bytes]) -> Entries:
    """Read licenses.json and exceptions.json of the SPDX License List: 'osi-approved' or 'listed' for a license, and
    'exception' for an exception."""
    return _spdx_license_list(files)[0]


def fsf_api(files: Sequence[bytes]) -> Entries:
    """Read licenses-full.json of spdx/fsf-api: 'libre' or 'non-free' for each SPDX identifier the FSF rates."""
    what = "fsf-api"
    document = _object(_json(_one(files, what), "fsf-api's licenses-full.json"), f"{what}'s licenses-full.json")
    licenses = _object(_field(document, "licenses", f"{what}'s licenses-full.json"), f"{what}'s licenses")
    entries: Entries = {}
    for fsf_id in sorted(licenses):
        item = _object(licenses[fsf_id], f"{what}'s {fsf_id!r}")
        tags = set(_strings(item.get("tags", []), f"the tags of {what}'s {fsf_id!r}"))
        if "libre" in tags and "non-free" in tags:
            raise SourceFormatError(f"fsf-api tags {fsf_id!r} both libre and non-free")
        identifiers = _object(item.get("identifiers", {}), f"the identifiers of {what}'s {fsf_id!r}")
        spdx_ids = _strings(identifiers.get("spdx", []), f"the SPDX identifiers of {what}'s {fsf_id!r}")
        value = "libre" if "libre" in tags else "non-free" if "non-free" in tags else None
        if value is None:
            continue
        for spdx_id in spdx_ids:
            _add(entries, spdx_id, value, what)
    return entries


def fedora_license_data(files: Sequence[bytes]) -> Entries:
    """Read the TOML files under data/ of a fedora-license-data release tarball: the license's statuses, joined by
    ', ' in sorted order when there are several, such as 'allowed-content, allowed-documentation'."""
    entries: Entries = {}
    seen: set[str] = set()
    try:
        with tarfile.open(fileobj=io.BytesIO(_one(files, "Fedora license data")), mode="r:gz") as archive:
            for member in archive:
                parts = member.name.split("/")
                if not (member.isfile() and len(parts) == 3 and parts[1] == "data" and parts[2].endswith(".toml")):
                    continue
                stream = archive.extractfile(member)
                if stream is None:
                    continue
                what = f"Fedora license data {_record(seen, member.name, 'the archive member')}"
                try:
                    record = tomllib.loads(stream.read().decode("utf-8"))
                except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
                    raise SourceFormatError(f"{what}: {error}") from None
                license = _object(_field(record, "license", what), f"the license table of {what}")
                expression = _string(_field(license, "expression", what), f"license.expression of {what}")
                if any(f" {operator} " in expression for operator in ("AND", "OR")):
                    continue
                status = _field(license, "status", what)
                statuses = [status] if isinstance(status, str) else _strings(status, f"license.status of {what}")
                _add(entries, expression, ", ".join(sorted(set(statuses))), "Fedora license data")
    except (tarfile.TarError, EOFError, OSError) as error:
        raise SourceFormatError(f"Fedora license data is not a gzipped tarball: {error}") from None
    if not entries:
        raise SourceFormatError("Fedora license data has no data/*.toml files")
    return entries


def blue_oak_copyleft(files: Sequence[bytes]) -> Entries:
    """Read Blue Oak Council's copyleft.json: the copyleft family's kind, such as 'weak' or 'network'."""
    what = "Blue Oak's copyleft list"
    document = _object(_json(_one(files, "Blue Oak copyleft"), "Blue Oak's copyleft.json"), what)
    entries: Entries = {}
    seen: set[str] = set()
    for kind, families in _object(_field(document, "families", what), f"the families of {what}").items():
        for family in _list(families, f"the {kind!r} families of {what}"):
            versions = _field(_object(family, f"a family of {what}"), "versions", f"a family of {what}")
            for version in _list(versions, f"the versions of a family of {what}"):
                version_id = _field(_object(version, f"a version of {what}"), "id", f"a version of {what}")
                _add(entries, _record(seen, version_id, f"the version id of {what}"), kind, what)
    return entries


def blue_oak_list(files: Sequence[bytes]) -> Entries:
    """Read Blue Oak Council's list.json of permissive licenses: the rating, such as 'Gold' or 'Lead'."""
    what = "Blue Oak's permissive list"
    document = _object(_json(_one(files, "Blue Oak list"), "Blue Oak's list.json"), what)
    entries: Entries = {}
    seen: set[str] = set()
    for element in _list(_field(document, "ratings", what), f"the ratings of {what}"):
        rating = _object(element, f"a rating of {what}")
        name = _field(rating, "name", f"a rating of {what}")
        for item in _list(_field(rating, "licenses", f"a rating of {what}"), f"the licenses of a rating of {what}"):
            license_id = _field(_object(item, f"a license of {what}"), "id", f"a license of {what}")
            _add(entries, _record(seen, license_id, f"the license id of {what}"), name, what)
    return entries


def osadl_copyleft(files: Sequence[bytes]) -> Entries:
    """Read OSADL's copyleft.json: 'Yes', 'Yes (restricted)', 'No' or 'Questionable'."""
    what = "OSADL's copyleft data"
    document = _object(_json(_one(files, "OSADL copyleft"), "OSADL's copyleft.json"), what)
    entries: Entries = {}
    for license_id, value in _object(_field(document, "copyleft", what), f"the copyleft member of {what}").items():
        _add(entries, license_id, value, what)
    return entries


@dataclasses.dataclass(frozen=True)
class _ScanCodeLicense:
    license_key: str
    names: tuple[str, ...]
    category: str
    is_deprecated: bool
    is_exception: bool


def _scancode_files(files: Sequence[bytes]) -> tuple[list[Any], list[dict[str, Any]]]:
    """Return the elements of ScanCode LicenseDB's index.json, the one file whose value is an array, and the
    per-license files, whose values are objects."""
    what = "ScanCode LicenseDB"
    index: list[Any] | None = None
    licenses: list[dict[str, Any]] = []
    for data in files:
        parsed: Any = _json(data, f"a file of {what}")
        if isinstance(parsed, list):
            if index is not None:
                raise SourceFormatError(f"{what} has two index files, whose values are arrays")
            index = cast(list[Any], parsed)  # type: ignore[redundant-cast]
        else:
            licenses.append(_object(parsed, f"a per-license file of {what}"))
    if index is None:
        raise SourceFormatError(f"{what} has no index.json, whose value is an array")
    return index, licenses


def _scancode_licenses(files: Sequence[bytes]) -> list[_ScanCodeLicense]:
    """Return the elements of ScanCode LicenseDB's index.json, checked and taken in the order that decides which of
    them gives a name its entry."""
    what = "ScanCode LicenseDB"
    licenses: list[_ScanCodeLicense] = []
    seen: set[str] = set()
    for element in _scancode_files(files)[0]:
        item = _object(element, f"an element of {what}")
        license_key = _record(seen, _field(item, "license_key", f"an element of {what}"), f"the license_key of {what}")
        where = f"{what}'s {license_key!r}"
        spdx = _optional_string(_field(item, "spdx_license_key", where), f"the spdx_license_key of {where}")
        others = [
            _optional_string(other, f"an other_spdx_license_keys element of {where}")
            for other in _list(_field(item, "other_spdx_license_keys", where), f"the other_spdx_license_keys of {where}")
        ]
        names = tuple(name for name in (LICENSEREF_SCANCODE + license_key, spdx, *others) if name)
        licenses.append(
            _ScanCodeLicense(
                license_key=license_key,
                names=names,
                category=_string(_field(item, "category", where), f"the category of {where}"),
                is_deprecated=_boolean(_field(item, "is_deprecated", where), f"is_deprecated of {where}"),
                is_exception=_boolean(_field(item, "is_exception", where), f"is_exception of {where}"),
            )
        )
    return sorted(licenses, key=lambda license: (license.is_deprecated, license.license_key))


def scancode_licensedb(files: Sequence[bytes]) -> Entries:
    """Read index.json of ScanCode LicenseDB: the category of the key that an SPDX identifier or a
    'LicenseRef-scancode-<key>' names, preferring a key that is not deprecated."""
    entries: Entries = {}
    for license in _scancode_licenses(files):
        for name in license.names:
            entries.setdefault(key(name), license.category)
    return entries


def _scancode_marks(files: Sequence[bytes]) -> Marks:
    """Return the LicenseRef-scancode- names that index.json marks as exceptions and that the per-license files mark
    as unknown."""
    what = "ScanCode LicenseDB"
    flags: dict[str, bool] = {}
    for license in _scancode_licenses(files):
        for name in license.names:
            if name.startswith(LICENSEREF_SCANCODE):
                flags.setdefault(key(name), license.is_exception)
    unknown: set[str] = set()
    seen: set[str] = set()
    for item in _scancode_files(files)[1]:
        license_key = _record(seen, _field(item, "key", f"a per-license file of {what}"), f"the key of {what}")
        if _boolean(item.get("is_unknown", False), f"is_unknown of {what}'s per-license file {license_key!r}"):
            unknown.add(key(LICENSEREF_SCANCODE + license_key))
    return Marks(exceptions=frozenset(k for k, flag in flags.items() if flag), unknown=frozenset(unknown))


READERS: Mapping[SourceFormat, Callable[[Sequence[bytes]], Entries]] = {
    "spdx-license-list": spdx_license_list,
    "fsf-api": fsf_api,
    "fedora-license-data": fedora_license_data,
    "blue-oak-copyleft": blue_oak_copyleft,
    "blue-oak-list": blue_oak_list,
    "osadl-copyleft": osadl_copyleft,
    "scancode-licensedb": scancode_licensedb,
}


MARK_READERS: Mapping[SourceFormat, Callable[[Sequence[bytes]], Marks]] = {
    "spdx-license-list": lambda files: _spdx_license_list(files)[1],
    "scancode-licensedb": _scancode_marks,
}


def read(format: SourceFormat, files: Sequence[bytes]) -> Entries:
    """Return the entries of a source's data files, given in the order the ruleset lists them."""
    try:
        return READERS[format](files)
    except SourceFormatError as error:
        raise SourceFormatError(f"the {format} data: {error}") from None
    except (KeyError, TypeError, AttributeError) as error:
        raise SourceFormatError(f"the {format} data does not have the expected layout: {error!r}") from None


def read_marks(format: SourceFormat, files: Sequence[bytes]) -> Marks:
    """Return the keys of the identifiers a source marks: the exceptions and the deprecated identifiers of the SPDX
    License List, and the LicenseRef-scancode- names that ScanCode LicenseDB marks as exceptions or as unknown; other
    formats mark none."""
    reader = MARK_READERS.get(format)
    if reader is None:
        return Marks()
    try:
        return reader(files)
    except SourceFormatError as error:
        raise SourceFormatError(f"the {format} data: {error}") from None
    except (KeyError, TypeError, AttributeError) as error:
        raise SourceFormatError(f"the {format} data does not have the expected layout: {error!r}") from None
