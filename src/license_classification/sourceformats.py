"""Readers that turn the data files of a source into its entries: a license, 'X' or 'X WITH Y', and the value the
source gives it."""

import io
import json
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


def key(license_id: str) -> str:
    """Return the key under which a license, 'X' or 'X WITH Y', is looked up."""
    return " ".join(license_id.split()).lower()


def _json(data: bytes, what: str) -> Any:
    try:
        return json.loads(data)
    except (ValueError, RecursionError) as error:
        raise SourceFormatError(f"{what} is not JSON: {error!s:.200}") from None


def _one(files: Sequence[bytes], what: str) -> bytes:
    if len(files) != 1:
        raise SourceFormatError(f"{what} is one file, not {len(files)}")
    return files[0]


def _string(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise SourceFormatError(f"{what} gives the value {value!r}, which is not a string")
    return value


def _add(entries: Entries, license_id: str, value: object, what: str) -> None:
    previous = entries.setdefault(key(license_id), _string(value, what))
    if previous != value:
        raise SourceFormatError(f"{what} gives {license_id!r} both {previous!r} and {value!r}")


def spdx_license_list(files: Sequence[bytes]) -> Entries:
    """Read licenses.json and exceptions.json of the SPDX License List: 'osi-approved' or 'listed' for a license, and
    'exception' for an exception."""
    if len(files) != 2:
        raise SourceFormatError(
            f"the SPDX License List needs both licenses.json and exceptions.json, not {len(files)} files"
        )
    licenses: list[Any] | None = None
    exceptions: list[Any] | None = None
    for data in files:
        parsed: Any = _json(data, "an SPDX License List file")
        document = cast(dict[str, Any], parsed) if isinstance(parsed, dict) else {}
        if "licenses" in document:
            licenses = document["licenses"]
        elif "exceptions" in document:
            exceptions = document["exceptions"]
        else:
            raise SourceFormatError("an SPDX License List file is neither licenses.json nor exceptions.json")
    if licenses is None or exceptions is None:
        raise SourceFormatError("the SPDX License List needs both licenses.json and exceptions.json, one of each")
    entries: Entries = {}
    for item in licenses:
        _add(entries, item["licenseId"], "osi-approved" if item.get("isOsiApproved") else "listed", "the SPDX License List")
    for item in exceptions:
        _add(entries, item["licenseExceptionId"], SPDX_EXCEPTION, "the SPDX License List")
    return entries


def fsf_api(files: Sequence[bytes]) -> Entries:
    """Read licenses-full.json of spdx/fsf-api: 'libre' or 'non-free' for each SPDX identifier the FSF rates."""
    document = _json(_one(files, "fsf-api"), "fsf-api's licenses-full.json")
    entries: Entries = {}
    for fsf_id in sorted(document["licenses"]):
        item = document["licenses"][fsf_id]
        tags = set(item.get("tags", []))
        if "libre" in tags and "non-free" in tags:
            raise SourceFormatError(f"fsf-api tags {fsf_id!r} both libre and non-free")
        value = "libre" if "libre" in tags else "non-free" if "non-free" in tags else None
        if value is None:
            continue
        for spdx_id in item.get("identifiers", {}).get("spdx", []):
            _add(entries, spdx_id, value, "fsf-api")
    return entries


def fedora_license_data(files: Sequence[bytes]) -> Entries:
    """Read the TOML files under data/ of a fedora-license-data release tarball: the license's statuses, joined by
    ', ' in sorted order when there are several, such as 'allowed-content, allowed-documentation'."""
    entries: Entries = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(_one(files, "Fedora license data")), mode="r:gz") as archive:
            for member in archive:
                parts = member.name.split("/")
                if not (member.isfile() and len(parts) == 3 and parts[1] == "data" and parts[2].endswith(".toml")):
                    continue
                stream = archive.extractfile(member)
                if stream is None:
                    continue
                try:
                    record = tomllib.loads(stream.read().decode("utf-8"))
                except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
                    raise SourceFormatError(f"Fedora license data {member.name}: {error}") from None
                expression: str = record["license"]["expression"]
                if any(f" {operator} " in expression for operator in ("AND", "OR")):
                    continue
                status = record["license"]["status"]
                statuses: list[str] = [status] if isinstance(status, str) else status
                _add(entries, expression, ", ".join(sorted(set(statuses))), "Fedora license data")
    except (tarfile.TarError, EOFError, OSError) as error:
        raise SourceFormatError(f"Fedora license data is not a gzipped tarball: {error}") from None
    if not entries:
        raise SourceFormatError("Fedora license data has no data/*.toml files")
    return entries


def blue_oak_copyleft(files: Sequence[bytes]) -> Entries:
    """Read Blue Oak Council's copyleft.json: the copyleft family's kind, such as 'weak' or 'network'."""
    document = _json(_one(files, "Blue Oak copyleft"), "Blue Oak's copyleft.json")
    entries: Entries = {}
    for kind, families in document["families"].items():
        for family in families:
            for version in family["versions"]:
                _add(entries, version["id"], kind, "Blue Oak's copyleft list")
    return entries


def blue_oak_list(files: Sequence[bytes]) -> Entries:
    """Read Blue Oak Council's list.json of permissive licenses: the rating, such as 'Gold' or 'Lead'."""
    document = _json(_one(files, "Blue Oak list"), "Blue Oak's list.json")
    entries: Entries = {}
    for rating in document["ratings"]:
        for item in rating["licenses"]:
            _add(entries, item["id"], rating["name"], "Blue Oak's permissive list")
    return entries


def osadl_copyleft(files: Sequence[bytes]) -> Entries:
    """Read OSADL's copyleft.json: 'Yes', 'Yes (restricted)', 'No' or 'Questionable'."""
    document = _json(_one(files, "OSADL copyleft"), "OSADL's copyleft.json")
    entries: Entries = {}
    for license_id, value in document["copyleft"].items():
        _add(entries, license_id, value, "OSADL's copyleft data")
    return entries


def scancode_licensedb(files: Sequence[bytes]) -> Entries:
    """Read index.json of ScanCode LicenseDB: the category of the key that an SPDX identifier or a
    'LicenseRef-scancode-<key>' names, preferring a key that is not deprecated."""
    document = _json(_one(files, "ScanCode LicenseDB"), "ScanCode LicenseDB's index.json")
    entries: Entries = {}
    for item in sorted(document, key=lambda item: (bool(item["is_deprecated"]), item["license_key"])):
        names: list[str | None] = [LICENSEREF_SCANCODE + item["license_key"], item["spdx_license_key"], *(item["other_spdx_license_keys"] or [])]
        category = _string(item["category"], "ScanCode LicenseDB")
        for name in names:
            if name:
                entries.setdefault(key(name), category)
    return entries


READERS: Mapping[SourceFormat, Callable[[Sequence[bytes]], Entries]] = {
    "spdx-license-list": spdx_license_list,
    "fsf-api": fsf_api,
    "fedora-license-data": fedora_license_data,
    "blue-oak-copyleft": blue_oak_copyleft,
    "blue-oak-list": blue_oak_list,
    "osadl-copyleft": osadl_copyleft,
    "scancode-licensedb": scancode_licensedb,
}


def _spdx_license_list_exceptions(files: Sequence[bytes]) -> frozenset[str]:
    return frozenset(k for k, v in spdx_license_list(files).items() if v == SPDX_EXCEPTION)


def _scancode_licensedb_exceptions(files: Sequence[bytes]) -> frozenset[str]:
    document = _json(_one(files, "ScanCode LicenseDB"), "ScanCode LicenseDB's index.json")
    flags: dict[str, bool] = {}
    for item in sorted(document, key=lambda item: (bool(item["is_deprecated"]), item["license_key"])):
        names: list[str | None] = [
            LICENSEREF_SCANCODE + item["license_key"],
            item["spdx_license_key"],
            *(item["other_spdx_license_keys"] or []),
        ]
        for name in names:
            if name and name.startswith(LICENSEREF_SCANCODE):
                flags.setdefault(key(name), bool(item["is_exception"]))
    return frozenset(k for k, flag in flags.items() if flag)


EXCEPTION_READERS: Mapping[SourceFormat, Callable[[Sequence[bytes]], frozenset[str]]] = {
    "spdx-license-list": _spdx_license_list_exceptions,
    "scancode-licensedb": _scancode_licensedb_exceptions,
}


def read(format: SourceFormat, files: Sequence[bytes]) -> Entries:
    """Return the entries of a source's data files, given in the order the ruleset lists them."""
    try:
        return READERS[format](files)
    except (KeyError, TypeError, AttributeError) as error:
        raise SourceFormatError(f"the {format} data does not have the expected layout: {error!r}") from None


def read_exceptions(format: SourceFormat, files: Sequence[bytes]) -> frozenset[str]:
    """Return the keys of the identifiers a source names as license exceptions: every exception of the SPDX License
    List, and every LicenseRef-scancode- name of a ScanCode LicenseDB exception; other formats name none."""
    reader = EXCEPTION_READERS.get(format)
    if reader is None:
        return frozenset()
    try:
        return reader(files)
    except (KeyError, TypeError, AttributeError) as error:
        raise SourceFormatError(f"the {format} data does not have the expected layout: {error!r}") from None
