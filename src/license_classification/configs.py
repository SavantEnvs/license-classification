"""The configuration file of each component, where it is found, and how it is read."""

import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from license_classification import patterns, schema

APPLICATION = "license-classification"
PACKAGE = Path(__file__).parent / "configs"
"""The reference configs, which ship inside the package and apply wherever no other config is found."""

ScanConfigName = Literal["core", "scancode", "licensee"]
ConfigName = Literal["ruleset", ScanConfigName]
CONFIG_NAMES: tuple[ConfigName, ...] = ("ruleset", "core", "scancode", "licensee")
SCAN_CONFIG_NAMES: tuple[ScanConfigName, ...] = ("core", "scancode", "licensee")
Step = Literal["option", "user", "system", "package"]

_SCHEMAS: Mapping[ScanConfigName, schema.SchemaName] = {
    "core": "core",
    "scancode": "scancode",
    "licensee": "licensee",
}


def rules_problems(data: Mapping[str, Any]) -> list[str]:
    """Return the problems of a schema-valid provider config that its schema cannot express: rules of evidence that
    share an id."""
    found: list[str] = []
    seen: set[str] = set()
    for index, rule in enumerate(data["rules_of_evidence"]):
        if rule["id"] in seen:
            found.append(f"/rules_of_evidence/{index}/id: a second rule with the id {rule['id']!r}")
        seen.add(rule["id"])
    return found


_PROBLEMS: Mapping[ScanConfigName, Callable[[Mapping[str, Any]], list[str]]] = {
    "core": patterns.core_problems,
    "scancode": rules_problems,
    "licensee": rules_problems,
}


def content_problems(name: ScanConfigName, data: Mapping[str, Any]) -> list[str]:
    """Return the problems of a schema-valid configuration of a scan component that its schema cannot express."""
    return _PROBLEMS[name](data)


def file_name(name: ConfigName) -> str:
    """Return the file name of a component's configuration."""
    return f"{name}.json"


def reference(name: ConfigName) -> Path:
    """Return the path of a reference config inside the package."""
    return PACKAGE / file_name(name)


def _directories(variable: str, default: str) -> list[Path]:
    """Return the absolute directories of a colon-separated XDG variable, or of its default when it is unset or
    empty."""
    value = os.environ.get(variable) or default
    return [Path(entry) for entry in value.split(":") if entry and os.path.isabs(entry)]


def config_home() -> Path:
    """Return the user's configuration directory, $XDG_CONFIG_HOME or ~/.config."""
    value = os.environ.get("XDG_CONFIG_HOME", "")
    return Path(value) if os.path.isabs(value) else Path.home() / ".config"


def config_dirs() -> list[Path]:
    """Return the system's configuration directories, $XDG_CONFIG_DIRS or /etc/xdg."""
    return _directories("XDG_CONFIG_DIRS", "/etc/xdg")


def data_dirs() -> list[Path]:
    """Return the system's data directories, $XDG_DATA_DIRS or /usr/local/share and /usr/share."""
    return _directories("XDG_DATA_DIRS", "/usr/local/share:/usr/share")


@dataclass(frozen=True)
class Location:
    """Where a component's configuration file is, the step of the lookup that found it, and whether it exists."""

    name: ConfigName
    path: Path
    step: Step
    exists: bool = True

    def render(self) -> str:
        """Return the line by which the config command shows the location."""
        found = "" if self.exists else ", not found"
        return f"{self.name}: {self.path} ({self.step}{found})"


class ConfigNotFound(Exception):
    """A configuration file that a command-line option names but that does not exist."""

    def __init__(self, name: ConfigName, path: Path) -> None:
        self.name = name
        self.path = path
        super().__init__(f"{path}: the {name} config given with --{name} does not exist")


def locate(name: ConfigName, option: Path | None) -> Location:
    """Return where a component's configuration is found: the option, the user's and the system's configuration
    directories, and the package, in that order."""
    if option is not None:
        path = option if option.is_absolute() else Path.cwd() / option
        return Location(name, path, "option", path.exists())
    candidates: list[tuple[Path, Step]] = [(config_home() / APPLICATION / file_name(name), "user")]
    candidates.extend((directory / APPLICATION / file_name(name), "system") for directory in config_dirs())
    for path, step in candidates:
        if path.exists():
            return Location(name, path, step)
    return Location(name, reference(name), "package", reference(name).exists())


def resolve(name: ConfigName, option: Path | None) -> Path:
    """Return the path of a component's configuration file, an option as given, or raise ConfigNotFound when an option
    names no file."""
    location = locate(name, option)
    if option is not None and not location.exists:
        raise ConfigNotFound(name, option)
    return location.path if option is None else option


def read(name: ScanConfigName, path: Path) -> dict[str, Any]:
    """Read the configuration file of a component of the scan strictly and check that it is valid, raising OSError or
    schema.DocumentError."""
    document: dict[str, Any] = schema.read(path, _SCHEMAS[name])
    found = content_problems(name, document)
    if found:
        raise schema.DocumentError(str(path), found)
    return document


def load(name: ScanConfigName, option: Path | None) -> dict[str, Any]:
    """Resolve and read the configuration file of a component of the scan, returning its JSON value."""
    return read(name, resolve(name, option))
