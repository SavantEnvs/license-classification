import tomllib
from pathlib import Path

import license_classification


def test_the_package_version_is_the_version_in_pyproject() -> None:
    with (Path(__file__).parent.parent / "pyproject.toml").open("rb") as stream:
        assert license_classification.__version__ == tomllib.load(stream)["project"]["version"]
