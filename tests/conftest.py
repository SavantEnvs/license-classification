from pathlib import Path

import pytest

from license_classification import sourcedata


@pytest.fixture(autouse=True)
def isolated_locations(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep every test away from the configs and the source data installed on the machine that runs it."""
    root: Path = tmp_path_factory.mktemp("xdg")
    for variable in ("XDG_CONFIG_HOME", "XDG_CONFIG_DIRS", "XDG_DATA_DIRS", "XDG_CACHE_HOME"):
        monkeypatch.setenv(variable, str(root / variable.lower()))
    monkeypatch.delenv(sourcedata.CACHE_ENV, raising=False)
