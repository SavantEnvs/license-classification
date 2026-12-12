from collections.abc import Callable, Mapping, Sequence
from typing import Any

from scancode import Scanner

plugin_options: list[Any]

def run_codebase_plugins(
    stage: str, plugins: Sequence[Any], codebase: Any, kwargs: Mapping[str, Any], echo_func: Callable[..., None]
) -> bool: ...
def scan_resource(
    location_path: tuple[str, str],
    scanners: Sequence[Scanner],
    timeout: int = ...,
    with_timing: bool = ...,
    with_threading: bool = ...,
    use_cached_results: bool = ...,
) -> tuple[str, str, list[str], float, dict[str, Any], dict[str, float] | None]: ...
