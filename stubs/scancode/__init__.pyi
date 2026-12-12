from collections.abc import Callable
from typing import Any

class Scanner:
    def __init__(self, name: str, function: Callable[..., Any]) -> None: ...
