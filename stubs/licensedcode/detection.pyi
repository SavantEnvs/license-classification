from typing import Any

class LicenseDetectionFromResult:
    matches: list[Any]
    @classmethod
    def from_license_detection_mapping(
        cls, license_detection_mapping: Any, file_path: str
    ) -> "LicenseDetectionFromResult": ...

def find_referenced_resource(referenced_filename: str, resource: Any, codebase: Any, **kwargs: Any) -> Any: ...
