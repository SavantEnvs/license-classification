"""Example documents shared by the tests."""

import copy
from typing import Any

from license_classification import canonical, configs

SHA_A = "a" * 64
SHA_B = "b" * 64
COMMIT = "0123456789abcdef0123456789abcdef01234567"
TREE = "89abcdef0123456789abcdef0123456789abcdef"
PRODUCER = {"name": "license-classification", "version": "0.1.0"}
SCANCODE = {"name": "scancode-toolkit", "version": "33.0.0"}
CORE: dict[str, Any] = {
    "schema_version": 1,
    "license_files": ["licen[cs]e", "copying", "!*.c"],
    "declaring_files": ["/readme", "/readme.*", "!*third[-_.]party*"],
    "declaring_labels": ["text", "notice", "tag"],
    "manifests": ["/package.json"],
}
DECLARED_BY_LICENSE: dict[str, Any] = {"by": "license_files", "pattern": "licen[cs]e"}
DECLARES = "declares the project's license"
ROLES: dict[str, Any] = {
    "schema_version": 1,
    "name": "example",
    "version": "1.0.0",
    "rules": [
        {"pattern": "vendor/", "role": "vendored", "reason": "a directory of third-party code"},
        {"kind": "submodule", "role": "vendored", "reason": "a git submodule declared in .gitmodules"},
    ],
}
SCANCODE_CONFIG: dict[str, Any] = {"schema_version": 1, "license_score": 0, "timeout": 600}
LICENSEE_CONFIG: dict[str, Any] = {"schema_version": 1, "confidence": 70}


def record(content: dict[str, Any]) -> dict[str, Any]:
    """Return the config record of a configuration, with a copy of its content."""
    return {"sha256": canonical.sha256(content), "content": copy.deepcopy(content)}


def producer() -> dict[str, Any]:
    """Return the producer of example evidence, with its core config."""
    return {**PRODUCER, "config": record(CORE)}


def tool_run(tool: dict[str, str], config: dict[str, Any] | None = None) -> dict[str, Any]:
    """Return a scanning tool of example evidence, with its config."""
    return {**tool, "config": record(SCANCODE_CONFIG if config is None else config)}


def reference_config(name: configs.ScanConfigName) -> dict[str, Any]:
    """Return the JSON value of a reference config of the scan."""
    return configs.read(name, configs.reference(name))


def evidence() -> dict[str, Any]:
    """Return a valid license evidence document of a deep scan, with one declaring and one discovered file."""
    return {
        "schema_version": 1,
        "snapshot": {"repository": "https://github.com/example/project", "commit": COMMIT, "tree": TREE},
        "producer": producer(),
        "tools": [tool_run(SCANCODE)],
        "deep": True,
        "roles_file": record(ROLES),
        "files": [
            {
                "path": "LICENSE",
                "sha256": SHA_A,
                "role": "project",
                "role_reason": DECLARES,
                "declaration": dict(DECLARED_BY_LICENSE),
            },
            {
                "path": "vendor/codec/LICENSE",
                "sha256": SHA_B,
                "role": "vendored",
                "role_reason": "under vendor/, compiled by the top-level build",
            },
        ],
        "findings": [
            {
                "path": "LICENSE",
                "tool": {"name": "scancode-toolkit", "version": "33.0.0"},
                "detections": [
                    {
                        "kind": "license",
                        "expression": "MIT OR Apache-2.0",
                        "scores": {"score": "100.0"},
                        "matches": [
                            {
                                "rule": "mit_or_apache-2.0_1.RULE",
                                "labels": ["text"],
                                "expression": "MIT OR Apache-2.0",
                                "start_line": 1,
                                "end_line": 21,
                            }
                        ],
                    }
                ],
            },
            {
                "path": "vendor/codec/LICENSE",
                "tool": {"name": "scancode-toolkit", "version": "33.0.0"},
                "detections": [
                    {"kind": "license", "expression": "LicenseRef-scancode-public-domain", "scores": {"matched_length": 12}},
                    {"kind": "unknown", "text_sha256": SHA_A, "scores": {"score": "41.5"}},
                ],
            },
        ],
        "readings": [
            {
                "id": "r1",
                "kind": "declared",
                "statement": "The README says the two license files are alternatives.",
                "files": ["LICENSE"],
                "reader": {"kind": "person", "id": "reviewer@example.com"},
                "date": "2026-12-01",
                "supersedes": [],
                "scope": ".",
                "expression": "MIT OR Apache-2.0",
            },
            {
                "id": "r2",
                "kind": "role",
                "statement": "vendor/codec is a bundled copy of another project.",
                "files": ["vendor/codec/LICENSE"],
                "reader": {"kind": "agent", "id": "reader-model"},
                "date": "2026-12-02",
                "supersedes": [],
                "path": "vendor/codec",
                "role": "vendored",
            },
            {
                "id": "r3",
                "kind": "note",
                "statement": "The README repeats the dual license.",
                "files": ["LICENSE"],
                "reader": {"kind": "person", "id": "reviewer@example.com"},
                "date": "2026-12-03",
                "supersedes": ["r1"],
            },
        ],
    }


def ruleset() -> dict[str, Any]:
    """Return a valid ruleset with no defaults on licenses."""
    return {
        "schema_version": 1,
        "name": "reference",
        "version": "1.0.0",
        "sources": {
            "spdx": {
                "title": "SPDX License List",
                "format": "spdx-license-list",
                "version": "3.29.0",
                "data_license": "NOASSERTION",
                "files": [{"url": "https://example.org/spdx/licenses.json", "sha256": SHA_A}],
                "vocabulary": ["osi-approved", "listed"],
            },
            "scancode": {
                "title": "ScanCode LicenseDB",
                "format": "scancode-licensedb",
                "version": "33.0.0",
                "data_license": "CC-BY-4.0",
                "files": [{"url": "https://example.org/scancode/index.json", "sha256": SHA_B}],
                "vocabulary": ["Permissive", "Copyleft", "Copyleft Limited", "Public Domain", "Proprietary Free"],
            },
        },
        "authorities": {
            "open-source": {
                "prompt": "Is {subject} an open-source license?",
                "answers": ["yes", "no"],
                "combining": "first-applicable",
                "order": [
                    {"source": "spdx", "map": {"osi-approved": "yes"}},
                    {"source": "scancode", "map": {"Proprietary Free": "no", "*": "yes"}},
                ],
            },
            "copyleft": {
                "prompt": "How strong is the copyleft of {subject}?",
                "answers": ["strong", "weak", "none", "public-domain"],
                "combining": "first-applicable",
                "ask_when": {"open-source": ["yes"]},
                "order": [
                    {
                        "source": "scancode",
                        "map": {
                            "Copyleft": "strong",
                            "Copyleft Limited": "weak",
                            "Permissive": "none",
                            "Public Domain": "public-domain",
                        },
                    }
                ],
            },
        },
        "combination": {
            "classes": [
                {"when": {"open-source": ["no"]}, "class": "non-open-source"},
                {"when": {"copyleft": ["strong"]}, "class": "strong"},
                {"when": {"copyleft": ["weak"]}, "class": "weak"},
                {"when": {"copyleft": ["none", "public-domain"]}, "class": "permissive"},
            ],
            "ranking": ["non-open-source", "strong", "weak", "permissive"],
            "exceptions": {"walks": ["pair", "base"], "reason": "an exception grants additional permissions"},
            "and": "most-restrictive",
            "or": "least-restrictive",
            "roles": treatments(),
        },
        "defaults": [
            {
                "id": "codec-text",
                "applies_to": {"text_sha256": SHA_A},
                "question": "open-source",
                "answer": "yes",
                "reason": "the text grants use, modification, and redistribution",
                "reference": "contract section 4.2",
            },
            {
                "id": "codec-copyleft",
                "applies_to": {"text_sha256": SHA_A},
                "question": "copyleft",
                "answer": "none",
                "reason": "the text places no conditions on derived works",
                "reference": "contract section 4.3",
            },
        ],
    }


def treatments() -> dict[str, str]:
    """Return the role treatments of the reference ruleset."""
    counted = {"project", "vendored", "assets"}
    return {
        r: "count" if r in counted else "undetermined" if r == "unclear" else "ignore"
        for r in ("project", "vendored", "build", "test", "docs", "example", "optional", "assets", "unclear")
    }


def license_default(license_id: str, question: str = "copyleft", answer: str = "weak") -> dict[str, Any]:
    """Return a default on a license."""
    return {
        "id": f"default-{license_id.replace(' ', '-')}",
        "applies_to": {"license": license_id},
        "question": question,
        "answer": answer,
        "reason": "no authority classifies it",
        "reference": "contract section 5",
    }


def determination() -> dict[str, Any]:
    """Return a valid, determined determination."""
    roles: dict[str, dict[str, Any]] = {
        r: {"treatment": t, "settled_by": {}} for r, t in treatments().items()
    }
    roles["project"]["settled_by"] = {"LICENSE": {"kind": "scan", "reason": DECLARES}}
    return {
        "schema_version": 1,
        "ruleset": {"name": "reference", "version": "1.0.0", "sha256": SHA_A},
        "evidence": {
            "sha256": SHA_B,
            "snapshot": {"repository": "https://github.com/example/project", "commit": COMMIT, "tree": TREE},
        },
        "licenses": [
            {
                "subject": {"kind": "license", "license": "MIT"},
                "paths": ["LICENSE"],
                "answers": {
                    "open-source": {
                        "answer": "yes",
                        "decided_by": {
                            "kind": "source",
                            "source": "spdx",
                            "version": "3.29.0",
                            "value": "osi-approved",
                            "map_key": "osi-approved",
                        },
                    },
                    "copyleft": {
                        "answer": "none",
                        "decided_by": {
                            "kind": "source",
                            "source": "scancode",
                            "version": "33.0.0",
                            "value": "Permissive",
                            "map_key": "Permissive",
                        },
                    },
                },
                "class": "permissive",
            }
        ],
        "roles": roles,
        "concluded": {"class": "permissive", "expression": "MIT"},
        "status": "determined",
        "open_items": [],
    }


def set_at(document: dict[str, Any], path: str, value: Any) -> dict[str, Any]:
    """Set the value at a '/'-separated path in a document and return the document."""
    *parents, last = path.split("/")
    target: Any = document
    for part in parents:
        target = child(target, part)
    target[_key(last)] = value
    return document


def child(target: Any, part: str) -> Any:
    """Return the element of a JSON array or object named by one path segment."""
    return target[_key(part)]


def _key(part: str) -> str | int:
    return int(part) if part.isdigit() else part
