"""Example documents shared by the tests."""

import copy
from typing import Any

from license_classification import canonical, configs

SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64
SHA_D = "d" * 64
COMMIT = "0123456789abcdef0123456789abcdef01234567"
TREE = "89abcdef0123456789abcdef0123456789abcdef"
PRODUCER = {"name": "license-classification", "version": "0.1.0"}
SCANCODE = {"name": "scancode-toolkit", "version": "33.0.0"}
LICENSEE = {"name": "licensee", "version": "10.1.0"}
CORE: dict[str, Any] = {
    "schema_version": 1,
    "license_files": ["licen[cs]e", "copying", "!*.c"],
    "declaring_files": ["/readme", "/readme.*", "!*third[-_.]party*"],
    "manifests": ["/package.json"],
}
SCANCODE_CONFIG: dict[str, Any] = {
    "schema_version": 1,
    "license_score": 0,
    "timeout": 600,
    "memory_limit": 4294967296,
    "declaring_flags": ["is_license_text", "is_license_notice", "is_license_tag"],
    "rules_of_evidence": [
        {"id": "S1", "own_matches": "none", "verdict": "excluded", "reason": "copied from another file"},
        {"id": "S2", "kinds": ["license", "manifest"], "verdict": "admitted", "reason": "a license file declares"},
        {"id": "S3", "kinds": ["readme", "reference"], "own_matches": "all-declaring", "verdict": "admitted",
         "reason": "a text, a notice, or a tag declares"},
        {"id": "S4", "kinds": ["readme", "reference"], "own_matches": "none-declaring", "verdict": "excluded",
         "reason": "a mention does not declare"},
        {"id": "S5", "kinds": ["readme", "reference"], "unknown": True, "verdict": "excluded",
         "reason": "an unidentified text does not declare"},
        {"id": "S6", "kinds": ["readme", "reference"], "own_matches": "repeating", "verdict": "admitted",
         "reason": "a declaration that mentions its own licenses"},
        {"id": "S7", "kinds": ["readme", "reference"], "verdict": "contested", "reason": "a declaration and a mention"},
    ],
}
LICENSEE_CONFIG: dict[str, Any] = {
    "schema_version": 1,
    "confidence": 70,
    "rules_of_evidence": [
        {"id": "L1", "matchers": ["exact", "dice"], "verdict": "admitted", "reason": "a text"},
        {"id": "L2", "matchers": ["reference"], "verdict": "excluded", "reason": "a mention"},
    ],
}


def record(content: dict[str, Any]) -> dict[str, Any]:
    """Return the config record of a configuration, with a copy of its content."""
    return {"sha256": canonical.sha256(content), "content": copy.deepcopy(content)}


def producer() -> dict[str, Any]:
    """Return the producer of example evidence, with its core config."""
    return {**PRODUCER, "config": record(CORE)}


def provider(
    tool: dict[str, str], config: dict[str, Any] | None = None, unknown: list[str] | None = None
) -> dict[str, Any]:
    """Return an evidence provider of example evidence, with its config and its unknown identifiers."""
    return {**tool, "config": record(SCANCODE_CONFIG if config is None else config), "unknown": unknown or []}


def reference_config(name: configs.ScanConfigName) -> dict[str, Any]:
    """Return the JSON value of a reference config of the scan."""
    return configs.read(name, configs.reference(name))


def scancode_raw(rule: str, **flags: bool) -> dict[str, Any]:
    """Return ScanCode's description of a match of a rule, with the given flags of the rule set."""
    return {
        "rule_identifier": rule,
        "score": "100.0",
        "matched_length": 12,
        "match_coverage": "100.0",
        "rule_relevance": 100,
        **{f"is_license_{name}": flags.get(name, False) for name in ("text", "notice", "reference", "tag", "intro", "clue")},
        "referenced_filenames": [],
    }


def evidence() -> dict[str, Any]:
    """Return a valid license evidence document with a license file, a README, and a file that the README refers to."""
    unknown = "LicenseRef-scancode-unknown-license-reference"
    see = {**scancode_raw("unknown-license-reference_20.RULE", reference=True), "referenced_filenames": ["GNU_GPL"]}
    document: dict[str, Any] = {
        "schema_version": 1,
        "snapshot": {"repository": "https://github.com/example/project", "commit": COMMIT, "tree": TREE},
        "producer": producer(),
        "providers": [provider(LICENSEE, LICENSEE_CONFIG), provider(SCANCODE, unknown=[unknown])],
        "files": [
            {"path": "GNU_GPL", "sha256": SHA_B, "text_sha256": SHA_B, "kind": "reference", "referenced_by": ["README"]},
            {"path": "LICENSE", "sha256": SHA_A, "text_sha256": SHA_A, "kind": "license", "pattern": "licen[cs]e"},
            {
                "path": "README",
                "sha256": SHA_C,
                "text_sha256": SHA_C,
                "kind": "readme",
                "pattern": "/readme",
                "errors": [{"provider": LICENSEE, "message": "licensee could not read the file"}],
            },
        ],
        "findings": [
            {"path": "GNU_GPL", "provider": SCANCODE, "detections": []},
            {
                "path": "LICENSE",
                "provider": LICENSEE,
                "detections": [
                    {
                        "expression": "MIT",
                        "text_sha256": SHA_A,
                        "verdict": "admitted",
                        "rule_of_evidence": "L1",
                        "matches": [
                            {
                                "expression": "MIT",
                                "from_file": "LICENSE",
                                "text_sha256": SHA_A,
                                "raw": {"name": "dice", "confidence": "98.25"},
                            }
                        ],
                    }
                ],
            },
            {
                "path": "LICENSE",
                "provider": SCANCODE,
                "detections": [
                    {
                        "expression": "MIT OR Apache-2.0",
                        "text_sha256": SHA_A,
                        "verdict": "admitted",
                        "rule_of_evidence": "S2",
                        "matches": [
                            {
                                "expression": "MIT OR Apache-2.0",
                                "from_file": "LICENSE",
                                "start_line": 1,
                                "end_line": 21,
                                "text_sha256": SHA_A,
                                "raw": scancode_raw("mit_or_apache-2.0_1.RULE", text=True),
                            }
                        ],
                    }
                ],
            },
            {
                "path": "README",
                "provider": SCANCODE,
                "detections": [
                    {
                        "expression": unknown,
                        "text_sha256": SHA_D,
                        "verdict": "excluded",
                        "rule_of_evidence": "S4",
                        "matches": [
                            {
                                "expression": unknown,
                                "from_file": "README",
                                "start_line": 3,
                                "end_line": 3,
                                "text_sha256": SHA_D,
                                "raw": see,
                            }
                        ],
                    }
                ],
            },
        ],
        "readings": [
            {
                "id": "r1",
                "kind": "declared",
                "statement": "The README says the two licenses are alternatives.",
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
                "statement": "GNU_GPL covers only the build scripts.",
                "files": ["GNU_GPL"],
                "reader": {"kind": "agent", "id": "reader-model"},
                "date": "2026-12-02",
                "supersedes": [],
                "path": "GNU_GPL",
                "role": "build",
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
    return copy.deepcopy(document)


def ruleset() -> dict[str, Any]:
    """Return a valid ruleset with no defaults on licenses."""
    return {
        "schema_version": 1,
        "name": "reference",
        "version": "1.0.0",
        "providers": {"order": ["scancode-toolkit", "licensee"], "combining": "first-applicable"},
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
    roles["project"]["settled_by"] = {"LICENSE": {"kind": "scan"}}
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
