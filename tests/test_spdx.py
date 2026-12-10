from pathlib import Path

import pytest

from license_classification import canonical, cli, schema, spdx
from tests import helpers


@pytest.mark.parametrize(
    "expression",
    [
        "A B",
        "A AND ()",
        "()",
        "A AND",
        "OR A",
        "(A",
        "A)",
        "A WITH (B)",
        "A WITH B WITH C",
        "(A WITH B) WITH C",
        "A WITH",
        "and",
        "A AND with",
        " A",
        "A ",
        "",
        "A\tAND B",
        "A, B",
        "A AND B and",
        "A AND B AND",
        "(A) B OR",
        "(OR B",
    ],
)
def test_an_expression_outside_the_grammar_is_rejected(expression: str) -> None:
    with pytest.raises(spdx.ExpressionSyntaxError):
        spdx.parse(expression)
    with pytest.raises(spdx.ExpressionSyntaxError):
        spdx.licenses(expression)


@pytest.mark.parametrize(
    ("expression", "rendered"),
    [
        ("MIT", "MIT"),
        ("mit or Apache-2.0", "Apache-2.0 OR mit"),
        ("a OR b AND c", "a OR (b AND c)"),
        ("((A OR B) AND C) OR (C AND (B OR A))", "(A OR B) AND C"),
        ("(((MIT)))", "MIT"),
        ("(A)AND(B)", "A AND B"),
        ("A  AND   B", "A AND B"),
        ("MIT OR GPL-2.0-only with Classpath-exception-2.0", "GPL-2.0-only WITH Classpath-exception-2.0 OR MIT"),
        (
            "(GPL-2.0-or-later WITH Classpath-exception-2.0 OR MIT) AND BSD-3-Clause",
            "BSD-3-Clause AND (GPL-2.0-or-later WITH Classpath-exception-2.0 OR MIT)",
        ),
        ("LicenseRef-scancode-public-domain AND MIT", "LicenseRef-scancode-public-domain AND MIT"),
        (
            "LicenseRef-scancode-x WITH LicenseRef-scancode-y-exception",
            "LicenseRef-scancode-x WITH LicenseRef-scancode-y-exception",
        ),
        ("ANDROID OR ORACLE", "ANDROID OR ORACLE"),
    ],
)
def test_a_valid_expression_parses_to_its_normal_form(expression: str, rendered: str) -> None:
    assert spdx.render(spdx.parse(expression)) == rendered


def test_licenses_are_listed_in_order_of_appearance() -> None:
    assert spdx.licenses("MIT OR (Apache-2.0 AND GPL-2.0-only WITH Classpath-exception-2.0) OR MIT") == [
        "MIT",
        "Apache-2.0",
        "GPL-2.0-only WITH Classpath-exception-2.0",
    ]


def test_a_text_licenseref_is_kept_out_of_the_evidence() -> None:
    document = helpers.evidence()
    document["findings"][0]["detections"][0]["expression"] = f"MIT AND LicenseRef-sha256-{helpers.SHA_A}"
    assert schema.problems("license-evidence", document) != []


def test_a_text_licenseref_is_allowed_in_a_concluded_expression() -> None:
    document = helpers.determination()
    document["concluded"]["expression"] = f"MIT AND LicenseRef-sha256-{helpers.SHA_A}"
    assert schema.problems("determination", document) == []


def _determine(tmp_path: Path, document: dict[str, object]) -> int:
    evidence = tmp_path / "evidence.json"
    ruleset = tmp_path / "ruleset.json"
    canonical.write(evidence, document)
    canonical.write(ruleset, helpers.ruleset())
    return cli.main(["determine", str(evidence), "--ruleset", str(ruleset)])


@pytest.mark.parametrize("expression", ["MIT Apache-2.0", "MIT AND ()"])
def test_a_malformed_detection_is_a_document_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], expression: str
) -> None:
    document = helpers.evidence()
    document["findings"][0]["detections"][0]["expression"] = expression
    assert _determine(tmp_path, document) == cli.EXIT_INVALID
    assert "/findings/0/detections/0" in capsys.readouterr().err


@pytest.mark.parametrize("expression", ["MIT Apache-2.0", "MIT AND ()"])
def test_a_malformed_declared_reading_is_a_document_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], expression: str
) -> None:
    document = helpers.evidence()
    document["readings"][0]["expression"] = expression
    assert _determine(tmp_path, document) == cli.EXIT_INVALID
    assert "/readings/0" in capsys.readouterr().err


@pytest.mark.parametrize("license_id", ["MIT Apache-2.0", "MIT AND ()"])
def test_a_malformed_default_is_a_document_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], license_id: str
) -> None:
    document = helpers.ruleset()
    document["defaults"].append({**helpers.license_default(license_id), "id": "malformed"})
    path = tmp_path / "ruleset.json"
    canonical.write(path, document)
    assert cli.main(["validate", "--ruleset", str(path)]) == cli.EXIT_INVALID
    assert "/applies_to" in capsys.readouterr().err
