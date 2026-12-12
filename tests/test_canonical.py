import os
from pathlib import Path

import pytest

from license_classification import canonical, cli
from tests import helpers


def test_writes_sorted_keys_two_space_indent_and_trailing_newline() -> None:
    assert canonical.dumps({"b": [1, {"d": None, "c": True}], "a": "x"}) == (
        b'{\n  "a": "x",\n  "b": [\n    1,\n    {\n      "c": true,\n      "d": null\n    }\n  ]\n}\n'
    )


def test_writes_non_ascii_as_utf8() -> None:
    assert canonical.dumps({"name": "Gödel"}) == '{\n  "name": "Gödel"\n}\n'.encode()


def test_is_independent_of_insertion_order() -> None:
    first = {"x": 1, "y": {"p": [3, 2], "q": "s"}}
    second = {"y": {"q": "s", "p": [3, 2]}, "x": 1}
    assert canonical.dumps(first) == canonical.dumps(second)
    assert canonical.sha256(first) == canonical.sha256(second)


def test_sha256_is_of_the_canonical_bytes() -> None:
    assert canonical.sha256({}) == canonical.sha256_bytes(b"{}\n")
    assert canonical.sha256({}) == "ca3d163bab055381827226140568f3bef7eaac187cebd76878e0b63e9e442356"


@pytest.mark.parametrize("value", [1.5, {"a": 1.0}, [float("nan")], {1: "x"}, {"a": {1, 2}}])
def test_rejects_values_without_canonical_form(value: object) -> None:
    with pytest.raises(canonical.CanonicalError):
        canonical.dumps(value)


@pytest.mark.parametrize(
    "data",
    [b'{"a": 1.0}', b'{"a": 1e3}', b'{"a": NaN}', b'{"a": 1, "a": 2}', b'{"a": "\xff"}', b"{"],
)
def test_loads_rejects_non_strict_json(data: bytes) -> None:
    with pytest.raises(canonical.CanonicalError):
        canonical.loads(data)


def test_round_trip_is_byte_identical() -> None:
    data = canonical.dumps({"z": [1, "two"], "a": {"k": False}})
    assert canonical.dumps(canonical.loads(data)) == data
    assert canonical.is_canonical(data)
    assert not canonical.is_canonical(b'{"z": 1}')


def test_write(tmp_path: Path) -> None:
    canonical.write(tmp_path / "x.json", {"b": 1, "a": 2})
    assert (tmp_path / "x.json").read_bytes() == b'{\n  "a": 2,\n  "b": 1\n}\n'


@pytest.mark.parametrize(
    "data",
    [b'{"a": "\\ud800"}', b'{"a": ["x\\udfff"]}', b'{"\\ud83d": 1}', b'"\\ude00\\ud83d"'],
)
def test_loads_rejects_a_lone_surrogate(data: bytes) -> None:
    with pytest.raises(canonical.CanonicalError, match="lone surrogate"):
        canonical.loads(data)


def test_loads_accepts_an_escaped_surrogate_pair() -> None:
    assert canonical.loads(b'{"a": "\\ud83d\\ude00"}') == {"a": "\U0001f600"}


@pytest.mark.parametrize("value", ["\ud800", {"\udc00": 1}])
def test_dumps_rejects_a_lone_surrogate(value: object) -> None:
    with pytest.raises(canonical.CanonicalError, match="lone surrogate"):
        canonical.dumps(value)


def test_evidence_with_a_lone_surrogate_is_a_document_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    evidence = tmp_path / "evidence.json"
    evidence.write_bytes(canonical.dumps(helpers.evidence()).replace(b"repeats the dual", b"repeats the \\ud800"))
    ruleset = tmp_path / "ruleset.json"
    canonical.write(ruleset, helpers.ruleset())
    assert cli.main(["determine", str(evidence), "--ruleset", str(ruleset)]) == cli.EXIT_INVALID
    assert "lone surrogate" in capsys.readouterr().err


def test_loads_rejects_an_integer_of_more_than_4300_digits() -> None:
    assert canonical.loads(b"[" + b"9" * 4300 + b"]") == [10**4300 - 1]
    with pytest.raises(canonical.CanonicalError, match="4300"):
        canonical.loads(b"[-" + b"9" * 4301 + b"]")
    with pytest.raises(canonical.CanonicalError, match="4300"):
        canonical.dumps([10**4300])


def test_loads_rejects_arrays_nested_too_deeply() -> None:
    with pytest.raises(canonical.CanonicalError, match="nested"):
        canonical.loads(b"[" * 100000 + b"]" * 100000)


@pytest.mark.parametrize("depth", [995, 998, 1200, 5000, 100000])
def test_deep_nesting_is_reported_as_invalid_input(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], depth: int
) -> None:
    nested = b"[" * depth + b"]" * depth
    evidence = tmp_path / "evidence.json"
    evidence.write_bytes(canonical.dumps(helpers.evidence())[:-2] + b', "extra": ' + nested + b"}\n")
    ruleset = tmp_path / "ruleset.json"
    canonical.write(ruleset, helpers.ruleset())
    assert cli.main(["determine", str(evidence), "--ruleset", str(ruleset)]) == cli.EXIT_INVALID
    deep_ruleset = tmp_path / "deep-ruleset.json"
    deep_ruleset.write_bytes(canonical.dumps(helpers.ruleset())[:-2] + b', "extra": ' + nested + b"}\n")
    assert cli.main(["validate", "--ruleset", str(deep_ruleset)]) == cli.EXIT_INVALID
    plain = tmp_path / "plain-evidence.json"
    canonical.write(plain, helpers.evidence())
    assert cli.main(["determine", str(plain), "--ruleset", str(deep_ruleset)]) == cli.EXIT_INVALID
    err = capsys.readouterr().err
    assert "Traceback" not in err and len(err.splitlines()) == 3


def test_a_huge_integer_in_evidence_is_a_document_error(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    evidence = tmp_path / "evidence.json"
    huge = b'"matched_length": 1' + b"0" * 5000 + b', "rule_identifier"'
    evidence.write_bytes(canonical.dumps(helpers.evidence()).replace(b'"rule_identifier"', huge, 1))
    ruleset = tmp_path / "ruleset.json"
    canonical.write(ruleset, helpers.ruleset())
    assert cli.main(["determine", str(evidence), "--ruleset", str(ruleset)]) == cli.EXIT_INVALID
    err = capsys.readouterr().err
    assert "4300" in err and len(err.splitlines()) == 1


def test_a_write_replaces_a_regular_file_and_writes_a_device_in_place(tmp_path: Path) -> None:
    path = tmp_path / "out.json"
    path.write_bytes(b"old\n")
    canonical.write(path, {"a": 1})
    assert path.read_bytes() == canonical.dumps({"a": 1})
    assert [p.name for p in tmp_path.iterdir()] == ["out.json"]
    canonical.write(Path(os.devnull), {"a": 1})
