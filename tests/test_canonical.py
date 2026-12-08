from pathlib import Path

import pytest

from license_classification import canonical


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
