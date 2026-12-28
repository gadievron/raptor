"""Non-finite metadata must degrade like other malformed addresses."""

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from packages.binary_analysis.radare2_understand import BinaryContextMap, BinaryUnderstand, FunctionInfo


@pytest.mark.parametrize("slot", ["class", "method", "field"])
@pytest.mark.parametrize("value", [float("inf"), float("-inf"), float("nan")])
def test_nonfinite_class_metadata_does_not_abort_extraction(
    tmp_path: Path, slot: str, value: float,
) -> None:
    method: dict[str, str | int | float] = {"name": "parse:", "addr": 8192}
    field: dict[str, str | int | float] = {"name": "data", "addr": 12288}
    record: dict[str, object] = {
        "classname": "Example",
        "addr": 4096,
        "methods": [method],
        "fields": [field],
    }
    if slot == "class":
        record["addr"] = value
    elif slot == "method":
        method["addr"] = value
    else:
        field["addr"] = value
    context = BinaryContextMap(binary_path=tmp_path / "unused.bin")
    understand = BinaryUnderstand.__new__(BinaryUnderstand)
    with patch.object(understand, "_cmd_deg", return_value=json.dumps([record])):
        understand._extract_classes(None, context)
    assert len(context.classes) == 1
    result = context.classes[0]
    assert result.name == "Example"
    assert result.address == (0 if slot == "class" else 4096)
    assert result.methods[0].address == (None if slot == "method" else 8192)
    assert result.fields[0]["address"] == ("" if slot == "field" else "0x3000")


def test_finite_class_metadata_is_preserved(tmp_path: Path) -> None:
    context = BinaryContextMap(binary_path=tmp_path / "unused.bin")
    understand = BinaryUnderstand.__new__(BinaryUnderstand)
    payload = '[{"classname":"Example","addr":4096,"methods":[{"name":"parse:","addr":8192}],"fields":[{"name":"data","addr":12288}]}]'
    with patch.object(understand, "_cmd_deg", return_value=payload):
        understand._extract_classes(None, context)
    result = context.classes[0]
    assert result.address == 4096
    assert result.methods[0].address == 8192
    assert result.fields[0]["address"] == "0x3000"


@pytest.mark.parametrize("address", [None, False, True, "", [], {}, 1.5, float("inf"), float("-inf"), float("nan")])
def test_unknown_method_address_cannot_bind_to_zero(tmp_path: Path, address: object) -> None:
    context = BinaryContextMap(binary_path=tmp_path / "unused.bin")
    context.interesting_functions = [FunctionInfo(name="zero_function", address=0, size=32)]
    understand = BinaryUnderstand.__new__(BinaryUnderstand)
    payload = json.dumps([{"classname": "Example", "methods": [{"name": "parse:", "addr": address}]}])
    with patch.object(understand, "_cmd_deg", return_value=payload):
        understand._extract_classes(None, context)
    method = context.classes[0].methods[0]
    assert method.address is None
    assert method.bound_function_address is None
    assert method.bound_function_name == ""
    assert method.to_dict()["address"] is None


def test_missing_method_address_is_retained_without_a_binding(tmp_path: Path) -> None:
    context = BinaryContextMap(binary_path=tmp_path / "unused.bin")
    context.interesting_functions = [FunctionInfo(name="zero_function", address=0, size=32)]
    understand = BinaryUnderstand.__new__(BinaryUnderstand)
    payload = '[{"classname":"Example","methods":[{"name":"parse:"}]}]'
    with patch.object(understand, "_cmd_deg", return_value=payload):
        understand._extract_classes(None, context)
    method = context.classes[0].methods[0]
    assert method.name == "parse:"
    assert method.address is None
    assert method.bound_function_address is None


@pytest.mark.parametrize("address", [0, "0", 4096])
def test_observed_method_address_still_binds(tmp_path: Path, address: int | str) -> None:
    context = BinaryContextMap(binary_path=tmp_path / "unused.bin")
    context.interesting_functions = [FunctionInfo(name="observed_function", address=int(address), size=32)]
    understand = BinaryUnderstand.__new__(BinaryUnderstand)
    payload = json.dumps([{"classname": "Example", "methods": [{"name": "parse:", "addr": address}]}])
    with patch.object(understand, "_cmd_deg", return_value=payload):
        understand._extract_classes(None, context)
    method = context.classes[0].methods[0]
    assert method.address == int(address)
    assert method.bound_function_address == int(address)
    assert method.bound_function_name == "observed_function"


def test_unknown_and_zero_methods_are_not_deduplicated_together(tmp_path: Path) -> None:
    context = BinaryContextMap(binary_path=tmp_path / "unused.bin")
    context.interesting_functions = [FunctionInfo(name="zero_function", address=0, size=32)]
    understand = BinaryUnderstand.__new__(BinaryUnderstand)
    payload = '[{"classname":"Example","methods":[{"name":"parse:"},{"name":"parse:","addr":0}]}]'
    with patch.object(understand, "_cmd_deg", return_value=payload):
        understand._extract_classes(None, context)
    methods = context.classes[0].methods
    assert [method.address for method in methods] == [None, 0]
    assert [method.bound_function_name for method in methods] == ["", "zero_function"]


@pytest.mark.parametrize("flags,expected", [
    pytest.param(True, False, id="scalar-bool"),
    pytest.param(1, False, id="scalar-int"),
    pytest.param(1.5, False, id="scalar-float"),
    pytest.param(None, False, id="missing"),
    pytest.param(False, False, id="false"),
    pytest.param(0, False, id="zero"),
    pytest.param([], False, id="empty-list"),
    pytest.param(["class"], True, id="class-list"),
    pytest.param(["public"], False, id="public-list"),
    pytest.param("class", True, id="class-string"),
    pytest.param({"class": True}, True, id="class-mapping"),
    pytest.param({"public": True}, False, id="public-mapping"),
])
def test_method_flag_shapes_preserve_the_recovered_method(
    tmp_path: Path, flags: object, expected: bool,
) -> None:
    context = BinaryContextMap(binary_path=tmp_path / "unused.bin")
    context.interesting_functions = [FunctionInfo(name="observed_function", address=8192, size=32)]
    understand = BinaryUnderstand.__new__(BinaryUnderstand)
    payload = json.dumps([{"classname": "Example", "methods": [{"name": "parse:", "addr": 8192, "flags": flags}]}])
    with patch.object(understand, "_cmd_deg", return_value=payload):
        understand._extract_classes(None, context)
    method = context.classes[0].methods[0]
    assert method.name == "parse:"
    assert method.address == 8192
    assert method.bound_function_address == 8192
    assert method.bound_function_name == "observed_function"
    assert method.is_class_method is expected
