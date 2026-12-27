"""Function inventory rows must carry an observed address, including zero."""

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from packages.binary_analysis.radare2_understand import (
    BinaryContextMap,
    BinaryUnderstand,
)


@pytest.mark.parametrize("address", [None, "broken", False, True, 1.5, [], {}])
def test_invalid_function_address_is_not_invented(tmp_path: Path, address: object) -> None:
    understand = BinaryUnderstand.__new__(BinaryUnderstand)
    context = BinaryContextMap(binary_path=tmp_path / "unused.bin")
    payload = json.dumps([
        {"name": "valid", "addr": 4096, "size": 32},
        {"name": "invalid", "addr": address, "size": 32},
    ])
    with patch.object(understand, "_cmd_deg", return_value=payload):
        understand._extract_functions(None, context)
    assert [(function.name, function.address) for function in context.interesting_functions] == [
        ("valid", 4096),
    ]
    assert any("address" in note and "1" in note for note in context.notes)


@pytest.mark.parametrize("field,address", [("addr", 0), ("offset", 8192), ("minaddr", "12288")])
def test_observed_function_addresses_are_preserved(
    tmp_path: Path, field: str, address: int | str,
) -> None:
    understand = BinaryUnderstand.__new__(BinaryUnderstand)
    context = BinaryContextMap(binary_path=tmp_path / "unused.bin")
    payload = json.dumps([{"name": "observed", field: address, "size": 32}])
    with patch.object(understand, "_cmd_deg", return_value=payload):
        understand._extract_functions(None, context)
    assert [(function.name, function.address) for function in context.interesting_functions] == [
        ("observed", int(address)),
    ]
    assert context.notes == []


@pytest.mark.parametrize("address", [None, "broken", False, 1.5])
def test_invalid_import_cannot_displace_a_valid_function_at_the_cap(
    tmp_path: Path, address: object,
) -> None:
    understand = BinaryUnderstand.__new__(BinaryUnderstand)
    context = BinaryContextMap(binary_path=tmp_path / "unused.bin")
    payload = json.dumps([
        {"name": "sym.imp.invalid", "addr": address, "size": 64},
        {"name": "valid", "addr": 4096, "size": 32},
    ])
    with patch.object(understand, "_cmd_deg", return_value=payload):
        understand._extract_functions(None, context, max_functions=1)
    assert [(function.name, function.address) for function in context.interesting_functions] == [
        ("valid", 4096),
    ]
    assert context.imported_functions == []
    assert any("capped at 1" in note for note in context.notes)


@pytest.mark.parametrize("address", [0, "8192"])
def test_valid_import_address_keeps_priority_at_the_cap(
    tmp_path: Path, address: int | str,
) -> None:
    understand = BinaryUnderstand.__new__(BinaryUnderstand)
    context = BinaryContextMap(binary_path=tmp_path / "unused.bin")
    payload = json.dumps([
        {"name": "large_body", "addr": 4096, "size": 1024},
        {"name": "sym.imp.valid", "addr": address, "size": 16},
    ])
    with patch.object(understand, "_cmd_deg", return_value=payload):
        understand._extract_functions(None, context, max_functions=1)
    assert [(function.name, function.address) for function in context.imported_functions] == [
        ("sym.imp.valid", int(address)),
    ]
    assert context.interesting_functions == []
