"""String-reference addresses must be observed integers, not coerced data."""

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from packages.binary_analysis.radare2_understand import BinaryContextMap, BinaryUnderstand, FunctionInfo

BAD_ADDRESSES: list[object] = [None, False, True, 1.5, [], {}, "", float("inf"), float("-inf"), float("nan")]


@pytest.mark.parametrize("address", BAD_ADDRESSES)
def test_invalid_string_address_does_not_issue_an_xref_query(
    tmp_path: Path, address: object,
) -> None:
    context = BinaryContextMap(binary_path=tmp_path / "unused.bin")
    understand = BinaryUnderstand.__new__(BinaryUnderstand)
    payload = json.dumps([{"string": "error %s", "vaddr": address}])
    with patch.object(understand, "_cmd_deg", return_value=payload) as query:
        records, stats = understand._collect_selected_string_xrefs(None, context, lambda _text: True)
    assert records == []
    assert stats["selected"] == 0
    query.assert_called_once_with(
        None, context, "izj", understand._T_QUERY, what="string anchors (izj)",
    )


@pytest.mark.parametrize("address", BAD_ADDRESSES)
def test_invalid_function_reference_cannot_bind_to_zero(
    tmp_path: Path, address: object,
) -> None:
    context = BinaryContextMap(binary_path=tmp_path / "unused.bin")
    context.interesting_functions = [FunctionInfo(name="zero_function", address=0, size=32)]
    understand = BinaryUnderstand.__new__(BinaryUnderstand)
    replies = [
        json.dumps([{"string": "error %s", "vaddr": 16}]),
        json.dumps([{"fcn_addr": address, "fcn_name": "unobserved"}]),
    ]
    with patch.object(understand, "_cmd_deg", side_effect=replies):
        records, stats = understand._collect_selected_string_xrefs(None, context, lambda _text: True)
    assert records[0]["functions"] == []
    assert records[0]["vaddr"] == 16
    assert stats["selected"] == 1


@pytest.mark.parametrize("address", [0, "0", 4096, "4096"])
def test_integer_string_and_zero_addresses_retain_their_reference(
    tmp_path: Path, address: int | str,
) -> None:
    context = BinaryContextMap(binary_path=tmp_path / "unused.bin")
    context.interesting_functions = [FunctionInfo(name="observed_function", address=int(address), size=32)]
    understand = BinaryUnderstand.__new__(BinaryUnderstand)
    replies = [
        json.dumps([{"string": "error %s", "vaddr": address}]),
        json.dumps([{"fcn_addr": address}]),
    ]
    with patch.object(understand, "_cmd_deg", side_effect=replies) as query:
        records, stats = understand._collect_selected_string_xrefs(None, context, lambda _text: True)
    assert records == [{"text": "error %s", "vaddr": int(address), "functions": [{"address": int(address), "name": "observed_function"}]}]
    assert stats["selected"] == 1
    assert query.call_count == 2
    query.assert_any_call(
        None, context, f"axtj @ {int(address)}", understand._T_XREF,
        what=f"string xrefs @ {hex(int(address))}",
    )


@pytest.mark.parametrize("references,inventory,expected", [
    pytest.param(
        [{"fcn_addr": 4096}, {"fcn_addr": 4096, "fcn_name": "named"}],
        False, ["named"], id="unnamed-then-named",
    ),
    pytest.param(
        [{"fcn_addr": 4096, "fcn_name": "first"}, {"fcn_addr": 4096, "fcn_name": "second"}],
        False, ["first"], id="first-accepted-wins",
    ),
    pytest.param(
        [{"fcn_addr": 4096}, {"fcn_addr": 4096, "fcn_name": "raw"}],
        True, ["inventory"], id="inventory-name-wins",
    ),
    pytest.param(
        [{"fcn_addr": 4096}, {"fcn_addr": 4096, "fcn_name": ""}],
        False, [], id="all-unnamed",
    ),
])
def test_only_accepted_string_references_are_deduplicated(
    tmp_path: Path, references: list[dict[str, int | str]], inventory: bool,
    expected: list[str],
) -> None:
    context = BinaryContextMap(binary_path=tmp_path / "unused.bin")
    if inventory:
        context.interesting_functions = [FunctionInfo(name="inventory", address=4096, size=32)]
    understand = BinaryUnderstand.__new__(BinaryUnderstand)
    replies = [
        json.dumps([{"string": "error %s", "vaddr": 16}]),
        json.dumps(references),
    ]
    with patch.object(understand, "_cmd_deg", side_effect=replies) as query:
        records, stats = understand._collect_selected_string_xrefs(None, context, lambda _text: True)
    assert [item["name"] for item in records[0]["functions"]] == expected
    assert len(records[0]["functions"]) == len(expected)
    assert all(item["address"] == 4096 for item in records[0]["functions"])
    assert stats["selected"] == 1
    assert query.call_count == 2
