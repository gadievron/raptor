"""Original inventory-to-location lookup must select a nested named span."""

import pytest

from core.inventory.extractors import PythonExtractor
from core.inventory.lookup import lookup_function


SOURCE = """def outer():
    marker = 1
    def inner():
        return marker
    return inner

def neighbor():
    return 2
"""


def _inventory(source=SOURCE, *, reverse=False, split=False):
    items = [item.to_dict() for item in PythonExtractor().extract("sample.py", source)]
    if reverse:
        items.reverse()
    entries = ([{"path": "sample.py", "items": [item]} for item in items]
               if split else [{"path": "sample.py", "items": items}])
    return {"files": entries}


@pytest.mark.parametrize("reverse,split", [(False, False), (True, False), (False, True), (True, True)])
def test_nested_body_uses_innermost_extracted_named_span(reverse, split):
    inventory = _inventory(reverse=reverse, split=split)
    result = lookup_function(inventory, "sample.py", 4)
    assert result is not None
    assert (result["name"], result["line_start"], result["line_end"]) == ("inner", 3, 4)


@pytest.mark.parametrize("line,name", [(1, "outer"), (2, "outer"), (5, "outer"), (7, "neighbor"), (8, "neighbor")])
def test_outer_and_disjoint_neighbor_spans_remain_exact(line, name):
    assert lookup_function(_inventory(), "sample.py", line)["name"] == name


def test_no_function_at_physical_gap():
    assert lookup_function(_inventory(), "sample.py", 6) is None


def test_async_nested_body_uses_its_own_extracted_span():
    source = "async def outer():\n    async def inner():\n        return 1\n    return inner\n"
    result = lookup_function(_inventory(source), "sample.py", 3)
    assert (result["name"], result["line_start"], result["line_end"]) == ("inner", 2, 3)


def test_equal_span_tie_retains_original_first_identity():
    inventory = _inventory()
    items = inventory["files"][0]["items"]
    same_span = dict(items[1], name="same_span_other_identity")
    inventory["files"][0]["items"] = [items[1], same_span]
    assert lookup_function(inventory, "sample.py", 4) is items[1]


def test_exact_span_beats_legacy_fuzzy_across_entries():
    inventory = _inventory(split=True)
    first = inventory["files"][0]["items"][0]
    first.pop("line_end")
    result = lookup_function(inventory, "sample.py", 4)
    assert result["name"] == "inner"
