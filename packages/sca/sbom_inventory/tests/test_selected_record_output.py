"""Presentation of already selected licence records."""
from dataclasses import asdict
import json
from types import SimpleNamespace

import pytest

from packages.sca.sbom_inventory.model import Notice, Record
from packages.sca.sbom_inventory.output import record_chunks


@pytest.mark.parametrize("jsonl", [False, True])
def test_selected_rows_keep_field_order_without_copying_lists(jsonl):
    copies = []

    class Labels(list):
        def __init__(self, values):
            super().__init__(values)
            copies.append(len(self))

    inventory = SimpleNamespace(source_sha256="0" * 64)
    row = Record("1", "Café", "1", "library", declarations=Labels(["MIT"]),
                 notices=[Notice("1" * 64, "LICENSE", "archive")],
                 evidence={"nested": [{"labels": Labels(["one", "two"])}]})
    row.incidental = "omit"
    rows = [row, Record("2", "example", "2", "library")]
    if jsonl:
        expected = "".join(json.dumps({
            "format": "raptor-sbom-selected-record", "schema_version": 1,
            "source_sha256": inventory.source_sha256, "selection_only": True, "record": asdict(item),
        }) + "\n" for item in rows)
    else:
        expected = ('{"format":"raptor-sbom-selected-records","schema_version":1,"source_sha256":"'
                    + inventory.source_sha256 + '","selection_only":true,"records":['
                    + ",".join(json.dumps(asdict(item)) for item in rows) + "]}\n")
    copies.clear()
    assert "".join(record_chunks(inventory, rows, jsonl=jsonl)) == expected
    assert not copies


@pytest.mark.parametrize("value, error", [(float("nan"), ValueError), (b"bytes", TypeError)])
def test_selected_rows_reject_invalid_json_values(value, error):
    row = Record("1", "example", "1", "library", evidence={"invalid": value})
    with pytest.raises(error):
        list(record_chunks(SimpleNamespace(source_sha256="0" * 64), [row]))
