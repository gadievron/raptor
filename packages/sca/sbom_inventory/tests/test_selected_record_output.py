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


@pytest.mark.parametrize("jsonl", [False, True])
def test_one_encoder_per_selected_display(monkeypatch, jsonl):
    from core.testing.module_views import scoped_function_imports
    from packages.sca.sbom_inventory import output

    encoders = []

    class Encoder(json.JSONEncoder):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            encoders.append(self)

    def dumps(value, **kwargs):
        if "default" in kwargs:
            kwargs["cls"] = Encoder
        return json.dumps(value, **kwargs)

    inventory = SimpleNamespace(source_sha256="0" * 64)
    rows = [Record(str(i), "Café", "1", "library") for i in range(3)]
    with scoped_function_imports(output, ("record_chunks",), {"json": json}) as imports:
        monkeypatch.setattr(imports.json, "JSONEncoder", Encoder)
        monkeypatch.setattr(imports.json, "dumps", dumps)
        for count in (1, 2):
            text = "".join(output.record_chunks(inventory, rows, jsonl=jsonl))
            assert text.count(r"Caf\u00e9") == len(rows)
            assert len(encoders) == count
