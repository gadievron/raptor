"""Regex fallback inventories preserve repeated physical review units."""
from copy import deepcopy
import time

import pytest

from core.inventory import build_inventory, save_checklist
from core.inventory.extractors import (
    AsmExtractor, FunctionInfo, PerlExtractor, ShellExtractor,
    _fill_hash_brace_ends, _hash_brace_end, extract_items,
)
















def test_old_name_deduplicated_inventory_rebuilds_without_source_edits(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    for name, source in [("owned.sh", "work() {}\nwork() {}\n"),
                         ("owned.pl", "sub work {}\nsub work {}\n"),
                         ("owned.s", "work:\n ret\nwork:\n ret\n")]:
        (root / name).write_text(source)
    output = tmp_path / "inventory"
    before = build_inventory(str(root), str(output), parallel=False)
    old = deepcopy(before)
    old["parse_fingerprint"] = old["parse_fingerprint"].replace("|script-physical=1", "")
    for record in old["files"]:
        record["items"] = record["items"][:1]
    save_checklist(str(output), old)
    after = build_inventory(str(root), str(output), parallel=False)
    assert {f["path"]: f["sha256"] for f in before["files"]} == {f["path"]: f["sha256"] for f in after["files"]}
    assert all(len([i for i in f["items"] if i["kind"] == "function"]) == 2 for f in after["files"])
