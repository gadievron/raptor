"""Regex fallback inventories preserve repeated physical review units."""
from copy import deepcopy
import time

import pytest

from core.inventory import build_inventory, save_checklist
from core.inventory.extractors import (
    AsmExtractor, FunctionInfo, PerlExtractor, ShellExtractor,
    _fill_hash_brace_ends, _hash_brace_end, extract_items,
)


@pytest.mark.parametrize("extractor,path,source,expected", [
    (ShellExtractor(), "owned.sh", "work() {\n :\n}\nwork() {\n :\n}\n", [(1, 3), (4, 6)]),
    (PerlExtractor(), "owned.pl", "package A;\nsub work {\n}\npackage B;\nsub work {\n}\n", [(2, 3), (5, 6)]),
    (AsmExtractor(), "owned.s", ".globl work\n.if FLAG\nwork:\n ret\n.else\nwork:\n ret\n.endif\n", [(3, 5), (6, 9)]),
])
def test_repeated_names_retain_independent_physical_spans(extractor, path, source, expected):
    functions = extractor.extract(path, source)
    assert [fn.name for fn in functions] == ["work", "work"]
    assert [(fn.line_start, fn.line_end) for fn in functions] == expected
    if isinstance(extractor, AsmExtractor):
        assert all(fn.metadata.visibility == "exported" for fn in functions)




def test_shell_literal_controls_still_exclude_phantom_redefinitions():
    source = "work() {}\ncat <<'TEXT'\nwork() {}\nTEXT\nwork() {}\n"
    assert [f.line_start for f in ShellExtractor().extract("owned.sh", source)] == [1, 5]








@pytest.mark.parametrize("language,path,source", [
    ("shell", "owned.sh", "work() {}\nwork() {}\n"),
    ("perl", "owned.pl", "sub work {}\nsub work {}\n"),
    ("asm", "owned.s", "work:\n ret\nwork:\n ret\n"),
])
def test_duplicate_recall_does_not_remove_regex_limitations(language, path, source):
    cache = {}
    items = extract_items(path, language, source, _tree_cache=cache)
    assert len([item for item in items if item.kind == "function"]) == 2
    assert cache["source_limitations"] == [language + "-regex-only"]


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
