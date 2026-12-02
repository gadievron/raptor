"""Explicit Perl declaration spellings stay physical, with regex uncertainty."""
import pytest

from core.inventory import build_inventory
from core.inventory.extractors import PerlExtractor, extract_items


@pytest.mark.parametrize("name", ["A::work", "A::B::work", "work", "A::café"])
def test_full_physical_declaration_name(name):
    functions = PerlExtractor().extract("owned.pm", "sub " + name + " {\n return 1;\n}\n")
    assert [(f.name, f.line_start, f.line_end, f.signature) for f in functions] == [(name, 1, 3, "sub " + name)]
    assert all(not f.definition_id and not f.qualified_name for f in functions)


@pytest.mark.parametrize("suffix", [";", " ;"])
def test_qualified_forward_declarations_are_not_definitions(suffix):
    assert PerlExtractor().extract("owned.pm", "sub A::work" + suffix + "\n") == []


@pytest.mark.parametrize("name", ["A::", "A::::work", "A::9work", "A'work"])
def test_unsupported_qualified_spelling_cannot_mint_prefix(name):
    assert PerlExtractor().extract("owned.pm", "sub " + name + " {}\n") == []


@pytest.mark.parametrize("suffix", [" :lvalue {}", ":lvalue {}", "($) {}"])
def test_attributes_and_prototypes_still_admitted(suffix):
    functions = PerlExtractor().extract("owned.pm", "sub A::work" + suffix + "\n")
    assert [f.name for f in functions] == ["A::work"]


def test_distinct_qualified_names_keep_regex_loss():
    cache = {}
    items = extract_items("owned.pm", "perl", "sub A::work {}\nsub B::work {}\n", _tree_cache=cache)
    assert [(i.name, i.line_start) for i in items if i.kind == "function"] == [("A::work", 1), ("B::work", 2)]
    assert cache["source_limitations"] == ["perl-regex-only"]


def test_qualified_names_survive_inventory_cache(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "owned.pm").write_text("sub A::work;\nsub A::work {}\nsub B::work {}\n")
    for _ in range(2):
        inventory = build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)
        record, = inventory["files"]
        assert [(i["name"], i["line_start"]) for i in record["items"] if i["kind"] == "function"] == [("A::work", 2), ("B::work", 3)]
        assert record["source_limitations"] == ["perl-regex-only"]
