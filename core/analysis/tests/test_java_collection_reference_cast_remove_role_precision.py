"""Public structural index facts only; no folding or gate consumer."""
import pytest
from core.analysis.java_collection_index import build_local_collection_index


def _observe(argument):
    rows = ["import java.util.ArrayList;", "class H {", "void f() {",
            "ArrayList<Integer> values = new ArrayList<>();",
            "values.add(10);", "values.add(20);",
            f"values.remove({argument});", "int observed = values.get(0);",
            "}", "}"]
    index = build_local_collection_index("\n".join(rows), (1, 10))
    tracked = index.tracked("values")
    site = index.get_site(8, rows[7].index("values.get"))
    reads = index.element_reads_at(8, "values")
    writes = index.element_writes("values", site[1]) if site else []
    return index, tracked, site, reads, writes


def test_reference_cast_remove_is_not_a_positional_mutation():
    index, tracked, site, reads, writes = _observe("(java.lang.Integer) 0")
    assert index.ok
    assert not tracked
    assert site is None


@pytest.mark.parametrize("argument", ["(Object) 0", "((java.lang.Integer) 0)", "(long) 0", "(byte) 256", "(short) 65536", "(char) 65536", "(int) 4294967296L"], ids=["object", "wrapped-reference", "long-reference-overload", "byte-wrap", "short-wrap", "char-wrap", "long-literal-outside-model"])
def test_unknown_overload_or_narrowed_index_cannot_vouch(argument):
    index, tracked, site, reads, writes = _observe(argument)
    assert index.ok
    assert not tracked
    assert site is None


@pytest.mark.parametrize("argument", ["0", "(0)", "((0))", "(int) 0", "(byte) 0", "(short) 0", "(char) 0", "(int) (byte) 0"], ids=["plain", "parens", "nested-parens", "int", "byte", "short", "char", "nested-safe-casts"])
def test_known_positional_remove_preserves_exact_source_slot(argument):
    index, tracked, site, reads, writes = _observe(argument)
    assert index.ok
    assert tracked
    assert site is not None
    assert reads == {site[1]}
    assert len(writes) == 1
    assert writes[0].lineno == 6
    assert writes[0].rhs.text == b"20"


def test_existing_string_object_remove_stays_untracked():
    index, tracked, site, reads, writes = _observe('"absent"')
    assert index.ok
    assert not tracked
    assert site is None
