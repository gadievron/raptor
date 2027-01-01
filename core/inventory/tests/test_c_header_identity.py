"""Raw physical observations never erase header errors or qualify a grammar."""
from dataclasses import replace
import hashlib
import pytest
from core.inventory import c_header_identity


@pytest.fixture
def observer():
    return c_header_identity


def _parse(raw, language="c"):
    ts = pytest.importorskip("tree_sitter")
    module = pytest.importorskip("tree_sitter_" + language)
    return ts.Parser(ts.Language(module.language())).parse(raw)


@pytest.mark.parametrize(("source", "error", "opaque"), [
    (b"static void __sched annotated(void) { return; }\n", "__sched", "__sched"),
    (b"static __always_inline void\nannotated(void) { return; }\n", "void", "__always_inline"),
])
def test_original_error_tokens_survive_physical_name_and_body_observation(observer, source, error, opaque):
    tree = _parse(source)
    before = tree.root_node.text
    result = observer.observe_c_function(tree, source, "annotated")
    assert result.status == "observed"
    found = result.observation
    assert source[found.name_start_byte:found.name_end_byte] == b"annotated"
    assert source[found.body_start_byte:found.body_end_byte] == b"{ return; }"
    assert [item.raw_token for item in found.header_errors] == [error]
    assert found.opaque_header_identifiers == (opaque,)
    assert found.review_sha256 == hashlib.sha256(source).hexdigest()
    assert before == tree.root_node.text == source and tree.root_node.has_error
    assert not found.grammar_complete and not found.annotation_semantics_known
    assert not found.preprocessor_semantics_known and not found.compiler_verified
    assert "c-header-parse-errors-retained" in result.losses


@pytest.mark.parametrize("source", [
    b"static void __sched annotated(void) { return +; }\n",
    b"static void __sched annotated(void { return; }\n",
    b"static void (*annotated)(void) = 0;\n",
    b"static void __sched annotated(void) { return;\n",
    b"static void __sched annotated(void) {} static void other(void) {}\n",
    b"void outer(void) { void annotated(void) {} }\n",
])
def test_malformed_body_declarator_or_borrowed_review_line_is_not_observed(observer, source):
    result = observer.observe_c_function(_parse(source), source, "annotated")
    assert result.status != "observed" and result.observation is None


def test_source_and_declared_grammar_mismatch_refuse(observer):
    source = b"void annotated(void) {}\n"
    assert observer.observe_c_function(_parse(source), source + b" ", "annotated").observation is None
    assert observer.observe_c_function(_parse(source, "cpp"), source, "annotated").observation is None


def test_duplicates_require_exact_occurrence_pin(observer):
    source = b"void annotated(void) {}\nvoid annotated(void) {}\n"
    tree = _parse(source)
    assert observer.observe_c_function(tree, source, "annotated").status == "ambiguous"
    result = observer.observe_c_function(tree, source, "annotated", line_start=2)
    assert result.status == "observed" and result.observation.line_start == 2
    assert not result.observation.grammar_complete


def test_budgets_are_refusals_not_empty_success(observer):
    source = b"void annotated(void) {}\n"
    tree = _parse(source)
    base = observer.CHeaderLimits()
    for limited in (replace(base, source_bytes=1), replace(base, nodes=1), replace(base, header_bytes=1), replace(base, errors=True), None, {}, False):
        result = observer.observe_c_function(tree, source, "annotated", limits=limited)
        assert result.status == "unavailable" and result.observation is None and result.losses
    assert observer.observe_c_function(tree, source, "x" * 1000000).status == "unavailable"
