"""Raw annotated C admission retains uncertainty and exact physical bytes."""
from copy import deepcopy
import hashlib

import pytest

from core.inventory.c_source_review import (
    MAX_REVIEW_BYTES,
    MAX_SOURCE_BYTES,
    capture_c_source_review,
    validate_c_source_review,
)


@pytest.fixture(autouse=True)
def grammar():
    pytest.importorskip("tree_sitter")
    pytest.importorskip("tree_sitter_c")


@pytest.mark.parametrize(("source", "token", "end"), [
    (b"/* untouched */\nstatic void __sched annotated(void) { return; }\n", "__sched", 2),
    (b"/* untouched */\r\nstatic __always_inline void\r\nannotated(void) { return; }\r\n", "void", 3),
])
def test_original_bytes_errors_and_unknowns_survive_json_record(source, token, end):
    record = capture_c_source_review(source, "annotated", 2, end)
    assert record is not None
    assert record["role"] == "SOURCE-REVIEW-ONLY"
    observed = record["observation"]
    assert observed["source_sha256"] == hashlib.sha256(source).hexdigest()
    review = source[observed["review_start_byte"]:observed["review_end_byte"]]
    assert record["review_source"].encode("utf-8") == review
    assert observed["review_sha256"] == hashlib.sha256(review).hexdigest()
    error, = observed["header_errors"]
    assert source[error["start_byte"]:error["end_byte"]].decode("utf-8") == token == error["raw_token"]
    assert observed["file_has_parse_errors"] is True
    assert {key: value for key, value in record.items() if key.endswith(("known", "verified", "complete"))} == {
        "grammar_complete": False, "annotation_semantics_known": False,
        "preprocessor_semantics_known": False, "definition_availability_known": False,
        "compiler_verified": False, "cfg_verified": False, "types_verified": False, "abi_verified": False,
    }
    assert "c-grammar-completeness-unknown" in record["losses"]
    assert validate_c_source_review(record, source, "annotated", 2, end)


def test_changed_source_name_span_or_descriptor_never_revalidates():
    source = b"static void __sched annotated(void) { return; }\n"
    record = capture_c_source_review(source, "annotated", 1, 1)
    assert record is not None
    assert not validate_c_source_review(record, source + b"/* changed */\n", "annotated", 1, 1)
    assert not validate_c_source_review(record, source, "other", 1, 1)
    assert not validate_c_source_review(record, source, "annotated", 1, 2)
    for key, value in (("grammar_complete", True), ("version", True), ("losses", []),
                       ("review_source", "void annotated(void) {}\n"), ("extra", "untrusted")):
        changed = deepcopy(record)
        changed[key] = value
        assert not validate_c_source_review(changed, source, "annotated", 1, 1)
    changed = deepcopy(record)
    changed["observation"]["header_errors"][0]["raw_token"] = "stripped"
    assert not validate_c_source_review(changed, source, "annotated", 1, 1)


@pytest.mark.parametrize("source", [
    b"void annotated(void) {}\n",  # ordinary zero-error lane remains separate
    b"static void __other annotated(void) {}\n",  # bounded demonstrated shapes only
    b"static void __sched annotated(void) { return +; }\n",
    b"static void __sched annotated(void { return; }\n",
    b"static void __sched annotated(void) {} static void other(void) {}\n",
    b"static void __sched annotated(void) {\n",
])
def test_unsupported_or_malformed_source_is_refused(source):
    assert capture_c_source_review(source, "annotated", 1) is None


def test_exact_physical_pin_does_not_conflate_duplicate_definitions():
    source = (b"static void __sched annotated(void) {}\n"
              b"static void __sched annotated(void) { return; }\n")
    first = capture_c_source_review(source, "annotated", 1, 1)
    second = capture_c_source_review(source, "annotated", 2, 2)
    assert first is not None and second is not None
    assert first["observation"]["review_sha256"] != second["observation"]["review_sha256"]
    assert not validate_c_source_review(first, source, "annotated", 2, 2)
    assert capture_c_source_review(source, "annotated", True) is None


def test_source_and_review_byte_budgets_refuse_before_unbounded_admission():
    source = b"static void __sched annotated(void) {}\n"
    assert capture_c_source_review(b" " * (MAX_SOURCE_BYTES + 1), "annotated", 1) is None
    assert capture_c_source_review(source, "a" * 1000000, 1) is None
    large_body = b"static void __sched annotated(void) { /*" + b"x" * MAX_REVIEW_BYTES + b"*/ }\n"
    assert capture_c_source_review(large_body, "annotated", 1) is None
    assert capture_c_source_review(source + b"\xff", "annotated", 1) is None


def test_grammar_absence_and_over_budget_input_refuse_before_parse(monkeypatch):
    from core.inventory import extractors

    monkeypatch.setattr(extractors, "_ts_parser_for", lambda language: None)
    source = b"static void __sched annotated(void) {}\n"
    assert capture_c_source_review(source, "annotated", 1) is None

    def no_parser_work(language):
        pytest.fail("over-budget source reached parser acquisition")

    monkeypatch.setattr(extractors, "_ts_parser_for", no_parser_work)
    assert capture_c_source_review(b" " * (MAX_SOURCE_BYTES + 1), "annotated", 1) is None
