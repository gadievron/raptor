"""The user reads the real reason why an earlier review is not taken over."""
import ast
import inspect

import pytest

from core.audit import gaps
from core.audit.gaps import _REUSE_BLOCK_TEXT, _reuse_block_class, compute_gaps, reuse_block_text
from core.audit.tests.test_left_out_functions import SKIPS, _row
from core.coverage.journal import append_entry, merge_into_index
from core.staleness import hash_span


@pytest.mark.parametrize("reason, name, text", [
    ("knowledge_request_loss", "knowledge_request_loss",
     "the model had asked for information in a form RAPTOR cannot use: 1"),
    ("source_review_only", "source_review_only", "the function had been reviewed from unparsed source: 1"),
    ("ordinary_G_cached_completion_unsupported", "completion_unverified",
     "the record of the finished review could not be checked: 1"),
    ("domain model gained relevant knowledge (x)", "domain_model_context",
     "RAPTOR has learned more about this code: 1"),
    ("a reason nobody has named", "other", "other reason: 1"),
])
def test_only_new_knowledge_is_called_new_knowledge(reason, name, text):
    assert _reuse_block_class(reason) == name
    assert reuse_block_text({name: 1}) == text


def test_the_most_frequent_reason_comes_first():
    assert reuse_block_text({"provisional": 1, "model_changed": 3}) == (
        "another model was used: 3, the earlier result was not final: 1")


def test_every_reason_that_is_counted_has_a_text():
    returned = {node.value.value for node in ast.walk(ast.parse(inspect.getsource(_reuse_block_class)))
                if isinstance(node, ast.Return) and isinstance(node.value, ast.Constant)} - {"other"}
    counted = {node.args[1].value for node in ast.walk(ast.parse(inspect.getsource(gaps)))
               if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
               and node.func.attr == "setdefault" and getattr(node.func.value, "id", "") == "reuse_stats"
               and isinstance(node.args[1], ast.Constant)}
    assert returned and counted
    assert returned | counted <= set(_REUSE_BLOCK_TEXT)


@pytest.mark.usefixtures("_owned_audit_key_metadata")
def test_a_function_without_a_review_is_not_counted_as_a_lost_review(tmp_path):
    project, run, target = tmp_path / "p", tmp_path / "p" / "audit-1", tmp_path / "src"
    run.mkdir(parents=True)
    target.mkdir()
    (target / "a.c").write_text("int small(void) {\n    return 3;\n}\nint asked(int a) {\n    return a + 1;\n}\n")
    small = _row("small", tools=["prefilter:skip"], body=SKIPS[2][2], line=1)
    asked = _row("asked", model="m", body="Looks fine.", line=4)
    for row in (small, asked):
        row.line_end = row.line_start + 2
        row.source_hash = hash_span(target / "a.c", row.line_start, row.line_end)
        append_entry(run, row)
    merge_into_index(project, run)
    refused = {}
    compute_gaps({"target_path": str(target), "files": [{"path": "a.c", "language": "c", "items": [
        {"name": name, "kind": "function", "line_start": line, "line_end": line + 2}
        for name, line in (("small", 1), ("asked", 4))]}]},
        [], out_dir=tmp_path / "new", project_dir=project, reuse_sink={}, reuse_stats=refused, current_model="m")
    assert refused == {"a.c:asked": "reference_foundation"}
