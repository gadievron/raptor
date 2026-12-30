"""What the audit's text promises about Coccinelle has to hold."""

import ast
import re
from pathlib import Path

import pytest

from core.audit.hypothesis_mapping import hypothesis_to_cocci_check
from core.audit.sweep import run_coccinelle_sweep
from packages.coccinelle.runner import is_available

_REPO = Path(__file__).resolve().parents[3]


def _phrases() -> list[str]:
    """The kinds of fault that the list of available checks names."""
    source = ast.parse((_REPO / "core/audit/context.py").read_text(encoding="utf-8"))
    [text] = [node.value for node in ast.walk(source) if isinstance(node, ast.Constant)
              and isinstance(node.value, str) and node.value.startswith("- **Coccinelle**")]
    return [part.strip() for part in re.split(r"[,/]", text.partition(": ")[2])]


def test_every_kind_of_fault_we_name_has_a_rule():
    phrases = _phrases()
    assert len(phrases) >= 9
    assert [text for text in phrases if hypothesis_to_cocci_check(text) is None] == []


@pytest.mark.parametrize("written, rule", [
    ("double-fetch of the length", "double_fetch"),
    ("double fetch of the length", "double_fetch"),
    ("missing null-check", "missing_null_check"),
    ("lock-imbalance on the error path", "lock_imbalance"),
    ("out-of-bounds write", "missing_bounds_check"),
    ("time-of-check gap", "toctou_check_use"),
    ("use-after-free of the buffer", "use_after_unlock"),
    ("non-atomic update", "use_after_unlock"),
])
def test_a_hyphen_makes_no_difference(written, rule):
    for text in (written, written.replace("-", " ")):
        assert Path(hypothesis_to_cocci_check(text) or "").stem == rule


def test_check_use_needs_its_hyphen():
    rule = hypothesis_to_cocci_check("a check-use window")
    assert Path(rule or "").stem == "toctou_check_use"
    assert hypothesis_to_cocci_check("the caller does not check use count") != rule


@pytest.mark.skipif(not is_available(), reason="spatch not installed")
@pytest.mark.fresh_process
def test_a_match_confirms_the_hypothesis(tmp_path):
    (tmp_path / "a.c").write_text(
        "struct foo { int x; };\nint f(int n) {\n    struct foo *p;\n"
        "    p = kmalloc(sizeof(*p), GFP_KERNEL);\n    p->x = 1;\n    return 0;\n}\n")
    result = run_coccinelle_sweep(
        target_path=tmp_path, file_path="a.c", function_name="f",
        cocci_rule=hypothesis_to_cocci_check("missing null check after kmalloc"),
        line_start=2, line_end=7)
    assert (result.outcome, result.errors, len(result.matches)) == ("confirmed", [], 1)
