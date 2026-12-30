"""What a hypothesis check says when the end of spatch's output is missing."""

import pytest

from core.audit.cocci_flow import run_flow_cocci_sweep
from core.audit.sweep import run_coccinelle_sweep, run_consistency_check
from packages.coccinelle import runner
from packages.coccinelle.models import SpatchMatch, SpatchResult

_GAP = "matches may be missing"


@pytest.fixture
def check(tmp_path, monkeypatch):
    (tmp_path / "a.c").write_text("int f(void) {\n return 0;\n}\n" * 20)
    rule = tmp_path / "some.cocci"
    rule.write_text("@r@\n@@\nx;\n")

    def run(kind, *, line=2, cut=True, returncode=0):
        found = [SpatchMatch(file=str(tmp_path / "a.c"), line=line, rule="r")] if line else []
        monkeypatch.setattr(runner, "is_available", lambda: True)
        monkeypatch.setattr(runner, "run_rule", lambda *_args, **_options: SpatchResult(
            rule="r", matches=found, output_cut=cut,
            errors=[_GAP] if cut else [], returncode=returncode))
        place = {"target_path": tmp_path, "function_name": "f"}
        if kind == "codebase":
            return run_consistency_check(cocci_rule=str(rule), **place)
        place |= {"file_path": "a.c", "line_start": 1, "line_end": 3}
        if kind == "file":
            return run_coccinelle_sweep(cocci_rule=str(rule), **place)
        return run_flow_cocci_sweep(
            hypothesis="use-after-free of `buf` after free(buf)", **place)

    return run


@pytest.mark.parametrize("kind", ["file", "codebase", "flow"])
def test_only_a_match_counts_when_output_is_missing(check, kind):
    found = check(kind)
    assert (found.outcome, len(found.matches), found.errors) == ("confirmed", 1, [_GAP])
    silent = check(kind, line=None)
    assert (silent.outcome, silent.errors) == ("error", [_GAP])
    assert check(kind, returncode=1).outcome == "error"
    assert check(kind, cut=False).errors == []
    assert check(kind, line=None, cut=False).outcome == "refuted"


@pytest.mark.parametrize("kind", ["file", "flow"])
def test_a_match_in_another_function_does_not_clear_this_one(check, kind):
    assert check(kind, line=20).outcome == "error"
    assert check(kind, line=20, cut=False).outcome == "refuted"
