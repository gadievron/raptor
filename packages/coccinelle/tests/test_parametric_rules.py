"""A directory run leaves out rules whose required bindings are missing."""

from pathlib import Path

import pytest

from core.analysis.coccinelle_metadata import required_defines
from packages.coccinelle import runner

RULES = Path(__file__).resolve().parents[3] / "engine" / "coccinelle" / "rules"


@pytest.fixture
def executed(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(runner, "is_available", lambda: True)
    monkeypatch.setattr(runner, "_rule_version_probe", lambda: lambda: None)
    monkeypatch.setattr(runner, "run_rule", lambda target, rule, **kw: (
        seen.append(rule.stem), runner.SpatchResult(rule=rule.stem))[1])
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "plain.cocci").write_text("@r@\n@@\nf();\n")
    (rules / "needs.cocci").write_text("// @requires-defines: lock, unlock\n@r@\n@@\nf();\n")

    def run(**kw):
        seen.clear()
        runner.run_rules(tmp_path, rules, **kw)
        return seen
    return run


@pytest.mark.parametrize("defines", [None, {}, {"lock": "take"}])
def test_rule_without_all_bindings_is_not_run(executed, defines):
    assert executed(defines=defines) == ["plain"]


def test_rule_with_all_bindings_runs(executed):
    assert executed(defines={"lock": "take", "unlock": "drop"}) == ["needs", "plain"]


def test_unreadable_rule_is_still_reported(tmp_path):
    rule = tmp_path / "bad.cocci"
    rule.write_bytes(b"// @requires-defines: lock\n\xff")
    assert runner._lacks_defines(rule, None) is False


def test_shipped_lock_rule_declares_its_bindings():
    assert required_defines((RULES / "callback_under_lock.cocci").read_text()) == {"lock", "unlock"}


@pytest.mark.fresh_process  # Launches a guarded child, which seals this process.
@pytest.mark.skipif(not runner.is_available(), reason="spatch is not installed")
def test_shipped_rules_complete_on_ordinary_c(tmp_path):
    (tmp_path / "a.c").write_text("int f(int x) { return x + 1; }\n")
    results = runner.run_rules(tmp_path, RULES, no_includes=True, allow_scripting=True)
    assert results
    assert [(r.rule, r.errors) for r in results if not r.ok] == []
