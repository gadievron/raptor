"""SIGTERM finalisation surfaces a failed lifecycle transition.

The complete path already checks the lifecycle child's exit code and
prints its captured stderr; the interrupt path must do the same — a
swallowed failed transition leaves the run stamped 'running' (so the
advertised resume refuses it) while the console claims a clean
interrupt.
"""

from __future__ import annotations

import importlib.util
import json
from contextlib import ExitStack
import subprocess
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from core.testing.module_views import scoped_function_imports

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SCRIPT = _REPO_ROOT / "libexec" / "raptor-audit"


@pytest.fixture()
def _private_finalize_run(monkeypatch):
    with ExitStack() as scopes:
        def install(mod, fake_run):
            imports = scopes.enter_context(scoped_function_imports(
                mod, ("_finalize_run",), {"subprocess": subprocess},
            ))
            monkeypatch.setattr(imports.subprocess, "run", fake_run)

        try:
            yield install
        finally:
            monkeypatch.undo()


def _load_cli():
    loader = SourceFileLoader("raptor_audit_cli_finalize", str(_SCRIPT))
    spec = importlib.util.spec_from_loader("raptor_audit_cli_finalize", loader)
    mod = importlib.util.module_from_spec(spec)
    with pytest.MonkeyPatch.context() as loading:
        # Own the documented test-only dispatch marker for this import only.
        loading.setenv("_RAPTOR_TRUSTED", "1")
        with patch.object(sys, "path", sys.path.copy()):
            loader.exec_module(mod)
    return mod


@pytest.fixture()
def finalize_env(tmp_path, monkeypatch):
    out_dir = tmp_path / "run"
    out_dir.mkdir()

    import core.audit.cost_tracker as cost_tracker
    import core.audit.report as report_mod
    monkeypatch.setattr(
        report_mod, "generate_report",
        lambda out, final_status=None: {},
    )
    monkeypatch.setattr(
        report_mod, "write_report",
        lambda report, out: out / "audit-report.json",
    )
    monkeypatch.setattr(
        cost_tracker, "format_cost_summary", lambda result: "",
    )

    result = SimpleNamespace(
        terminated_by="sigterm",
        total_duration_s=5.0,
        reviewed=0, findings=0, suspicious=0, clean=0, errors=0,
    )
    return out_dir, result


def _fake_lifecycle(calls, returncode: int, stderr: str = ""):
    def fake_run(cmd, **kwargs):
        calls.append([str(c) for c in cmd])
        return SimpleNamespace(returncode=returncode, stdout="",
                               stderr=stderr)
    return fake_run


def test_failed_interrupt_transition_is_surfaced(
        finalize_env, monkeypatch, capsys, _private_finalize_run):
    mod = _load_cli()
    out_dir, result = finalize_env
    calls: list[list[str]] = []
    _private_finalize_run(
        mod,
        _fake_lifecycle(calls, returncode=1, stderr="run not owned"),
    )
    rc = mod._finalize_run(out_dir, result, "model-x")
    captured = capsys.readouterr()
    assert rc == 130
    assert any("interrupt" in c for c in calls[0])
    assert "lifecycle interrupt failed (exit 1)" in captured.err
    assert "run not owned" in captured.err


def test_clean_interrupt_transition_stays_quiet(
        finalize_env, monkeypatch, capsys, _private_finalize_run):
    mod = _load_cli()
    out_dir, result = finalize_env
    calls: list[list[str]] = []
    _private_finalize_run(
        mod, _fake_lifecycle(calls, returncode=0),
    )
    rc = mod._finalize_run(out_dir, result, "model-x")
    captured = capsys.readouterr()
    assert rc == 130
    assert "lifecycle interrupt failed" not in captured.err
    assert "Interrupted by SIGTERM" in captured.out


@pytest.mark.parametrize("stop, limit", [
    ("max_cost_usd", "Spending"), ("llm_budget_exceeded", "Spending"), ("max_seconds", "Time")])
@pytest.mark.parametrize("reviewed", [0, 1, 2])
def test_a_limit_stop_is_resumable_while_reviews_are_open(
        finalize_env, monkeypatch, capsys, _private_finalize_run, stop, limit, reviewed):
    import core.audit.report as report_mod
    mod = _load_cli()
    out_dir, result = finalize_env
    statuses = []
    monkeypatch.setattr(report_mod, "generate_report",
                        lambda out, final_status=None: statuses.append(final_status) or {})
    monkeypatch.setattr(report_mod, "run_scope_coverage", lambda out, **_: (reviewed, 2))
    calls: list[list[str]] = []
    _private_finalize_run(mod, _fake_lifecycle(calls, returncode=0))
    result.terminated_by = stop
    assert mod._finalize_run(out_dir, result, "") == (0 if reviewed else 1)
    streams = capsys.readouterr()
    shown = streams.out + streams.err
    if reviewed == 2:
        assert statuses == ["completed"] and "complete" in calls[0] and "Audit complete" in shown
        assert "raptor-audit resume" not in shown
        return
    assert statuses == ["interrupted"] and "interrupt" in calls[0]
    assert "Audit NOT complete" in shown and "Audit complete" not in shown
    assert f"{limit} limit reached with {reviewed} of 2 functions reviewed" in shown
    assert f"libexec/raptor-audit resume {out_dir}" in (shown if reviewed else streams.err)
    assert ("--max-cost USD" in shown) is (limit == "Spending")


@pytest.mark.parametrize("reason, shown_reason", [
    ("api_error", "api error"), ("model_call_limit", "its limit of model calls is used up")])
def test_a_run_with_a_function_without_a_review_is_not_completed(
        finalize_env, capsys, _private_finalize_run, reason, shown_reason):
    from core.audit.review_failures import FILENAME
    mod = _load_cli()
    out_dir, result = finalize_env
    (out_dir / FILENAME).write_text(json.dumps({"succeeded": 1, "failed": [
        {"file": "a.c", "function": "f", "line": 3, "reason": reason}]}))
    calls: list[list[str]] = []
    _private_finalize_run(mod, _fake_lifecycle(calls, returncode=0))
    result.terminated_by = "reviews_missing"
    assert mod._finalize_run(out_dir, result, "") == 0
    shown = capsys.readouterr().out
    assert "interrupt" in calls[0] and "Audit NOT complete" in shown
    assert f"Missing: model review of a.c:f ({shown_reason})" in shown
    assert f"Resume with: libexec/raptor-audit resume {out_dir}" in shown
    # A resume goes on counting the model calls, so it needs a higher limit.
    assert (f"resume {out_dir} --unit-model-call-limit 12\n" in shown) is (reason == "model_call_limit")


@pytest.mark.parametrize("other_failure", [False, True])
def test_a_run_without_calls_left_names_the_command_that_helps(
        finalize_env, capsys, _private_finalize_run, other_failure):
    from core.audit.review_failures import FILENAME
    mod = _load_cli()
    out_dir, result = finalize_env
    (out_dir / "audit-run-config.json").write_text(json.dumps({"unit_model_call_limit": 1}))
    failed = [{"file": "a.c", "function": "f", "line": 3, "reason": "model_call_limit"}]
    if other_failure:
        failed.append({"file": "a.c", "function": "g", "line": 9, "reason": "api_error"})
    (out_dir / FILENAME).write_text(json.dumps({"succeeded": 0, "failed": failed}))
    _private_finalize_run(mod, _fake_lifecycle([], returncode=0))
    result.terminated_by = "no_review_succeeded"
    assert mod._finalize_run(out_dir, result, "") == 1
    shown = capsys.readouterr().err
    assert f"Resume with: libexec/raptor-audit resume {out_dir} --unit-model-call-limit 2\n" in shown
    assert ("Fix the cause" in shown) is other_failure and "cannot" not in shown


@pytest.mark.parametrize("stop", ["max_cost_usd", "llm_budget_exceeded"])
@pytest.mark.parametrize("held", [[], [{"attempt_id": "a", "estimated_usd": 0.2}]])
def test_the_report_of_a_limit_stop_with_held_cost_does_not_say_completed(
        finalize_env, monkeypatch, capsys, _private_finalize_run, stop, held):
    import core.audit.report as report_mod
    mod = _load_cli()
    out_dir, result = finalize_env
    monkeypatch.undo()  # The real report of this folder.
    monkeypatch.setattr(report_mod, "run_scope_coverage", lambda out, **_: (2, 2))
    calls: list[list[str]] = []
    _private_finalize_run(mod, _fake_lifecycle(calls, returncode=0))
    result.terminated_by = stop
    result.cost_tracker = SimpleNamespace(interrupted_calls=held)
    mod._finalize_run(out_dir, result, "")
    written = json.loads((out_dir / "audit-report.json").read_text())
    expected = "interrupted" if held else "completed"
    assert written["completeness"]["run_status"] == expected
    assert ("interrupt" if held else "complete") in calls[0]


def test_a_review_of_an_earlier_segment_counts_when_a_limit_is_reached(
        finalize_env, monkeypatch, capsys, _private_finalize_run):
    import core.audit.report as report_mod
    from core.audit.tests.test_no_review_succeeded import _journal
    mod = _load_cli()
    out_dir, result = finalize_env
    monkeypatch.setattr(report_mod, "run_scope_coverage", lambda out, **_: (0, 1))
    _journal(out_dir, "finished")
    _private_finalize_run(mod, _fake_lifecycle([], returncode=0))
    result.terminated_by = "max_seconds"
    assert mod._finalize_run(out_dir, result, "") == 0
    assert "Time limit reached with 0 of 1 functions reviewed" in capsys.readouterr().out
