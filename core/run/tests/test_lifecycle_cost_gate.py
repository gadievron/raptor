"""Pre-flight budget gate tests for libexec/raptor-run-lifecycle start.

``--max-cost-usd`` is an operator-declared cap: when no target path is
given on the command line the gate must still resolve the run's default
target (active project / caller dir) and run the estimate — and when no
target can be resolved at all, it must say so loudly rather than drop
the cap silently.
"""

import importlib.util
import os
import sys
import types
from importlib.machinery import SourceFileLoader
from pathlib import Path
from unittest.mock import patch

import pytest

pytestmark = pytest.mark.fresh_process(whole_file=True)

REPO_ROOT = Path(__file__).resolve().parents[3]


def _load_script():
    with patch.dict(os.environ, {"_RAPTOR_TRUSTED": "1"}), \
            patch.object(sys, "path", sys.path.copy()):
        script = str(REPO_ROOT / "libexec" / "raptor-run-lifecycle")
        loader = SourceFileLoader("raptor_run_lifecycle", script)
        spec = importlib.util.spec_from_loader("raptor_run_lifecycle", loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        return mod


@pytest.fixture
def env(tmp_path: Path, monkeypatch) -> dict:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("RAPTOR_CALLER_DIR", raising=False)
    # Stub the heavyweight raptor CLI module: the script imports only
    # _preflight_cost_gate from it, and recording the call is the point.
    calls: list = []
    fake_raptor = types.ModuleType("raptor")

    def fake_gate(target, max_cost_usd, out_dir, *, estimate_stream=None):
        calls.append((target, max_cost_usd))
        return False

    fake_raptor._preflight_cost_gate = fake_gate
    monkeypatch.setitem(sys.modules, "raptor", fake_raptor)
    return {
        "mod": _load_script(),
        "out": tmp_path / "out",
        "calls": calls,
    }


def _start(env, monkeypatch, *extra: str) -> None:
    argv = ["raptor-run-lifecycle", "start", "scan",
            "--out", str(env["out"]), "--max-cost-usd", "5", *extra]
    monkeypatch.setattr(sys, "argv", argv)
    env["mod"].main()


@pytest.mark.parametrize("name", ["output\nOUTPUT_DIR=forged\x1b", "output ", "output\u00a0"])
def test_output_sentinel_refuses_control_characters(env, monkeypatch, tmp_path, capsys, name):
    env["out"] = tmp_path / name
    with pytest.raises(SystemExit) as exc:
        _start(env, monkeypatch)
    assert exc.value.code == 1
    captured = capsys.readouterr()
    assert "OUTPUT_DIR=" not in captured.out
    assert "\x1b" not in captured.err
    assert not (env["out"] / ".raptor-run.json").exists()


def test_terminal_lifecycle_errors_are_sanitised(env, monkeypatch, capsys):
    def refuse(*args, **kwargs):
        raise ValueError("fixture\x1b[31m\nFORGED")
    monkeypatch.setattr(env["mod"], "complete_run", refuse)
    monkeypatch.setattr(sys, "argv", ["raptor-run-lifecycle", "complete", str(env["out"])])
    with pytest.raises(SystemExit) as exc:
        env["mod"].main()
    assert exc.value.code == 1
    text = capsys.readouterr().err
    assert "\x1b" not in text and "\\x1b" in text
    assert "\nFORGED" not in text


def test_gate_runs_with_explicit_target(env, monkeypatch, tmp_path, capsys):
    target = tmp_path / "target"
    target.mkdir()
    _start(env, monkeypatch, "--target", str(target))
    assert env["calls"] == [(str(target), 5.0)]
    assert "WARNING" not in capsys.readouterr().err


def test_gate_resolves_default_target_when_none_given(env, monkeypatch,
                                                      tmp_path, capsys):
    # No --target on the command line: the run's target comes from the
    # session default (active project / caller dir) — the cap must
    # follow it instead of being skipped.
    resolved = tmp_path / "project-target"
    resolved.mkdir()
    import core.run.output as run_output
    monkeypatch.setattr(run_output, "resolve_default_target",
                        lambda: str(resolved))
    _start(env, monkeypatch)
    assert env["calls"] == [(str(resolved), 5.0)]
    assert "WARNING" not in capsys.readouterr().err


def test_unresolvable_target_warns_loudly(env, monkeypatch, capsys):
    import core.run.output as run_output
    monkeypatch.setattr(run_output, "resolve_default_target", lambda: None)
    _start(env, monkeypatch)
    assert env["calls"] == []
    captured = capsys.readouterr()
    assert "pre-flight cost estimate skipped" in captured.err
    assert "WARNING" in captured.err
    # The run itself still starts — only the estimate is skipped.
    assert "OUTPUT_DIR=" in captured.out


@pytest.mark.parametrize("spelling", ["nan", "inf", "-5"])
def test_non_finite_or_negative_cap_refused_at_parse_time(
        env, monkeypatch, tmp_path: Path, capsys, spelling: str):
    # nan is truthy, so a bare type=float cap presented as active while
    # the gate's estimate comparison against it was always False (the
    # gate never refused); a negative cap refused every run. Both are
    # parse-time refusals (exit 2) before any run state is created.
    target = tmp_path / "target"
    target.mkdir()
    argv = ["raptor-run-lifecycle", "start", "scan",
            "--target", str(target), "--out", str(env["out"]),
            "--max-cost-usd", spelling]
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(SystemExit) as exc:
        env["mod"].main()
    assert exc.value.code == 2
    assert env["calls"] == []
    captured = capsys.readouterr()
    assert "--max-cost-usd must be a finite value >= 0" in captured.err
    assert "OUTPUT_DIR=" not in captured.out
    assert not (env["out"] / ".raptor-run.json").exists()
