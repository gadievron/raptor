"""The self-test starts every tool through the function that RAPTOR uses."""
import json
import logging
import os
import subprocess
import sys
from pathlib import Path

import pytest

from core import sandbox
from core.sandbox import context
from core.testing import tool_callers
from core.testing.gitrepo import git_run, init_scratch_repo

_FILE = Path(tool_callers.__file__)


@pytest.fixture
def started(monkeypatch):
    """start() with a stand-in tool; what it replaces is put back."""
    monkeypatch.setattr(sandbox, "run", sandbox.run)
    monkeypatch.setattr(context, "run", context.run)
    root = logging.getLogger()
    monkeypatch.setattr(root, "handlers", list(root.handlers))
    monkeypatch.setattr(root, "level", root.level)

    def start(caller, expected=(0,)):
        monkeypatch.setitem(tool_callers.CALLERS, "stand-in", lambda *_paths: caller())
        return tool_callers.start("stand-in", Path(), Path(), Path(), list(expected))
    return start


def _results(monkeypatch, *codes):
    left = list(codes)
    monkeypatch.setattr(context, "run", lambda command, **_options: subprocess.CompletedProcess(
        command, left.pop(0), "", "from the tool"))


def test_a_refusal_that_the_caller_hides_is_reported(started, monkeypatch):
    def refuse(command, **_options):
        raise sandbox.SandboxSetupError("no private view here", "Allow user namespaces.")
    monkeypatch.setattr(context, "run", refuse)

    def caller():
        try:
            sandbox.run(["tool"])
        except sandbox.SandboxSetupError:
            pass

    verdict = started(caller)
    assert verdict["rc"] == -1
    assert "no private view here" in verdict["stderr_tail"]


def test_the_first_unexpected_result_counts(started, monkeypatch):
    _results(monkeypatch, 0, 5, 0)
    verdict = started(lambda: [sandbox.run(["tool"]) for _ in range(3)] and None)
    assert (verdict["rc"], verdict["stderr"]) == (5, "from the tool")


def test_expected_results_and_a_failure_after_them(started, monkeypatch):
    _results(monkeypatch, 1, 0)
    assert started(lambda: sandbox.run(["tool"]) and None, expected=(0, 1))["rc"] == 1

    def wrong_answer():
        sandbox.run(["tool"])
        raise RuntimeError("the witness gave error")
    verdict = started(wrong_answer)
    assert verdict["rc"] == -1
    assert "the witness gave error" in verdict["stderr"]


def test_a_tool_that_was_never_started_does_not_pass(started):
    verdict = started(lambda: None)
    assert (verdict["rc"], verdict["stderr"]) == (-1, "RAPTOR did not start the tool")


@pytest.mark.parametrize("tool", ["readelf", "git", "python3"])
@pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox")
@pytest.mark.linux_native
def test_real_tools_start_beside_a_models_config(tool, tmp_path):
    assert Path(os.environ["RAPTOR_CONFIG"]).is_file()
    fixture, out = init_scratch_repo(tmp_path, "fixture"), tmp_path / "out"
    out.mkdir()
    (fixture / "app.py").write_text("x = 1\n")
    git_run(fixture, "add", "app.py")
    git_run(fixture, "commit", "-qm", "fixture")
    order = {"tool": tool, "fixture": str(fixture), "out": str(out), "binary": "/usr/bin/true",
             "expect_rc": [0]}

    done = subprocess.run([sys.executable, str(_FILE), json.dumps(order)], capture_output=True, text=True,
                          timeout=100, stdin=subprocess.DEVNULL)

    verdict = json.loads(done.stdout.splitlines()[-1])
    assert verdict["rc"] == 0, verdict["stderr"]
