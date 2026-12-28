"""An interrupted audit goes on after RAPTOR, the target folder or the limit changed.

The real command runs with a local stand-in for the model. A changed target
file is still found by the hashes of the reviewed functions.
"""
import re
import shutil
import signal

import pytest

from core.audit.record import load_verified_audit_log
from core.audit.tests.test_interrupted_audit_continues import (  # noqa: F401 -- fixture
    REPO, _ended, _json, _start_command, _stop_during_a_call, audit, pytestmark as _real_audit)

pytestmark = _real_audit


def _versions(out):
    return [row for row in load_verified_audit_log(out) if row.get("action") == "audit_raptor_version"]


def _interrupted(setup, **kwargs):
    model, start, target, out = setup
    child, log = start(*_start_command(target, out), **kwargs)
    _stop_during_a_call(model, child, log, signal.SIGKILL)
    model.hold = False
    assert model.answered and _json(out / ".raptor-run.json")["status"] != "completed", log.read_text()[-4000:]
    return len(model.prompts)


@pytest.mark.fresh_process
def test_raptor_was_updated(audit, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    model, start, _, out = audit
    installed = tmp_path / "raptor"
    shutil.copytree(REPO, installed, symlinks=True,
                    ignore=shutil.ignore_patterns(".git", "out", "tests", "__pycache__"))
    command = installed / "libexec" / "raptor-audit"
    asked = _interrupted(audit, script=command)
    first = _versions(out)
    assert len(first) == 1
    with (installed / "core" / "audit" / "context.py").open("a") as stream:
        stream.write("\n# A newer version.\n")

    def updated(*args):
        return start(*args, script=command)
    text = _ended(updated, 0, "Terminated: complete", out, "--no-supervisor-bound")
    assert "RAPTOR itself changed" in text
    assert model.first not in model.prompts[asked:]  # The finished review is kept.
    rows = _versions(out)
    assert len(rows) == 2 and rows[1]["segment"] > rows[0]["segment"]
    assert rows[0]["dependencies"]["policy"] != rows[1]["dependencies"]["policy"]


@pytest.mark.fresh_process
@pytest.mark.parametrize("changed", [False, True])
@pytest.mark.parametrize("replaced", [False, True])
def test_the_target_folder(audit, tmp_path, monkeypatch, replaced, changed):  # noqa: F811
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    model, start, target, out = audit
    asked = _interrupted(audit)
    if replaced:
        shutil.copytree(target, tmp_path / "copy")
        target.rename(tmp_path / "old")
        (tmp_path / "copy").rename(target)
    if changed:
        number = model.first[-1]
        unit = target / "unit.py"
        unit.write_text(unit.read_text().replace(f'"/srv/{number}/" + name', f'"/tmp/{number}/" + name'))
        text = _ended(start, 1, "target tree drifted", out, "--no-supervisor-bound")
        assert model.first in text and len(model.prompts) == asked
        _ended(start, 0, "Terminated: complete", out, "--no-supervisor-bound", "--allow-drift")
        assert model.first in model.prompts[asked:]  # Its old review is not used.
    else:
        text = _ended(start, 0, "Terminated: complete", out, "--no-supervisor-bound")
        assert model.first not in model.prompts[asked:]
        assert "RAPTOR itself changed" not in text and len(_versions(out)) == 1


@pytest.mark.fresh_process
def test_a_saved_limit_that_is_no_number(audit, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    model, start, _, out = audit
    asked = _interrupted(audit)
    settings = out / "audit-run-config.json"
    saved = settings.read_text()
    assert _json(settings)["max_cost_usd"] == 5 and saved.count('"review_passes": 1') == 1
    broken = re.sub(r'("max_cost_usd": )5(\.0)?', r"\1NaN", saved)
    assert broken != saved
    settings.write_text(broken.replace('"review_passes": 1', '"review_passes": NaN'))
    _ended(start, 1, "error", out, "--no-supervisor-bound")
    assert len(model.prompts) == asked
    settings.write_text(broken)
    text = _ended(start, 0, "Terminated: complete", out, "--no-supervisor-bound")
    assert "not a valid amount (nan)" in text and "original cap $50.00" in text
    assert model.first not in model.prompts[asked:]
