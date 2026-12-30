"""A real audit, stopped between two steps of recording its work, is resumed.

The real command runs with a local stand-in for the model. The process stops
itself at an exact step of the real writer; nothing else of the audit is
replaced. Only the review whose recording was interrupted may be asked again.
"""
import json
import signal
from collections import Counter

import pytest

from core.audit.tests.test_interrupted_audit_continues import (  # noqa: F401 -- fixture
    REPO, _calls, _ended, _exit_code, _json, _start_command, audit, pytestmark as _real_audit)

pytestmark = _real_audit

STOP = """
import os, runpy, sys
sys.path.insert(0, {repo!r})
from core.audit import ordinary_primary_publication as publication
from core.audit import knowledge_resume_journal
from core.coverage import journal, ordinary_commit
step, number, stop, seen = {step!r}, {number}, {stop}, []

def here(name):
    if name == step:
        seen.append(name)
        if len(seen) == number:
            os.kill(os.getpid(), stop)

def after(function, name):
    def call(*args, **kwargs):
        answer = function(*args, **kwargs)
        here(name)
        return answer
    return call

journal._original_ordinary_pending_write = after(journal._original_ordinary_pending_write, "row written")
real_commit, real_write, real_link = ordinary_commit.write_original_commit, os.write, os.link

def commit(snapshot):
    here("row checked")
    answer = real_commit(snapshot)
    here("file written")
    return answer

HALF = {{"half a file": b'{{"commit_id"', "half a cost row": b'{{"action":"llm_attempt_accounting"',
        "half an event": b'{{"action":"knowledge_resume_event"'}}

def write(fd, data):
    if step in HALF and bytes(data[:len(HALF[step])]) == HALF[step]:
        real_write(fd, data[:len(data) // 2])
        here(step)
        return len(data) // 2 + real_write(fd, data[len(data) // 2:])
    return real_write(fd, data)

def link(source, target, **kwargs):
    answer = real_link(source, target, **kwargs)
    if ".atomic-" in str(source):
        here("both names")
    return answer

real_central = knowledge_resume_journal._commit_frontier

def central(*args, **kwargs):
    here("event without its central row")
    return real_central(*args, **kwargs)

knowledge_resume_journal._commit_frontier = central
ordinary_commit.write_original_commit, os.write, os.link = commit, write, link
sys.argv = [{command!r}, *sys.argv[1:]]
runpy.run_path({command!r}, run_name="__main__")
"""


def _script(tmp_path, step, number, stop):
    path = tmp_path / "stopping.py"
    path.write_text(STOP.format(repo=str(REPO), command=str(REPO / "libexec" / "raptor-audit"),
                                step=step, number=number, stop=int(stop)))
    return path


def _recorded(out):
    """Functions with a confirmed review."""
    from core.coverage.journal import load_entries_checked
    return [entry.function for entry in load_entries_checked(out, fresh=True).entries]


@pytest.mark.fresh_process
@pytest.mark.parametrize("step, stop, workers", [
    ("row written", signal.SIGKILL, 1), ("row written", signal.SIGTERM, 1),
    ("row checked", signal.SIGKILL, 1), ("half a file", signal.SIGKILL, 1),
    ("both names", signal.SIGKILL, 1), ("file written", signal.SIGKILL, 1),
    ("row checked", signal.SIGKILL, 4),
])
def test_two_stops_while_a_review_is_recorded(audit, tmp_path, monkeypatch, step, stop, workers):  # noqa: F811
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    model, start, target, out = audit
    model.hold = False
    command = _start_command(target, out)
    command[command.index("--max-workers") + 1] = str(workers)
    before, asked_before = [], 0
    for number in (2, 1):  # First after one confirmed review, then at the first one of the resume.
        child, log = start(*command, script=_script(tmp_path, step, number, stop))
        code = _exit_code(child, log)
        assert code == (-signal.SIGKILL if stop == signal.SIGKILL else 130), log.read_text()[-4000:]
        done, asked = _recorded(out), len(model.prompts)
        command = ["resume", out, "--no-supervisor-bound"]
        if number == 2:
            assert done, log.read_text()[-4000:]
        else:  # A confirmed review was not asked for again by the resume.
            assert not set(before) & set(model.prompts[asked_before:]), log.read_text()[-4000:]
        before, asked_before = done, asked
    text = _ended(start, 0, "Terminated: complete", out, "--no-supervisor-bound")
    if step not in ("both names", "file written") and stop == signal.SIGKILL:
        assert "The audit stopped while it was recording a review" in text
    assert _json(out / ".raptor-run.json")["status"] == "completed"
    rows = [json.loads(line) for line in (out / "review-journal.jsonl").read_text().splitlines()]
    assert {row["function"] for row in rows} == {"handle_0", "handle_1", "handle_2"}
    assert min(Counter(_recorded(out)).values()) >= 1
    reported = _calls(out, "reported")  # The repeated calls are in the total as well.
    total = _json(out / "cost-breakdown.json")["totals"]["total_spend_usd"]
    assert len(reported) == model.answered
    assert total == pytest.approx(sum(row["cost_usd"] for row in reported), abs=1e-4)


@pytest.mark.fresh_process
@pytest.mark.parametrize("step, number", [
    ("half a cost row", 6), ("half an event", 9), ("event without its central row", 1),
    ("event without its central row", 9)])
def test_a_stop_while_progress_is_recorded(audit, tmp_path, monkeypatch, step, number):  # noqa: F811
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    model, start, target, out = audit
    model.hold = False
    child, log = start(*_start_command(target, out), script=_script(tmp_path, step, number, signal.SIGKILL))
    assert _exit_code(child, log) == -signal.SIGKILL, log.read_text()[-4000:]
    done, asked = _recorded(out), len(model.prompts)
    text = _ended(start, 0, "Terminated: complete", out, "--no-supervisor-bound")
    assert ("cut off" in text) == step.startswith("half")
    assert bool(list(out.glob(".*.cut-off"))) == step.startswith("half")
    assert _json(out / ".raptor-run.json")["status"] == "completed"
    assert set(_recorded(out)) == {"handle_0", "handle_1", "handle_2"}
    reported = _calls(out, "reported")
    total = _json(out / "cost-breakdown.json")["totals"]["total_spend_usd"]
    assert total == pytest.approx(sum(row["cost_usd"] for row in reported), abs=1e-4)
    assert len(_calls(out, "admitted")) >= len(reported) and len(model.prompts) > asked and len(done) < 3


@pytest.mark.fresh_process
def test_an_edited_number_of_workers_does_not_widen_the_rule(audit, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    model, start, target, out = audit
    model.hold = False
    child, log = start(*_start_command(target, out), script=_script(tmp_path, "file written", 2, signal.SIGKILL))
    assert _exit_code(child, log) == -signal.SIGKILL, log.read_text()[-4000:]
    assert len(_recorded(out)) == 2
    asked, journal = len(model.prompts), (out / "review-journal.jsonl").read_bytes()
    settings = _json(out / "audit-run-config.json")
    assert settings["max_workers"] == 1
    settings["max_workers"] = 8
    (out / "audit-run-config.json").write_text(json.dumps(settings))
    for path in (out / "ordinary-commits").iterdir():
        path.unlink()
    text = _ended(start, 1, "only 1 could be in progress at once", out, "--no-supervisor-bound")
    assert "journal compact --set-aside-unconfirmed" in text
    assert (out / "review-journal.jsonl").read_bytes() == journal and len(model.prompts) == asked
