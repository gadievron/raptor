"""A second review with new context is paid once, also when the audit is stopped during it."""
from hashlib import sha256
import re
import signal
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from core.audit.follow_up_resume import (
    already_repeated, attach_open_follow_ups, note_started, open_follow_ups, restore_context)
from core.audit.gaps import _review_context_current, compute_gaps
from core.audit.late_joern_continuation import LateJoernContinuations
from core.audit.live_sink_continuation import LiveSinkContinuations
from core.audit.review_availability import RE_REVIEW_INCOMPLETE
from core.audit.review_context_inputs import context_inputs_from_sources
from core.audit.source_anchor import make_context_source_anchor
from core.audit.tests import test_interrupted_audit_continues as interrupted
from core.audit.tests.test_interrupted_audit_continues import (
    REPO, _calls, _ended, _exit_code, _json, _start_command, _stop_during_a_call, audit as audit)
from core.audit.strategy import strategies_from_item
from core.coverage.journal import ReviewJournalEntry, append_entry, now_iso
from core.staleness import hash_span

pytestmark = [pytest.mark.slow, pytest.mark.fresh_process]

HANDLERS = [f'''

def handle_{number}(name, limit):
    path = "/srv/{number}/" + name
    for _ in range(limit):
        subprocess.run("cat " + path, shell=True)
        launcher.run_command(path)
    return path
''' for number in range(4)]
C_HANDLERS = "#include <stdio.h>\n\nint run_command(const char *text);\n" + "".join(f'''
int handle_{number}(const char *name, int limit)
{{
    char path[64];
    int count = 0;
    for (int i = 0; i < limit; i++) {{
        snprintf(path, sizeof path, "/srv/{number}/%s", name);
        count += run_command(path);
    }}
    return count;
}}
''' for number in range(4))
IMPORTS = "import subprocess\n\nimport launcher\n"
LEAD = "Advisory live-sink classification leads"


def _answers(unit, text):
    if unit == "handle_0":
        return {"hypothesis": "It passes unsanitized input to run_command() (CWE-78)."}
    return {"status": "clean", "body": "The command is fixed.", "hypothesis": ""}


@pytest.fixture
def follow_up(audit, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    model, start, target, out = audit
    (target / "unit.py").write_text(IMPORTS + "".join(HANDLERS[:2]))
    model.follow_ups, model.hold = 0, False

    def fields(unit, text):
        model.follow_ups += LEAD in text
        return _answers(unit, text)
    model.fields, model.holds = fields, lambda unit, text: LEAD in text
    return model, start, target, out


def _booked_once(model, out, held):
    admitted, reported = _calls(out, "admitted"), _calls(out, "reported")
    assert len(reported) == model.answered and len(admitted) - len(reported) == held
    ledger = _json(out / "cost-breakdown.json")
    assert ledger["totals"]["total_spend_usd"] == pytest.approx(
        sum(row["cost_usd"] for row in reported), abs=1e-4)


def test_a_finished_follow_up_review_is_paid_once(follow_up):
    model, start, target, out = follow_up
    child, log = start(*_start_command(target, out))
    code = _exit_code(child, log)
    assert code == 0 and model.prompts.count("handle_1") == 2
    assert model.follow_ups == 1 and RE_REVIEW_INCOMPLETE not in log.read_text()
    _booked_once(model, out, 0)


@pytest.mark.parametrize("stop", [signal.SIGKILL, signal.SIGINT])
def test_an_interrupted_follow_up_review_is_repeated_alone(follow_up, stop):
    model, start, target, out = follow_up
    model.hold = True
    _stop_during_a_call(model, *start(*_start_command(target, out)), stop)
    model.hold, asked = False, len(model.prompts)
    text = _ended(start, 0, "Terminated: complete", out, "--no-supervisor-bound")
    assert model.prompts[asked:] == ["handle_1"] and model.follow_ups == 1
    assert RE_REVIEW_INCOMPLETE not in text
    _booked_once(model, out, 1)


@pytest.mark.parametrize("unit_file, workers", [("unit.py", "1"), ("unit.py", "2"), ("unit.c", "1")])
def test_answered_follow_up_reviews_are_not_repeated_after_a_stop(follow_up, monkeypatch, unit_file, workers):
    model, start, target, out = follow_up
    (target / "unit.py").unlink()
    (target / unit_file).write_text(C_HANDLERS if unit_file == "unit.c" else IMPORTS + "".join(HANDLERS))
    monkeypatch.setattr(interrupted, "UNIT", re.compile(rf"## {re.escape(unit_file)}:(handle_\d)"))
    answered = []

    def holds(unit, text):
        if LEAD in text and len(answered) < 2:
            answered.append(unit)
            return False
        return LEAD in text
    model.holds, model.hold = holds, True
    command = _start_command(target, out)
    command[command.index("--max-workers") + 1] = workers
    _stop_during_a_call(model, *start(*command), signal.SIGKILL)
    model.hold, asked = False, len(model.prompts)
    _ended(start, 0, "Terminated: complete", out, "--no-supervisor-bound")
    left, = {"handle_1", "handle_2", "handle_3"} - set(answered)
    assert model.prompts[asked:] == [left] and model.follow_ups == 3


LATE_JOERN = """
import runpy, sys
from concurrent.futures import Future
sys.path.insert(0, {repo!r})
from core.audit import orchestrator as orch
from core.evidence import EvidenceRecord
from packages.joern.models import TaintFlow
real, late = orch._compute_audit_prep, Future()


def prepare(*args, **kwargs):
    return dict(real(*args, **kwargs), joern_future=late, joern_last_activity=[1e12])


def drain(done, evidence_index, *args, **kwargs):
    return dict(evidence_index, **{{"unit.py:handle_1": EvidenceRecord(
        file="unit.py", function="handle_1", line_start={line}, line_end={line} + 5,
        joern_flows=[TaintFlow(source_method="handle_1", source_param="name",
                               sink_call="selected_sink", sink_arg_idx=0)])}})


orch._compute_audit_prep, orch._drain_joern_future = prepare, drain
orch._await_joern_build = lambda future, limit: future
sys.argv = [{command!r}, *sys.argv[1:]]
runpy.run_path({command!r}, run_name="__main__")
"""


def test_an_interrupted_review_with_late_joern_flows_is_repeated_once(follow_up, tmp_path):
    model, start, target, out = follow_up
    line = (target / "unit.py").read_text().splitlines().index("def handle_1(name, limit):") + 1
    script = tmp_path / "late.py"
    script.write_text(LATE_JOERN.format(repo=str(REPO), line=line, command=str(REPO / "libexec" / "raptor-audit")))
    flows = []

    def fields(unit, text):
        flows.append("selected_sink" in text)
        return {} if unit == "handle_0" else {"status": "clean", "body": "The path is fixed.", "hypothesis": ""}
    model.fields, model.holds, model.hold = fields, lambda unit, text: "selected_sink" in text, True
    _stop_during_a_call(model, *start(*_start_command(target, out), script=script), signal.SIGKILL)
    assert not any(flows)
    model.hold, asked = False, len(model.prompts)
    child, log = start("resume", out, "--no-supervisor-bound", script=script)
    assert _exit_code(child, log) == 0, log.read_text()[-4000:]
    assert model.prompts[asked:].count("handle_1") == 1 and flows[-1] and sum(flows) == 1


def test_the_closing_summary_names_a_failed_follow_up_review(follow_up):
    model, start, target, out = follow_up
    model.refuses = lambda unit, text: LEAD in text
    child, log = start(*_start_command(target, out))
    assert _exit_code(child, log) == 0 and model.follow_ups == 0
    closing = log.read_text().split("Audit complete in", 1)[1]
    assert f"Processing incomplete: {RE_REVIEW_INCOMPLETE}" in closing


def _row(event, time, **more):
    return {"action": "follow_up_review", "event": event, "kind": "live_sinks",
            "unit": ["unit.py", "handle_1", 14], "ts": time, **more}


@pytest.mark.parametrize("rows, verdict, still_open", [
    ([_row("started", "2026-01-02")], "2026-01-01", True),
    ([_row("started", "2026-01-02")], "2026-01-03", False),
    ([_row("started", "2026-01-02"), _row("settled", None)], "2026-01-01", False),
    ([_row("started", "2026-01-02"), _row("settled", None), _row("started", "2026-01-04")], "2026-01-01", True),
], ids=["stopped", "verdict-written", "answer-turned-down", "second-one-stopped"])
def test_only_a_follow_up_review_without_an_end_is_open(monkeypatch, tmp_path, rows, verdict, still_open):
    entry = SimpleNamespace(file="unit.py", function="handle_1", line_start=14, ts=verdict)
    monkeypatch.setattr("core.audit.record.load_verified_audit_log", lambda out: rows)
    monkeypatch.setattr("core.audit.review_failures.function_reviews", lambda out: [entry])
    assert list(open_follow_ups(tmp_path)) == ([("unit.py", "handle_1", 14)] if still_open else [])


@pytest.mark.parametrize("change, current", [
    ({}, True), ({"ts": "2026-01-01"}, False), ({"function": "g"}, False), ({"text": "changed\n"}, False),
    ({"references": {"version": 1}}, False)],
    ids=["follow-up", "older-verdict", "other-function", "changed-source", "unknown-references"])
def test_only_a_follow_up_verdict_may_have_unknown_inputs(tmp_path, change, current):
    (tmp_path / "a.py").write_text("text\n")
    digest = sha256(b"text\n").hexdigest()
    claims = {"source_inputs": context_inputs_from_sources([("target", "a.py", digest)], complete=False)}
    if "references" in change:
        claims["reference_inputs"] = change["references"]
    entry = ReviewJournalEntry(
        run_id="out", verdict="clean", file="a.py", function=change.get("function", "f"), line_start=1, ts=change.get("ts", "2026-01-03"),
        source_hash=make_context_source_anchor(digest, "0" * 12, None, context_version=3 if len(claims) > 1 else 2),
        review_claims=claims)
    (tmp_path / "a.py").write_text(change.get("text", "text\n"))
    assert _review_context_current(entry, tmp_path, follow_ups={("a.py", "f", 1): "2026-01-02"}) is current
    assert not _review_context_current(entry, tmp_path)


@pytest.mark.parametrize("status, events", [("clean", ["started", "settled"]), ("error", ["started"])])
@pytest.mark.parametrize("owner", [LiveSinkContinuations, LateJoernContinuations])
def test_an_answer_with_an_error_stays_open(monkeypatch, tmp_path, owner, status, events):
    from core.audit import orchestrator  # Its import checks the functions replaced below.
    rows = []
    monkeypatch.setattr("core.audit.record.append_audit_log", lambda out, row: rows.append(row["event"]))
    monkeypatch.setattr(orchestrator, "_knowledge_continuation_review",
                        lambda *args: SimpleNamespace(status=status))
    ctx = {"file": "unit.py", "function": "f", "live_sinks": ["s"], "mechanical_evidence": "flow"}
    config = SimpleNamespace(out_dir=tmp_path, review_passes=1, models=None, multi_model=False)
    passes = owner(MagicMock(), None, lambda: True)
    passes.dispatch(0, ctx, config)
    passes.fail(0, "assessment_failed")
    assert rows == events


def test_the_saved_context_is_only_used_for_the_same_source(monkeypatch, tmp_path):
    rows = []
    monkeypatch.setattr("core.audit.record.append_audit_log", lambda out, row: rows.append(row))
    ctx = {"file": "unit.py", "function": "f", "line_start": 1, "source": "a", "mechanical_evidence": "flow"}
    note_started(tmp_path, "late_joern", ctx)
    gap = {"file": "unit.py", "name": "f", "line_start": 1}
    attach_open_follow_ups([gap], {("unit.py", "f", 1): rows})
    same, changed = {"source": "a"}, {"source": "b"}
    restore_context(gap, same)
    restore_context(gap, changed)
    assert same["mechanical_evidence"] == "flow" and "mechanical_evidence" not in changed
    assert already_repeated(gap, "late_joern", "flow") and not already_repeated(gap, "late_joern", "other")


@pytest.mark.usefixtures("_owned_audit_key_metadata")
def test_a_function_of_the_same_name_stays_done(tmp_path):
    target, out = tmp_path / "src", tmp_path / "out"
    target.mkdir()
    out.mkdir()
    unit = target / "a.py"
    unit.write_text("class A:\n    def run(self):\n        return self.n\n\n"
                    "class B:\n    def run(self):\n        return self.m\n")
    items = [{"name": "run", "kind": "function", "line_start": line, "line_end": line + 1} for line in (2, 6)]
    for item in items:
        line = item["line_start"]
        append_entry(out, ReviewJournalEntry(
            ts=now_iso(), run_id="out", file="a.py", function="run", verdict="clean", clean_basis="verdict",
            source_hash=hash_span(unit, line, line + 1), line_start=line, line_end=line + 1, body="Looks fine.",
            model="m", producer="audit", strategies=sorted(strategies_from_item(item, "a.py"))))
    checklist = {"target_path": str(target), "files": [{"path": "a.py", "language": "python", "items": items}]}

    def due():
        gaps = compute_gaps(checklist, [], out_dir=out, reuse_sink={}, own_run_reuse=True, current_model="m",
                            reopen_units=set(open_follow_ups(out)))
        return [gap["line_start"] for gap in gaps]
    assert due() == []
    note_started(out, "live_sinks", {"file": "a.py", "function": "run", "line_start": 2, "live_sinks": ["s"]})
    assert due() == [2]
