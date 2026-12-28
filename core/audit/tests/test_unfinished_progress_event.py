"""A resume finishes one signed event without its central row, and nothing else."""
import json
import time

import pytest

from core.audit import knowledge_resume_journal as journal
from core.audit.knowledge_resume_event_storage import Cursor, _version, append_authenticated_data_event
from core.audit.record import append_audit_log
from core.audit.run_lock import acquire_run_lock
from core.coverage import journal_mac
from core.json.utils import save_json
from core.run.report_identity import fresh_identity

NAMESPACE = "0123456789abcdef" * 2


class Run:
    def __init__(self, out):
        self.out, self.identity = out, fresh_identity()
        save_json(out / ".raptor-run.json", {
            "command": "audit", "status": "running", "reporting_identity": self.identity})
        self.name = f".knowledge-resume-{self.identity['attempt_id']}.delta.000001.jsonl"
        self.events, self.log, self.cursor = out / self.name, out / ".audit-log.jsonl", Cursor(0, None, None)
        append_audit_log(out, {"action": "earlier"})  # A run always has rows before the first event.

    def add(self, central=True, configuration="a" * 64):
        """One segment start through the real writers."""
        segment, before = self.cursor.sequence + 1, self.cursor
        identity, until = {**self.identity, "segment": segment}, time.monotonic() + 60
        body = {"segment": segment, "namespace": NAMESPACE, "configuration": configuration, "accounting_sequence": 0}
        self.cursor = append_authenticated_data_event(
            self.out, self.name, cursor=before, identity=identity, namespace=NAMESPACE,
            kind="segment_started", body=body, deadline_monotonic=until)
        if central:
            journal._commit_frontier(self.out, identity, before, self.cursor, NAMESPACE, until)

    def replay(self):
        return journal.replay(self.out, {**self.identity, "segment": 9}, deadline_monotonic=time.monotonic() + 60)


@pytest.fixture
def run(tmp_path):
    lock = acquire_run_lock(tmp_path, "resume")
    try:
        yield Run(tmp_path)
    finally:
        lock.release()


def _change(path, number, change):
    lines = path.read_text().splitlines(keepends=True)
    lines[number] = change(json.loads(lines[number]))
    path.write_text("".join(lines))


@pytest.mark.parametrize("complete", [0, 1, 2])
def test_the_last_event_gets_its_central_row(run, complete):
    for _ in range(complete):
        run.add()
    run.add(central=False)
    events = run.events.read_bytes()
    earlier = run.log.read_bytes()
    assert run.replay().sequence == complete + 1
    assert run.events.read_bytes() == events and run.log.read_bytes().startswith(earlier)
    rows = [json.loads(line) for line in run.log.read_text().splitlines()]
    assert len(rows) == complete + 2 and rows[-1]["tip"] == [run.cursor.sequence, run.cursor.digest]
    after = run.log.read_bytes()
    assert run.replay().sequence == complete + 1 and run.log.read_bytes() == after  # Only once.
    run.add()  # The writers go on from there.
    assert run.replay().sequence == complete + 2


@pytest.mark.parametrize("attack", [
    "two events ahead", "changed event", "unsigned event", "event of another run", "half an event", "another signed history",
    "event removed", "central row removed", "all central rows removed", "changed central row"])
def test_every_other_difference_is_refused(run, attack):
    run.add()
    run.add()
    if attack not in ("event removed", "central row removed", "all central rows removed", "changed central row"):
        run.add(central=False)
    if attack == "two events ahead":
        run.add(central=False)
    elif attack == "changed event":
        _change(run.events, -1, lambda row: json.dumps({**row, "body": {**row["body"], "configuration": "b" * 64}}) + "\n")
    elif attack == "unsigned event":
        _change(run.events, -1, lambda row: json.dumps({**row, journal_mac.TOKEN_KEY: None}) + "\n")
    elif attack == "event of another run":
        def foreign(row):
            row = {**row, "run_binding": "/somewhere/else"}
            row.pop(journal_mac.TOKEN_KEY)
            row[journal_mac.TOKEN_KEY] = journal_mac.mint_audit_log_row(row, "/somewhere/else")
            return json.dumps(row) + "\n"
        _change(run.events, -1, foreign)
    elif attack == "half an event":
        run.events.write_bytes(run.events.read_bytes()[:-20])
    elif attack == "another signed history":  # The central row names an event that is gone.
        run.events.write_bytes(b"")
        run.cursor = Cursor(0, None, _version(run.events.stat()))
        for _ in range(3):
            run.add(central=False, configuration="b" * 64)
    elif attack == "event removed":
        _change(run.events, -1, lambda _row: "")
    elif attack == "central row removed":
        _change(run.log, 1, lambda _row: "")
    elif attack == "all central rows removed":
        run.log.write_text(run.log.read_text().splitlines(keepends=True)[0])
    else:
        _change(run.log, -1, lambda row: json.dumps({**row, "tip": [2, "b" * 64]}) + "\n")
    before = run.log.read_bytes(), run.events.read_bytes()
    with pytest.raises(ValueError, match="^resume_"):
        run.replay()
    assert (run.log.read_bytes(), run.events.read_bytes()) == before
