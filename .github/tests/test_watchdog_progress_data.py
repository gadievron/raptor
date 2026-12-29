"""Watchdog progress and deadline diagnostics from local event streams."""
from __future__ import annotations

import json
import os

import pytest


@pytest.mark.skipif(os.name != "posix", reason="owned POSIX process groups")
def test_full_node_hash_keeps_shared_prefix_active_identities(tmp_path, _load_watchdog):
    # Component-only ledger vectors; not runtime/source authority evidence.
    import hashlib
    module = _load_watchdog()
    prefix = "same-prefix-" + "x" * 4096
    first, second = prefix + "-one", prefix + "-two"
    rows = [{"event": "configure", "pid": os.getpid(), "session": "own", "monotonic": 0}]
    for node in (first, second):
        rows.append({"event": "start", "pid": os.getpid(), "session": "own", "monotonic": 1,
                     "nodeid": node[:4096], "nodeid_sha256": hashlib.sha256(node.encode()).hexdigest()})
    progress = tmp_path / "vectors.jsonl"
    progress.write_text("".join(json.dumps(row) + "\n" for row in rows))
    summary = module._diagnostics(progress, timed_out=True, interrupted=None, returncode=None,
                                  elapsed=2, controller_pid=os.getpid(), deadline_at=2)
    assert len(summary["active_at_deadline"]) == 2
    assert len({row["nodeid_sha256"] for row in summary["active_at_deadline"]}) == 2


def _summary(tmp_path, module, events):
    rows = [{"event": "configure", "pid": 42, "session": "current", "monotonic": 0}]
    rows.extend({"pid": 42, "session": "current", **event} for event in events)
    progress = tmp_path / "progress.jsonl"
    progress.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
    return module._diagnostics(
        progress, timed_out=True, interrupted=None, returncode=None,
        elapsed=4, controller_pid=42, deadline_at=2,
    )


def test_only_controller_session_can_change_progress(tmp_path, _load_watchdog):
    summary = _summary(tmp_path, _load_watchdog(), [
        {"event": "start", "nodeid": "open", "monotonic": 1},
        {"event": "finish", "nodeid": "open", "monotonic": 2, "pid": 43},
        {"event": "finish", "nodeid": "open", "monotonic": 2, "session": "old"},
        {"event": "report", "nodeid": "stale", "outcome": "failed", "session": "old"},
        {"event": "report", "nodeid": "open", "outcome": "failed"},
        {"event": "sessionfinish", "pid": 43},
    ])
    assert [r["nodeid"] for r in summary["active_nodes"]] == ["open"]
    assert [r["nodeid"] for r in summary["failed_phase_events"]] == ["open"]
    assert summary["finished_node_events"] == 0
    assert summary["session_finished"] is False


def test_late_events_leave_the_deadline_snapshot_intact(tmp_path, _load_watchdog):
    summary = _summary(tmp_path, _load_watchdog(), [
        {"event": "start", "nodeid": "early", "monotonic": 1},
        {"event": "finish", "nodeid": "early", "monotonic": 2},
        {"event": "start", "nodeid": "at-limit", "monotonic": 2},
        {"event": "finish", "nodeid": "at-limit", "monotonic": 3},
        {"event": "start", "nodeid": "later", "monotonic": 3},
    ])
    assert [r["nodeid"] for r in summary["active_at_deadline"]] == ["at-limit"]
    assert [r["nodeid"] for r in summary["active_nodes"]] == ["later"]
    assert summary["finished_node_events"] == 2
