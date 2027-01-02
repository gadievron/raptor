"""The record of connections says when it counts earlier runs of a reused folder."""

import json

import pytest

from core.run.metadata import complete_run, fail_run, interrupt_run, resume_run, start_run
from core.sandbox.egress_summary import EGRESS_SUMMARY_FILE, _air_gap, _NONE


def _summary(folder):
    return json.loads((folder / EGRESS_SUMMARY_FILE).read_text())


@pytest.mark.parametrize("end", [complete_run, lambda folder: fail_run(folder, "stopped")], ids=["completed", "failed"])
def test_only_a_run_after_another_says_so(tmp_path, end):
    folder = tmp_path / "out"
    start_run(folder, "scan")
    start_run(folder, "scan")  # A command and its script both start the same run.
    end(folder)
    assert "includes_earlier_runs" not in _summary(folder)
    start_run(folder, "scan")
    start_run(folder, "scan")
    end(folder)
    assert _summary(folder)["includes_earlier_runs"] is True


def test_a_resumed_run_is_the_same_run(tmp_path):
    folder = tmp_path / "out"
    start_run(folder, "audit")
    interrupt_run(folder, "stopped")
    resume_run(folder)
    complete_run(folder)
    assert "includes_earlier_runs" not in _summary(folder)


def test_the_air_gap_statement_says_so():
    summary = {**_NONE, "raptor": {"hosts": [], "refused": 0, "unreadable_records": 0, "not_listed": 0}}
    note = "also counts earlier runs in the same output folder"
    assert note not in _air_gap(summary)["statement"]
    assert note in _air_gap({**summary, "includes_earlier_runs": True})["statement"]
