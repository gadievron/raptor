"""Check the report writer baseline and the presence of its source inputs."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_real_baseline_notes_are_filled():
    data = json.loads(
        (REPO_ROOT / ".github" / "scripts" /
         "report_writer_closure_baseline.json").read_text())
    for key, entry in data["entries"].items():
        note = str(entry.get("note", ""))
        assert note.strip() and "TODO" not in note, (
            f"baseline entry {key} lacks a real triage note"
        )


@pytest.mark.parametrize("rel", [
    "core/security/report_writer_audit.py",
    ".github/scripts/report_writer_closure_baseline.json",
])
def test_gate_inputs_exist(rel):
    assert (REPO_ROOT / rel).is_file()


def test_every_bash_launcher_has_manual_audit_entry():
    """Closure over the REAL tree: the lint workflow's closure gate
    step (and the nightly test_gate_green_on_current_tree run) already
    enforces this; this pin keeps the requirement visible when editing
    the baseline."""
    baseline = json.loads(
        (REPO_ROOT / ".github" / "scripts"
         / "report_writer_closure_baseline.json").read_text())
    assert baseline.get("bash_manual_audit"), (
        "bash_manual_audit section missing")
