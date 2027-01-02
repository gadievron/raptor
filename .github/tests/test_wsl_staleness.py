"""The WSL detected-skip jobs must alarm on persistent unavailability.

A green "detected skip" is correct for a transient runner-image problem;
a permanent regression must become a red run once the consecutive
unavailable streak passes the threshold. These tests pin the streak
classifier, the end-to-end gh-backed walk, and the workflow wiring.
"""
from pathlib import Path
import importlib
import re
import sys

import pytest
import yaml

from core.testing.module_registry import fresh_module_tree

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".github/scripts/check_wsl_staleness.py"

with fresh_module_tree("check_wsl_staleness"):
    _original_sys_path = sys.path
    try:
        sys.path = [str(SCRIPT.parent), *_original_sys_path]
        mod = importlib.import_module("check_wsl_staleness")
        if not isinstance(mod.__file__, str) or Path(mod.__file__).resolve() != SCRIPT:
            raise ImportError("WSL staleness helper resolved outside script directory")
        if (mod.__spec__ is None or not isinstance(mod.__spec__.origin, str)
                or Path(mod.__spec__.origin).resolve() != SCRIPT):
            raise ImportError("WSL staleness helper has an unexpected source origin")
    finally:
        sys.path = _original_sys_path


# ── Classifier units ─────────────────────────────────────────────────────

def test_marker_success_and_failure_both_count_as_unavailable():
    # failure must count: once the alarm fires, later nights would
    # otherwise reset the streak and the alarm would flap off.
    assert mod.marker_ran([{"name": "m", "conclusion": "success"}], "m") is True
    assert mod.marker_ran([{"name": "m", "conclusion": "failure"}], "m") is True


def test_marker_skipped_or_absent_breaks_the_streak():
    assert mod.marker_ran([{"name": "m", "conclusion": "skipped"}], "m") is False
    assert mod.marker_ran([{"name": "other", "conclusion": "success"}], "m") is False
    assert mod.marker_ran([], "m") is False


def test_marker_indeterminate_is_not_a_hit():
    assert mod.marker_ran([{"name": "m", "conclusion": "cancelled"}], "m") is None


def test_streak_counts_leading_trues_only():
    assert mod.unavailable_streak([]) == 0
    assert mod.unavailable_streak([True, True, False, True]) == 2
    assert mod.unavailable_streak([False, True]) == 0
    # None (indeterminate) breaks the streak rather than extending it.
    assert mod.unavailable_streak([True, None, True]) == 1


# ── End-to-end against a stub gh ────────────────────────────────────────















def test_threshold_default_documented_both_directions():
    text = SCRIPT.read_text()
    assert mod.DEFAULT_THRESHOLD == 7
    assert "Not lower" in text and "Not higher" in text


# ── Workflow wiring ──────────────────────────────────────────────────────

def _workflow_jobs() -> dict[str, str]:
    text = (ROOT / ".github/workflows/wsl.yml").read_text()
    body = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"^  (\S+):\n", body, flags=re.MULTILINE)
    return {parts[i]: parts[i + 1] for i in range(1, len(parts) - 1, 2)}


@pytest.mark.parametrize("job_id", ["report-unavailable", "wsl1-report-unavailable"])
def test_detected_skip_jobs_run_the_staleness_check(job_id):
    workflow = ROOT / ".github/workflows/wsl.yml"
    job = yaml.safe_load(workflow.read_text())["jobs"][job_id]
    # The history reader matches the displayed job name exactly.
    assert job.get("name", job_id) == job_id
    assert job["permissions"]["actions"] == "read"

    command = [
        "python3", ".github/scripts/check_wsl_staleness.py",
        "--marker-job", job_id,
    ]
    matches = []
    for step in job["steps"]:
        run = step.get("run", "").replace("\\\n", "").strip()
        if "\n" not in run and run.split() == command:
            matches.append(step)
    assert len(matches) == 1
    assert matches[0]["env"]["GH_TOKEN"] == "${{ github.token }}"


def test_wsl1_capture_exports_its_setup_outcome():
    jobs = _workflow_jobs()
    assert "setup_outcome: ${{ steps.setup.outcome }}" in jobs["wsl1-capture"]
    marker_body = jobs["wsl1-report-unavailable"]
    assert "needs: wsl1-capture" in marker_body
    assert "needs.wsl1-capture.outputs.setup_outcome != 'success'" in marker_body


@pytest.mark.parametrize("job_id", ["probe", "verify-live", "wsl-tests", "sandbox-live"])
def test_wsl2_jobs_use_the_preinstalled_wsl2_runner(job_id):
    body = _workflow_jobs()[job_id]
    assert "runs-on: windows-2025" in body
    assert "wsl-version: 2" in body


def test_wsl1_capture_uses_modern_host_without_changing_distro_version():
    body = _workflow_jobs()["wsl1-capture"]
    assert "runs-on: windows-2025" in body
    assert "wsl-version: 1" in body
