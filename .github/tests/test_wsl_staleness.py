"""The WSL detected-skip jobs must alarm on persistent unavailability.

A green "detected skip" is correct for a transient runner-image problem;
a permanent regression must become a red run once the consecutive
unavailable streak passes the threshold. These tests pin the streak
classifier, the end-to-end gh-backed walk, and the workflow wiring.
"""
from pathlib import Path
import importlib
import json
import os
import re
import subprocess
import sys

import pytest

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

def write_stub_gh(tmp_path: Path, runs: list[dict], jobs_by_run: dict[str, list[dict]]) -> dict:
    stub_dir = tmp_path / "stub"
    stub_dir.mkdir()
    (stub_dir / "runs.json").write_text(json.dumps({"workflow_runs": runs}))
    for run_id, jobs in jobs_by_run.items():
        (stub_dir / f"jobs-{run_id}.json").write_text(json.dumps({"jobs": jobs}))
    gh = stub_dir / "gh"
    gh.write_text(
        "#!/bin/sh\nset -eu\ntest \"$1\" = api\ncase \"$2\" in\n"
        "  repos/o/r/actions/workflows/wsl.yml/runs*) cat \"$STUB_DIR/runs.json\" ;;\n"
        "  repos/o/r/actions/runs/*/jobs*)\n"
        "    id=${2#repos/o/r/actions/runs/}; id=${id%%/*}\n"
        "    cat \"$STUB_DIR/jobs-$id.json\" ;;\n"
        "  *) echo \"unexpected path: $2\" >&2; exit 42 ;;\n"
        "esac\n"
    )
    gh.chmod(0o755)
    return dict(
        os.environ,
        PATH=str(stub_dir) + os.pathsep + os.environ["PATH"],
        STUB_DIR=str(stub_dir),
        GITHUB_REPOSITORY="o/r",
        GITHUB_RUN_ID="999",
    )


def run_script(env: dict, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["python3", str(SCRIPT), "--marker-job", "report-unavailable", *args],
        env=env, capture_output=True, text=True,
    )


def marker(conclusion: str) -> list[dict]:
    return [{"name": "report-unavailable", "conclusion": conclusion}]


def test_below_threshold_is_green(tmp_path):
    runs = [{"id": 999}, {"id": 3}, {"id": 2}, {"id": 1}]
    env = write_stub_gh(tmp_path, runs, {
        "3": marker("success"), "2": marker("skipped"), "1": marker("success"),
    })
    result = run_script(env, "--threshold", "3")
    assert result.returncode == 0, result.stderr
    assert "2 consecutive" in result.stdout


def test_streak_at_threshold_alarms(tmp_path):
    runs = [{"id": 999}, {"id": 3}, {"id": 2}, {"id": 1}]
    env = write_stub_gh(tmp_path, runs, {
        "3": marker("success"), "2": marker("failure"), "1": marker("skipped"),
    })
    result = run_script(env, "--threshold", "3")
    assert result.returncode == 1
    assert "::error::" in result.stdout
    assert "3 consecutive" in result.stdout


def test_current_run_alone_meets_threshold_one(tmp_path):
    env = write_stub_gh(tmp_path, [{"id": 999}], {})
    result = run_script(env, "--threshold", "1")
    assert result.returncode == 1


def test_broken_history_lookup_fails_closed(tmp_path):
    stub_dir = tmp_path / "stub"
    stub_dir.mkdir()
    gh = stub_dir / "gh"
    gh.write_text("#!/bin/sh\nexit 7\n")
    gh.chmod(0o755)
    env = dict(os.environ, PATH=str(stub_dir) + os.pathsep + os.environ["PATH"],
               GITHUB_REPOSITORY="o/r", GITHUB_RUN_ID="999")
    result = run_script(env, "--threshold", "3")
    assert result.returncode == 2
    assert "could not inspect run history" in result.stdout


def test_threshold_default_documented_both_directions():
    text = SCRIPT.read_text()
    assert mod.DEFAULT_THRESHOLD == 7
    assert "Not lower" in text and "Not higher" in text


# ── Workflow wiring ──────────────────────────────────────────────────────

def workflow_jobs() -> dict[str, str]:
    text = (ROOT / ".github/workflows/wsl.yml").read_text()
    body = text.split("\njobs:\n", 1)[1]
    parts = re.split(r"^  (\S+):\n", body, flags=re.MULTILINE)
    return {parts[i]: parts[i + 1] for i in range(1, len(parts) - 1, 2)}


@pytest.mark.parametrize("job_id", ["report-unavailable", "wsl1-report-unavailable"])
def test_detected_skip_jobs_run_the_staleness_check(job_id):
    jobs = workflow_jobs()
    body = jobs[job_id]
    assert "check_wsl_staleness.py" in body
    # The marker name the script counts must be this job's own id —
    # a rename that misses one side silently disarms the alarm.
    assert f"--marker-job {job_id}" in body
    # The history walk needs the actions scope the workflow default
    # (contents: read only) does not grant.
    assert "actions: read" in body
    assert "GH_TOKEN: ${{ github.token }}" in body


def test_wsl1_capture_exports_its_setup_outcome():
    jobs = workflow_jobs()
    assert "setup_outcome: ${{ steps.setup.outcome }}" in jobs["wsl1-capture"]
    marker_body = jobs["wsl1-report-unavailable"]
    assert "needs: wsl1-capture" in marker_body
    assert "needs.wsl1-capture.outputs.setup_outcome != 'success'" in marker_body


@pytest.mark.parametrize("job_id", ["probe", "verify-live", "wsl-tests", "sandbox-live"])
def test_wsl2_jobs_use_the_preinstalled_wsl2_runner(job_id):
    body = workflow_jobs()[job_id]
    assert "runs-on: windows-2025" in body
    assert "wsl-version: 2" in body


def test_wsl1_capture_uses_modern_host_without_changing_distro_version():
    body = workflow_jobs()["wsl1-capture"]
    assert "runs-on: windows-2025" in body
    assert "wsl-version: 1" in body
