#!/usr/bin/env python3
"""Alarm when a WSL live leg has been unavailable for too many consecutive runs.

The WSL tiers degrade to a green "detected skip" marker job when the
runner image cannot host the requested WSL version. That is the right
behaviour for a transient image problem, but a PERMANENT regression (an
image rollout that drops WSL support) would otherwise keep the
real-kernel verification tier disabled forever with every run green —
nothing counted the consecutive unavailable nights.

This script runs inside the detected-skip marker job itself. It counts
how many consecutive completed runs of the workflow (newest first, the
current run included — the marker job is executing right now, so this
run is unavailable by construction) also ran the marker job, and fails
once the streak reaches the threshold so the rot becomes a red run that
keeps firing until the leg comes back or an operator intervenes.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections.abc import Iterable

# Consecutive-unavailable-runs alarm threshold. Not lower: runner-image
# regressions are typically healed by the next weekly image rollout, so
# a few consecutive unavailable nights are an expected transient and an
# earlier alarm would red the tier on outages that fix themselves.
# Not higher: every additional night extends the window in which the
# real-kernel verification tier is silently disabled; a week is the
# longest acceptable blind spot (one image-release cadence).
DEFAULT_THRESHOLD = 7

# How many past runs to inspect. Must comfortably exceed any sane
# threshold (lower risks an artificially capped streak that never
# reaches the alarm); kept at one API page (higher is pure waste — the
# streak walk stops at the first available run anyway).
RUNS_TO_INSPECT = 30


def gh_api(path: str) -> object:
    """Fetch a GitHub API path through the gh CLI (ambient auth)."""
    result = subprocess.run(
        ["gh", "api", path], check=True, capture_output=True, text=True
    )
    return json.loads(result.stdout)


def marker_ran(jobs: Iterable[dict], marker_job: str) -> bool | None:
    """Classify one past run by its marker job.

    True  — the marker job ran: the leg was unavailable that run.
            (``failure`` counts too: once the streak reaches the
            threshold the marker job itself goes red, and later nights
            must keep the streak alive, not reset it.)
    False — the marker job was skipped or absent: the leg was available
            (or the run predates the marker), which breaks the streak.
    None  — indeterminate (cancelled/in-progress); treated as a break
            by the caller so partial runs never inflate the alarm.
    """
    for job in jobs:
        if job.get("name") == marker_job:
            conclusion = job.get("conclusion")
            if conclusion in ("success", "failure"):
                return True
            if conclusion == "skipped":
                return False
            return None
    return False


def unavailable_streak(classifications: Iterable[bool | None]) -> int:
    """Length of the leading run of True values."""
    streak = 0
    for ran in classifications:
        if ran is not True:
            break
        streak += 1
    return streak


def classify_past_runs(
    repo: str, workflow: str, marker_job: str, current_run_id: str, limit: int
) -> Iterable[bool | None]:
    """Yield marker classifications for past completed runs, newest first."""
    payload = gh_api(
        f"repos/{repo}/actions/workflows/{workflow}/runs"
        f"?status=completed&per_page={RUNS_TO_INSPECT}"
    )
    assert isinstance(payload, dict)
    yielded = 0
    for run in payload.get("workflow_runs", []):
        if str(run.get("id")) == current_run_id:
            continue
        if yielded >= limit:
            break
        jobs = gh_api(f"repos/{repo}/actions/runs/{run['id']}/jobs?per_page=100")
        assert isinstance(jobs, dict)
        yield marker_ran(jobs.get("jobs", []), marker_job)
        yielded += 1


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--marker-job",
        required=True,
        help="display name of the detected-skip job whose runs are counted",
    )
    parser.add_argument(
        "--workflow", default="wsl.yml", help="workflow file name to inspect"
    )
    parser.add_argument(
        "--repo", default=os.environ.get("GITHUB_REPOSITORY", "")
    )
    parser.add_argument(
        "--current-run-id", default=os.environ.get("GITHUB_RUN_ID", "")
    )
    parser.add_argument("--threshold", type=int, default=DEFAULT_THRESHOLD)
    args = parser.parse_args(argv)
    if not args.repo:
        print("::error::check_wsl_staleness: no repository given", file=sys.stderr)
        return 2

    try:
        past = classify_past_runs(
            args.repo,
            args.workflow,
            args.marker_job,
            args.current_run_id,
            # The current run contributes 1 below; past runs beyond
            # threshold-1 cannot change the verdict.
            limit=max(args.threshold - 1, 0),
        )
        # The current run is executing the marker job right now, so it
        # is unavailable by construction and seeds the streak.
        streak = 1 + unavailable_streak(past)
    except (subprocess.CalledProcessError, json.JSONDecodeError, OSError) as exc:
        # Fail closed: a staleness gate that cannot see history must not
        # report the tier healthy.
        print(f"::error::check_wsl_staleness: could not inspect run history: {exc}")
        return 2

    print(
        f"{args.marker_job}: {streak} consecutive completed run(s) "
        f"without the live leg (alarm threshold: {args.threshold})"
    )
    if streak >= args.threshold:
        print(
            f"::error::{args.marker_job}: the WSL leg has been unavailable "
            f"for {streak} consecutive runs — the runner image likely lost "
            "WSL support permanently; the real-kernel verification tier is "
            "disabled, not merely skipped. Investigate the probe job summary."
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
