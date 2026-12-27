"""Best-effort timing input for an already selected multi-batch test matrix.

Prefer recent successful main push shards: they match the PR fast-tier
environment and do not become stale whenever one shuffled seed fails.
Fall back to the existing successful shuffled-nightly artifacts. Timing
availability can change placement, never which test files are selected.
"""

from __future__ import annotations

from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess
import xml.etree.ElementTree as ET

from junit_durations import collect_run, mean_across_runs
from test_scope import batch_matrix


def selected_files(matrix_path: Path) -> list[Path]:
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    if not isinstance(matrix, list) or len(matrix) < 2:
        return []
    if any(not isinstance(row, dict) or not isinstance(row.get("files"), str)
           or not row["files"].strip() for row in matrix):
        return []
    return [Path(name) for row in matrix for name in row["files"].split()]


def _gh(*args: str, timeout: int = 15) -> str:
    return subprocess.run(
        ["gh", *args], check=True, capture_output=True, text=True,
        timeout=timeout,
    ).stdout


def download_timings(repo: str, directory: Path, files: list[Path]) -> dict[str, float]:
    """Use the first available report set that covers selected files."""
    sources = (
        ("tests.yml", "&event=push&per_page=3", "pytest-fast-*"),
        ("nightly_shuffled.yml", "&per_page=1", "nightly-shuffled-fast-iter-*"),
    )
    wanted = {str(path) for path in files}
    for workflow, query, pattern in sources:
        try:
            listing = json.loads(_gh(
                "api", "--method", "GET",
                f"repos/{repo}/actions/workflows/{workflow}/runs"
                f"?branch=main&status=success{query}",
            ))
            if not isinstance(listing, dict):
                continue
            runs = listing.get("workflow_runs", [])
            if not isinstance(runs, list):
                continue
        except (OSError, ValueError, subprocess.SubprocessError):
            continue
        for run in runs[:3 if workflow == "tests.yml" else 1]:
            if not isinstance(run, dict) or type(run.get("id")) is not int:
                continue
            run_id = run["id"]
            if run_id <= 0:
                continue
            target = directory / f"{workflow}-{run_id}"
            try:
                target.mkdir(parents=True, exist_ok=True)
                _gh("run", "download", str(run_id), "--repo", repo,
                    "--pattern", pattern, "--dir", str(target), timeout=30)
                reports = sorted(target.rglob("*.xml"))
                timings = mean_across_runs([
                    collect_run(report, Path.cwd(), include_nodeids=False)[0]
                    for report in reports
                ])
                if wanted.intersection(timings):
                    print(f"Test timings: {workflow} run {run_id}; "
                          f"{len(wanted.intersection(timings))}/{len(wanted)} selected files")
                    return timings
            except (OSError, ValueError, ET.ParseError, subprocess.SubprocessError):
                continue
    return {}


def main() -> int:
    try:
        files = selected_files(Path(os.environ.get("SELECTED_MATRIX_FILE", "")))
    except (OSError, ValueError):
        return 0
    if not files:
        return 0
    repo = os.environ.get("REPO", "")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        return 0
    directory = Path(os.environ["RUNNER_TEMP"])
    timings = download_timings(repo, directory / "test-timings", files)
    if not timings:
        print("Test timings unavailable; retaining the original scope matrix")
        return 0
    path = directory / "test_durations.json"
    path.write_text(json.dumps(timings, sort_keys=True) + "\n", encoding="utf-8")
    balanced = batch_matrix(files, durations=timings)
    placed = [Path(name) for row in balanced for name in row["files"].split()]
    if Counter(placed) != Counter(files):
        raise ValueError("timing placement changed the selected test-file inventory")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write("python_matrix=" + json.dumps(balanced) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
