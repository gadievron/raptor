"""Best-effort timing input for an already selected multi-batch test matrix.

Prefer recent successful main push shards: they match the PR fast-tier
environment and do not become stale whenever one shuffled seed fails.
Fall back to the existing successful shuffled-nightly artifacts. Timing
availability can change placement, never which test files are selected.
"""

from __future__ import annotations

from collections import Counter, defaultdict
import json
import math
import os
from pathlib import Path
import re
import subprocess
import time
import xml.etree.ElementTree as ET

from junit_durations import collect_run, mean_across_runs
from test_scope import batch_matrix, pytest_file_argument


def selected_files(matrix_path: Path) -> list[Path]:
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
    if not isinstance(matrix, list) or len(matrix) < 2:
        return []
    if any(not isinstance(row, dict) or not isinstance(row.get("files"), str)
           or not row["files"].strip() for row in matrix):
        return []
    return [Path(name) for row in matrix for name in row["files"].split()]


def _gh(*args: str, timeout: float = 15) -> str:
    return subprocess.run(
        ["gh", *args], check=True, capture_output=True, text=True,
        timeout=timeout,
    ).stdout


# These uploads accompany the fast shards. Keep other tiers out of the model.
ISOLATED = ("pytest-*-fresh-*", "pytest-pristine-entry-*", "pytest-findings-entry-*",
            "pytest-owned-audit-integration-*", "pytest-native-route-controls-*")


class Timings(dict[str, float]):
    """Raw fallback weights, parallel wall weights and isolated sessions."""

    def __init__(self) -> None:
        super().__init__()
        self.parallel: dict[str, float] = {}
        self.groups: dict[tuple[str, ...], float] = {}


def _wall(report: Path) -> float | None:
    # pytest records session elapsed time, including when xdist runs the tests.
    for _, element in ET.iterparse(report, events=("start",)):
        if element.tag == "testsuite":
            try:
                seconds = float(element.get("time", ""))
            except ValueError:
                return None
            return seconds if math.isfinite(seconds) and seconds > 0 else None
    return None


def _read_run(target: Path, wanted: set[str], main: bool) -> Timings:
    bulk = []
    parallel = []
    incomplete = False
    # Sum sequential fresh processes, but average repeated observations of
    # the same group (e.g. the pristine cohort in two different batches).
    isolated: dict[tuple[str, ...], dict[Path, float]] = defaultdict(dict)
    for report in sorted(target.rglob("*.xml")):
        control = main and any(report.parent.match(pattern) for pattern in ISOLATED)
        try:
            costs, _, dropped = collect_run(report, Path.cwd(), include_nodeids=False)
            wall = _wall(report) if main else None
        except (OSError, ValueError, ET.ParseError):
            incomplete = True
            continue
        if control:
            triggers = tuple(sorted(wanted.intersection(costs)))
            if dropped or (triggers and not wall):
                incomplete = True
            elif triggers and wall:
                samples = isolated[triggers]
                samples[report.parent] = samples.get(report.parent, 0.0) + wall
            continue
        bulk.append(costs)
        total = sum(costs.values())
        if wall and total > 0 and math.isfinite(total) and not dropped:
            parallel.append({name: seconds / total * wall for name, seconds in costs.items()})

    result = Timings()
    result.update(mean_across_runs(bulk))
    if incomplete:
        return result
    result.parallel.update(mean_across_runs(parallel))
    for group, samples in isolated.items():
        result.groups[group] = sum(samples.values()) / len(samples)
    return result


def _place(files: list[Path], timings: dict[str, float]) -> list[dict]:
    if not isinstance(timings, Timings) or not timings.parallel:
        return batch_matrix(files, durations=timings)
    # Never mix summed worker seconds with wall seconds. Fully deselected
    # files may only be present in their isolated session.
    weights = {}
    isolated = {name for group in timings.groups for name in group}
    for path in files:
        name = str(path)
        if name in timings.parallel:
            weights[name] = timings.parallel[name]
        elif name not in timings and name in isolated:
            weights[name] = 0.0
        else:
            return batch_matrix(files, durations=timings)
    if not timings.groups:
        return batch_matrix(files, durations=weights)

    # A shared invocation runs in every batch containing a trigger. Place
    # its files together and charge that invocation only once. Keep the
    # batch count from the original selection, even after grouping.
    baseline = batch_matrix(files, durations=timings)
    if sum(map(len, timings.groups)) != len(isolated):
        return baseline
    bundles = {name: [name] for name in weights}
    for group, seconds in timings.groups.items():
        leader = group[0]
        if any(name not in weights for name in group):
            return baseline
        weights[leader] += seconds
        for other in group[1:]:
            weights[leader] += weights.pop(other)
            bundles[leader].extend(bundles.pop(other))
    if len(weights) < len(baseline):
        return baseline
    rows = batch_matrix([Path(name) for name in weights], durations=weights,
                        target_per_batch=1, max_batches=len(baseline))
    for row in rows:
        row["files"] = " ".join(
            pytest_file_argument(name)
            for leader in row["files"].split() for name in bundles[str(Path(leader))]
        )
    return rows


def download_timings(repo: str, directory: Path, files: list[Path]) -> dict[str, float]:
    """Fill gaps newest first, leaving time to publish before the 60s timeout."""
    deadline = time.monotonic() + 52
    result = Timings()
    sources = [("tests.yml", "&event=push&per_page=3", "pytest-fast-*")]
    if os.environ.get("FULL_TIMING_EVENT") == "schedule":
        sources.append(("tests.yml", "&event=schedule&per_page=2", "pytest-fast-*"))
    sources.append(("nightly_shuffled.yml", "&per_page=1", "nightly-shuffled-fast-iter-*"))
    wanted = {str(path) for path in files}
    for workflow, query, pattern in sources:
        if (result and workflow != "tests.yml") or time.monotonic() >= deadline:
            break
        try:
            listing = json.loads(_gh(
                "api", "--method", "GET",
                f"repos/{repo}/actions/workflows/{workflow}/runs"
                f"?branch=main&status=success{query}",
                timeout=min(15, max(0.1, deadline - time.monotonic())),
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
                main = workflow == "tests.yml"
                patterns = (pattern, *ISOLATED) if main else (pattern,)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return result
                _gh("run", "download", str(run_id), "--repo", repo,
                    *(arg for item in patterns for arg in ("--pattern", item)),
                    "--dir", str(target), timeout=min(30, remaining))
                current = _read_run(target, wanted, main)
                if not wanted.intersection(current):
                    continue
                for name, seconds in current.items():
                    result.setdefault(name, seconds)
                for name, seconds in current.parallel.items():
                    result.parallel.setdefault(name, seconds)
                for group, seconds in current.groups.items():
                    result.groups.setdefault(group, seconds)
                print(f"Test timings: {workflow} run {run_id}; "
                      f"{len(wanted.intersection(result))}/{len(wanted)} selected files")
                if wanted.issubset(result.parallel) or (not result.parallel and wanted.issubset(result)):
                    return result
            except (OSError, ValueError, ET.ParseError, subprocess.SubprocessError):
                continue
    return result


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
    balanced = _place(files, timings)
    placed = [Path(name) for row in balanced for name in row["files"].split()]
    if Counter(placed) != Counter(files):
        raise ValueError("timing placement changed the selected test-file inventory")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write("python_matrix=" + json.dumps(balanced) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
