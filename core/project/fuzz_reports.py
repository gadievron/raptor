"""Fuzzing headline outcomes for the project report; read-only.

``/fuzz`` records its campaign summary in ``fuzzing_report.json`` (the
zero-crash stub included), but no project surface ever read it — a
project report listed SBOM captures and static findings while silently
omitting every fuzzing campaign, so an operator reading it concluded
fuzzing found nothing. This module is the smallest consumption: one
bounded row per fuzz run from the recorded report, rendered as a table
block beside the SBOM evidence. No verdict inference, no crash-file
scanning — the recorded counts are the claim, attributed to their run.
"""
from __future__ import annotations

from pathlib import Path

from core.json import load_json
from core.reporting.document import Block

#: Bound on rows carried into one project report.
_MAX_FUZZ_ROWS = 64
#: Bound on the displayed binary name (an attacker-chosen file name).
_MAX_BINARY_NAME = 120

_COUNT_KEYS = ("total_crashes", "analysed", "exploitable",
               "exploits_generated")


def _clean_count(value: object) -> int | None:
    """Admit only non-negative ints (bool is an int subclass — out)."""
    if type(value) is int and value >= 0:
        return value
    return None


def capture_fuzz_outcomes(
    run_dirs: "list[Path] | tuple[Path, ...]",
) -> tuple[list[dict], list[str]]:
    """Bounded headline rows from each run's ``fuzzing_report.json``.

    Counts belong to individual campaigns and are never summed across
    runs. Malformed or unreadable reports are skipped with a note —
    the frozen project view must not crash on one broken run.
    """
    rows: list[dict] = []
    notes: list[str] = []
    for run in run_dirs:
        if len(rows) >= _MAX_FUZZ_ROWS:
            notes.append(
                "Project fuzzing view limited to "
                f"{_MAX_FUZZ_ROWS} campaign reports")
            break
        path = Path(run) / "fuzzing_report.json"
        try:
            if not path.is_file():
                continue
            data = load_json(path)
        except Exception:  # noqa: BLE001 — one broken report never breaks the view
            notes.append(f"{Path(run).name}: fuzzing report unreadable")
            continue
        if not isinstance(data, dict):
            notes.append(f"{Path(run).name}: fuzzing report malformed")
            continue
        binary = data.get("binary")
        binary_name = (Path(binary).name[:_MAX_BINARY_NAME]
                       if isinstance(binary, str) and binary else "")
        counts = {key: _clean_count(data.get(key)) for key in _COUNT_KEYS}
        if counts["total_crashes"] is None:
            notes.append(f"{Path(run).name}: fuzzing report malformed")
            continue
        rows.append({
            "run": Path(run).name,
            "binary": binary_name,
            "duration_s": _clean_count(data.get("duration")),
            **counts,
        })
    return rows, notes


def fuzz_blocks(rows: list[dict]) -> list[Block]:
    """Render captured campaign rows; empty input renders nothing."""
    if not rows:
        return []
    return [
        Block("paragraph", title="Fuzzing outcomes scope",
              text="Each row is one campaign's recorded summary "
                   "(fuzzing_report.json). Counts are per campaign and "
                   "are not added across runs; exploitability numbers "
                   "are the campaign's own triage claims — /validate "
                   "verdicts are recorded separately."),
        Block("table", title="Fuzzing campaign outcomes",
              columns=["Run", "Binary", "Duration (s)", "Crashes",
                       "Analysed", "Exploitable", "Exploits generated"],
              rows=[[row["run"], row["binary"], row["duration_s"],
                     row["total_crashes"], row["analysed"],
                     row["exploitable"], row["exploits_generated"]]
                    for row in rows]),
    ]
