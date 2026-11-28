"""Project report captures fuzzing campaign headlines.

Regression: ``/fuzz`` recorded its summary in ``fuzzing_report.json``
but no project surface read it — the project report silently omitted
every fuzzing campaign, so an operator reading it concluded fuzzing
found nothing. Pinned here: bounded read-only capture, malformed-report
tolerance, zero-crash stubs listed (presence IS the signal), and the
report assembly wiring.
"""

from __future__ import annotations

import inspect
import json
from pathlib import Path

from core.project.fuzz_reports import (
    _MAX_FUZZ_ROWS,
    capture_fuzz_outcomes,
    fuzz_blocks,
)


def _write_report(run: Path, **overrides) -> None:
    run.mkdir(parents=True, exist_ok=True)
    report = {
        "binary": "/build/target_app",
        "duration": 600,
        "total_crashes": 3,
        "analysed": 3,
        "exploitable": 1,
        "exploits_generated": 0,
    }
    report.update(overrides)
    (run / "fuzzing_report.json").write_text(
        json.dumps(report), encoding="utf-8")


def test_captures_recorded_campaigns(tmp_path: Path) -> None:
    fuzz_run = tmp_path / "fuzz-20260504-100000"
    _write_report(fuzz_run)
    other_run = tmp_path / "scan-20260504-100000"
    other_run.mkdir()

    rows, notes = capture_fuzz_outcomes([fuzz_run, other_run])
    assert notes == []
    assert [r["run"] for r in rows] == ["fuzz-20260504-100000"]
    row = rows[0]
    assert row["binary"] == "target_app"
    assert row["total_crashes"] == 3
    assert row["exploitable"] == 1
    assert row["duration_s"] == 600


def test_zero_crash_stub_is_listed(tmp_path: Path) -> None:
    """The 0-crash stub is the canonical 'campaign ran, found nothing'
    signal — it must appear, not vanish."""
    run = tmp_path / "fuzz-1"
    _write_report(run, total_crashes=0, analysed=0, exploitable=0,
                  status="no_crashes")
    rows, _ = capture_fuzz_outcomes([run])
    assert rows[0]["total_crashes"] == 0


def test_malformed_reports_noted_not_fatal(tmp_path: Path) -> None:
    broken = tmp_path / "fuzz-broken"
    broken.mkdir()
    (broken / "fuzzing_report.json").write_text("{not json",
                                                encoding="utf-8")
    bad_counts = tmp_path / "fuzz-bad"
    _write_report(bad_counts, total_crashes="many")
    good = tmp_path / "fuzz-good"
    _write_report(good)

    rows, notes = capture_fuzz_outcomes([broken, bad_counts, good])
    assert [r["run"] for r in rows] == ["fuzz-good"]
    assert len(notes) == 2


def test_row_bound_holds(tmp_path: Path) -> None:
    runs = []
    for i in range(_MAX_FUZZ_ROWS + 2):
        run = tmp_path / f"fuzz-{i}"
        _write_report(run)
        runs.append(run)
    rows, notes = capture_fuzz_outcomes(runs)
    assert len(rows) == _MAX_FUZZ_ROWS
    assert any("limited" in n for n in notes)


def test_blocks_render_only_with_rows(tmp_path: Path) -> None:
    assert fuzz_blocks([]) == []
    run = tmp_path / "fuzz-1"
    _write_report(run)
    rows, _ = capture_fuzz_outcomes([run])
    blocks = fuzz_blocks(rows)
    titles = [b.title for b in blocks]
    assert "Fuzzing campaign outcomes" in titles


def test_project_report_wires_the_capture() -> None:
    """The report assembly consumes the capture between the SBOM
    capture and publication (same frozen-view stage)."""
    import core.project.report as report_mod
    src = inspect.getsource(report_mod)
    assert "capture_fuzz_outcomes" in src
    assert "raptor.fuzz_outcomes" in src
    assert src.index("capture_sbom_reports") < src.index(
        "capture_fuzz_outcomes")
    assert src.index("sbom_blocks(sbom_reports)") < src.index(
        "fuzz_blocks(fuzz_outcomes)")
