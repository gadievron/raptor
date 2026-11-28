"""The /crash-analysis outcome shim feeds the verified-outcomes view.

Regression: /crash-analysis was a silo — the CLI docstring claimed its
confirmations were surfaced, but no producer existed. The shim derives
the verdict from on-disk artifacts (confirmed hypothesis + rr
recording), stamps the record, and the run-local trail reader
(source 3 of ``collect_outcomes``) must pick it up as authentic.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from core.labeled_attempts.view import (
    VERIFIED_OUTCOMES_FILENAME,
    Oracle,
    OutcomeStatus,
    collect_outcomes,
)

_SHIM = (Path(__file__).resolve().parents[2]
         / "libexec" / "raptor-crash-analysis-outcome")


@pytest.fixture
def shim(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """Load the libexec shim as a module with hermetic state."""
    monkeypatch.setenv("_RAPTOR_TRUSTED", "1")
    # Per-purpose MAC key location — keep mint/verify inside tmp_path.
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    monkeypatch.setattr(sys, "path", list(sys.path))
    spec = importlib.util.spec_from_loader(
        "raptor_crash_analysis_outcome_under_test",
        importlib.machinery.SourceFileLoader(
            "raptor_crash_analysis_outcome_under_test", str(_SHIM)),
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _make_run(run_dir: Path, *, confirmed: bool = True,
              rr: bool = True, source_url: str | None =
              "https://tracker.example/ticket/42") -> Path:
    run_dir.mkdir(parents=True, exist_ok=True)
    report: dict[str, object] = {
        "title": "heap-buffer-overflow in demux",
        "reproduction_steps": ["./app crash.bin"],
        "attachments": [],
        "affected_versions": ["1.2.3"],
        "cwe_id": "CWE-122",
    }
    if source_url is not None:
        report["source_url"] = source_url
    (run_dir / "bug-report.json").write_text(
        json.dumps(report), encoding="utf-8")
    if confirmed:
        (run_dir / "root-cause-hypothesis-01-confirmed.md").write_text(
            "confirmed", encoding="utf-8")
    if rr:
        trace = run_dir / "rr-trace"
        trace.mkdir()
        (trace / "mmap_hardlink_0").write_bytes(b"\x00")
    return run_dir


def test_confirmed_with_rr_is_verified_and_consumed(
        shim, tmp_path: Path) -> None:
    run = _make_run(tmp_path / "crash-analysis-1")
    assert shim.main([str(run)]) == 0

    outcomes = [o for o in collect_outcomes(run)
                if o.produced_by == "crash-analysis"]
    assert len(outcomes) == 1
    vo = outcomes[0]
    # Authentic stamp: status survives the reader's demote gate.
    assert vo.status is OutcomeStatus.VERIFIED
    assert vo.oracle is Oracle.RUNTIME
    assert vo.reproducible is True
    assert vo.finding_id == "https://tracker.example/ticket/42"
    assert vo.cwe_id == "CWE-122"
    assert vo.evidence["rr_trace"] is True
    assert vo.evidence["confirmed_hypothesis"] == (
        "root-cause-hypothesis-01-confirmed.md")


def test_no_rr_recording_stays_inconclusive(shim, tmp_path: Path) -> None:
    run = _make_run(tmp_path / "crash-analysis-1", rr=False)
    assert shim.main([str(run)]) == 0

    outcomes = [o for o in collect_outcomes(run)
                if o.produced_by == "crash-analysis"]
    assert len(outcomes) == 1
    assert outcomes[0].status is OutcomeStatus.INCONCLUSIVE
    assert outcomes[0].reproducible is False


def test_no_confirmed_hypothesis_records_nothing(
        shim, tmp_path: Path) -> None:
    run = _make_run(tmp_path / "crash-analysis-1", confirmed=False)
    assert shim.main([str(run)]) == 1
    assert not (run / VERIFIED_OUTCOMES_FILENAME).exists()


def test_missing_source_url_records_nothing(shim, tmp_path: Path) -> None:
    run = _make_run(tmp_path / "crash-analysis-1", source_url=None)
    assert shim.main([str(run)]) == 1
    assert not (run / VERIFIED_OUTCOMES_FILENAME).exists()


def test_rerun_is_idempotent(shim, tmp_path: Path) -> None:
    run = _make_run(tmp_path / "crash-analysis-1")
    assert shim.main([str(run)]) == 0
    assert shim.main([str(run)]) == 0
    lines = (run / VERIFIED_OUTCOMES_FILENAME).read_text(
        encoding="utf-8").splitlines()
    assert len(lines) == 1
