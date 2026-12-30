"""Execution-confirmed audit findings feed the verified-outcomes view.

Regression: /audit was a silo — dark-verify sanitizer violations,
sandboxed dynamic crashes, differential relation violations, and frida
attributed-execution receipts were visible in the graded export but
never entered the verified-outcomes trail, so the confirmed view
omitted the audit pipeline entirely. The recorder derives one stamped
row per execution-confirmed finding; the run-local trail reader
(source 3 of ``collect_outcomes``) must pick it up as authentic.
"""

from __future__ import annotations

import inspect
from pathlib import Path
from typing import Any

import pytest

from core.audit.outcome_trail import (
    _MAX_TRAIL_ROWS,
    record_confirmed_outcomes,
)
from core.json import append_jsonl, load_jsonl
from core.labeled_attempts.view import (
    VERIFIED_OUTCOMES_FILENAME,
    Oracle,
    OutcomeStatus,
    collect_outcomes,
)


@pytest.fixture(autouse=True)
def _hermetic_stamp_key(monkeypatch: pytest.MonkeyPatch,
                        tmp_path: Path) -> None:
    # Per-purpose MAC key location — keep mint/verify inside tmp_path.
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))


def _finding(fid: str, *, status: str = "finding",
             receipts: list[str] | None = None,
             **overrides: Any) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": fid,
        "file": "src/parser.c",
        "function": "parse_frame",
        "line": 42,
        "status": status,
        "vuln_type": "buffer_overflow",
        "verification_tier": "confirmed",
        "discovery": {
            "confirmed_by": (receipts if receipts is not None
                             else ["dark_verify:sanitizer-violation"]),
        },
    }
    row.update(overrides)
    return row


def test_sandbox_receipt_is_verified_and_consumed(tmp_path: Path) -> None:
    export = {"findings": [_finding("f1")]}
    assert record_confirmed_outcomes(export, tmp_path) == 1

    outcomes = [o for o in collect_outcomes(tmp_path)
                if o.produced_by == "audit"]
    assert len(outcomes) == 1
    vo = outcomes[0]
    # Authentic stamp: status survives the reader's demote gate.
    assert vo.status is OutcomeStatus.VERIFIED
    assert vo.oracle is Oracle.SANDBOX
    assert vo.reproducible is True
    assert vo.finding_id == "f1"
    assert vo.file == "src/parser.c"
    assert vo.evidence["confirming_receipts"] == [
        "dark_verify:sanitizer-violation"]
    assert vo.evidence["vuln_type"] == "buffer_overflow"


def test_frida_receipt_is_runtime_and_not_replayable(
        tmp_path: Path) -> None:
    export = {"findings": [
        _finding("f1", receipts=["frida:token-at-sink"]),
    ]}
    assert record_confirmed_outcomes(export, tmp_path) == 1
    vo = [o for o in collect_outcomes(tmp_path)
          if o.produced_by == "audit"][0]
    assert vo.oracle is Oracle.RUNTIME
    assert vo.reproducible is False
    assert vo.status is OutcomeStatus.VERIFIED


def test_unexecuted_and_validate_receipts_record_nothing(
        tmp_path: Path) -> None:
    """Static-only evidence and /validate-originated verdicts stay off
    the trail — /validate has its own producer (double-count guard)."""
    export = {"findings": [
        _finding("f1", receipts=["semgrep:match"]),
        _finding("f2", receipts=["validate:observed_runtime",
                                 "validate:replayed_crash"]),
        _finding("f3", receipts=[]),
    ]}
    assert record_confirmed_outcomes(export, tmp_path) == 0
    assert not (tmp_path / VERIFIED_OUTCOMES_FILENAME).exists()


def test_only_promoted_findings_qualify(tmp_path: Path) -> None:
    export = {"findings": [
        _finding("f1", status="suspicious"),
        _finding("f2", status="dark"),
        _finding("f3", status="finding"),
    ]}
    assert record_confirmed_outcomes(export, tmp_path) == 1
    rows = load_jsonl(tmp_path / VERIFIED_OUTCOMES_FILENAME)
    assert [r["finding_id"] for r in rows] == ["f3"]


def test_rerun_is_idempotent(tmp_path: Path) -> None:
    export = {"findings": [_finding("f1")]}
    assert record_confirmed_outcomes(export, tmp_path) == 1
    assert record_confirmed_outcomes(export, tmp_path) == 0
    rows = load_jsonl(tmp_path / VERIFIED_OUTCOMES_FILENAME)
    assert len(rows) == 1


def test_a_finding_that_could_not_be_signed_is_added_later(
        tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    export = {"findings": [_finding("f1")]}
    key = tmp_path / "xdg" / "raptor" / "outcome-trail-mac.key"
    key.parent.mkdir(parents=True, mode=0o700)
    key.write_bytes(b"K" * 32)
    key.chmod(0o644)
    assert record_confirmed_outcomes(export, tmp_path) == 0
    assert "were not all added" in caplog.text and "cannot be used" in caplog.text
    # What an earlier version left behind: a row without a signature.
    append_jsonl(tmp_path / VERIFIED_OUTCOMES_FILENAME, {
        "finding_id": "f1", "oracle": "sandbox", "status": "verified", "produced_by": "audit"})
    key.chmod(0o600)
    assert record_confirmed_outcomes(export, tmp_path) == 1
    assert record_confirmed_outcomes(export, tmp_path) == 0
    assert "verified" in [o.status.value for o in collect_outcomes(tmp_path)]


def test_malformed_rows_never_fatal(tmp_path: Path) -> None:
    export = {"findings": [
        "not-a-dict",
        {"status": "finding"},                       # no id
        _finding("", receipts=["dynamic:crash"]),    # empty id
        _finding("ok", receipts=["dynamic:crash"],
                 discovery="not-a-dict"),
        _finding("good"),
    ]}
    assert record_confirmed_outcomes(export, tmp_path) == 1
    rows = load_jsonl(tmp_path / VERIFIED_OUTCOMES_FILENAME)
    assert [r["finding_id"] for r in rows] == ["good"]


def test_row_bound_holds(tmp_path: Path) -> None:
    export = {"findings": [
        _finding(f"f{i}") for i in range(_MAX_TRAIL_ROWS + 5)
    ]}
    assert record_confirmed_outcomes(export, tmp_path) == _MAX_TRAIL_ROWS


def test_findings_export_wires_the_recorder() -> None:
    """write_graded_findings is the one chokepoint every audit export
    passes — the trail append rides it, after the export write."""
    from core.audit import findings_export
    src = inspect.getsource(findings_export.write_graded_findings)
    assert "record_confirmed_outcomes" in src
    assert src.index("save_json(path, export)") < src.index(
        "record_confirmed_outcomes(export, out_dir)")
