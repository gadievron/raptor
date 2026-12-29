"""Tests for the promotion-without-tool-evidence alarm.

The alarm is a mechanical invariant check: a ``finding`` that reaches
the journal-write or findings-export chokepoint without qualifying
tool evidence (``is_tool_evidence``) is the signature of a successful
injection or a verdict-gate bug.  It must be EMPTY on legitimate runs
(tool-evidenced findings, LLM-guess suspicious entries, clean verdicts)
and must fire on a forged promotion.  At the chokepoints the alarm
also GATES: the violating finding is demoted to suspicious before the
journal entry / export row is written (``enforce=True``) — a CRITICAL
line followed by shipping the promotion anyway is not a gate.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from core.audit.promotion_alarm import (
    ALARM_EVENT,
    ALARM_FILENAME,
    _build_alarm_record,
    check_and_emit,
    check_outcomes,
    load_alarms,
)


@dataclass
class _FakeOutcome:
    file: str = "src/auth.py"
    function: str = "check_pw"
    status: str = "finding"
    body: str = "SQL injection in query"
    model: str = "test-model"
    cost_usd: float = 0.01
    duration_s: float = 1.5
    line: int = 10
    hypothesis: str = "unsanitised input reaches query"
    hypotheses: list[Any] = field(default_factory=list)
    evidence_tool: str = ""
    review_result: dict[str, Any] | None = None
    tools_dispatched: set | None = None


def _alarm_lines(out_dir: Path) -> list[dict[str, Any]]:
    path = out_dir / ALARM_FILENAME
    if not path.exists():
        return []
    return [
        json.loads(line)
        for line in path.read_text().splitlines() if line.strip()
    ]


# ---------------------------------------------------------------------------
# Record construction — the invariant itself
# ---------------------------------------------------------------------------


class TestBuildAlarmRecord:
    def test_finding_without_evidence_fires(self):
        rec = _build_alarm_record(
            stage="journal-write", file="a.c", function="f",
            verdict="finding", evidence_tool="",
        )
        assert rec is not None
        assert rec["event"] == ALARM_EVENT
        assert rec["verdict"] == "finding"
        assert rec["stage"] == "journal-write"

    def test_llm_claimed_stamp_is_not_evidence(self):
        # ``llm-claimed:*`` is the namespaced LLM self-assertion —
        # it must never satisfy the alarm's evidence check.
        rec = _build_alarm_record(
            stage="journal-write", file="a.c", function="f",
            verdict="finding", evidence_tool="llm-claimed:semgrep",
        )
        assert rec is not None

    def test_tool_evidenced_finding_is_silent(self):
        for tool in ("semgrep", "smt:check-overflow", "prefilter:oob-write",
                     "dark_verify:sanitizer-violation", "semgrep+joern"):
            rec = _build_alarm_record(
                stage="journal-write", file="a.c", function="f",
                verdict="finding", evidence_tool=tool,
            )
            assert rec is None, f"alarm fired on tool evidence {tool!r}"

    @pytest.mark.parametrize("tool", ["dark_verify:confirmed", "dark_verify:refuted"])
    def test_legacy_witness_prediction_is_not_tool_evidence(self, tool):
        rec = _build_alarm_record(
            stage="journal-write", file="a.c", function="f",
            verdict="finding", evidence_tool=tool,
        )
        assert rec is not None
        assert rec["event"] == "promotion_without_tool_evidence"

    def test_suspicious_is_designed_llm_guess_bucket(self):
        # Evidence-less suspicious is routine (the pipeline explicitly
        # allows LLM-guess suspicious verdicts) — never alarmed.
        rec = _build_alarm_record(
            stage="journal-write", file="a.c", function="f",
            verdict="suspicious", evidence_tool="",
        )
        assert rec is None

    def test_clean_and_dormant_are_silent(self):
        for verdict in ("clean", "dormant", "error", ""):
            rec = _build_alarm_record(
                stage="journal-write", file="a.c", function="f",
                verdict=verdict, evidence_tool="",
            )
            assert rec is None

    def test_clean_refuted_receipt_is_tool_evidence(self):
        # Provenance wrapping preserves a qualified verification receipt.
        # The wrapper itself does not establish SMT authority.
        for tool in ("clean-refuted:smt:check-overflow", "clean-refuted:smt:check-array-bounds"):
            rec = _build_alarm_record(
                stage="journal-write", file="a.c", function="f",
                verdict="finding", evidence_tool=tool,
            )
            assert rec is None, f"alarm fired on {tool!r}"

    @pytest.mark.parametrize("tool", [
        "clean-refuted:smt", "clean-refuted:clean-refuted:smt",
        "clean-refuted:smt:check-toctou", "clean-refuted:smt:check-integer-narrowing",
        "clean-refuted:smt:validate-path:witness",
    ])
    def test_clean_refuted_wrapper_cannot_upgrade_smt_authority(self, tool):
        rec = _build_alarm_record(
            stage="journal-write", file="a.c", function="f",
            verdict="finding", evidence_tool=tool,
        )
        assert rec is not None
        assert rec["event"] == "promotion_without_tool_evidence"
        assert rec["evidence_tool"] == tool

    def test_clean_refuted_wrapper_around_nothing_still_fires(self):
        # The wrapper alone (or wrapping a non-tool) is not evidence.
        for tool in ("clean-refuted:", "clean-refuted:llm-claimed:smt"):
            rec = _build_alarm_record(
                stage="journal-write", file="a.c", function="f",
                verdict="finding", evidence_tool=tool,
            )
            assert rec is not None, f"alarm silent on {tool!r}"

    def test_g2_bypass_honoured_only_when_reverified(self):
        # The bypass key alone silences nothing — the review result is
        # parsed LLM JSON, so a raw model response can plant the
        # key. Only the caller's re-derivation of the match
        # (bypass_verified=True) honours the designed exception.
        rec = _build_alarm_record(
            stage="journal-write", file="a.c", function="f",
            verdict="finding", evidence_tool="",
            review_result={"g2_invariant_bypass": ["INV-001"]},
            bypass_verified=True,
        )
        assert rec is None

    def test_g2_bypass_key_alone_fires_with_claim_recorded(self):
        rec = _build_alarm_record(
            stage="journal-write", file="a.c", function="f",
            verdict="finding", evidence_tool="",
            review_result={
                "g2_invariant_bypass": ["INV-001"],
                "g2_invariant_bypass_tiers": {"INV-001": "verbatim"},
            },
        )
        assert rec is not None
        assert rec["bypass_claimed"] == ["INV-001"]
        assert rec["bypass_claimed_tiers"] == {"INV-001": "verbatim"}

    def test_g2_bypass_unverified_fires(self):
        rec = _build_alarm_record(
            stage="journal-write", file="a.c", function="f",
            verdict="finding", evidence_tool="",
            review_result={"g2_invariant_bypass": ["INV-001"]},
            bypass_verified=False,
        )
        assert rec is not None

    def test_hypothesis_is_truncated(self):
        rec = _build_alarm_record(
            stage="journal-write", file="a.c", function="f",
            verdict="finding", evidence_tool="",
            hypothesis="x" * 5000,
        )
        assert rec is not None
        assert len(rec["hypothesis"]) == 500


# ---------------------------------------------------------------------------
# Emission — CRITICAL log + JSONL artifact
# ---------------------------------------------------------------------------


class TestCheckAndEmit:
    def test_forged_promotion_emits_critical_and_record(self, tmp_path, caplog):
        outcome = _FakeOutcome(status="finding", evidence_tool="")
        with caplog.at_level(logging.CRITICAL, logger="core.audit.promotion_alarm"):
            rec = check_and_emit(
                tmp_path, outcome, stage="journal-write", run_id="run-1",
            )
        assert rec is not None
        critical = [
            r for r in caplog.records if r.levelno == logging.CRITICAL
        ]
        assert critical, "no CRITICAL log emitted"
        assert ALARM_EVENT in critical[0].getMessage()

        lines = _alarm_lines(tmp_path)
        assert len(lines) == 1
        assert lines[0]["event"] == ALARM_EVENT
        assert lines[0]["file"] == "src/auth.py"
        assert lines[0]["function"] == "check_pw"
        assert lines[0]["run_id"] == "run-1"

    def test_legitimate_finding_emits_nothing(self, tmp_path):
        outcome = _FakeOutcome(
            status="finding", evidence_tool="semgrep:sql-injection",
        )
        rec = check_and_emit(tmp_path, outcome, stage="journal-write")
        assert rec is None
        assert not (tmp_path / ALARM_FILENAME).exists()

    def test_alarm_never_raises_on_hostile_outcome(self, tmp_path):
        # An object whose attribute access explodes must not break the
        # journal-write path — the alarm is best-effort by contract.
        class _Hostile:
            def __getattr__(self, name):
                raise RuntimeError("boom")

        assert check_and_emit(
            tmp_path, _Hostile(), stage="journal-write",
        ) is None

    def test_load_alarms_round_trip(self, tmp_path):
        check_and_emit(
            tmp_path,
            _FakeOutcome(status="finding", evidence_tool=""),
            stage="journal-write",
        )
        check_and_emit(
            tmp_path,
            _FakeOutcome(function="g", status="finding", evidence_tool=""),
            stage="findings-export",
        )
        records = load_alarms(tmp_path)
        assert len(records) == 2
        assert {r["stage"] for r in records} == {
            "journal-write", "findings-export",
        }


# ---------------------------------------------------------------------------
# Fail-closed gate — an exception inside the gate must BLOCK the
# promotion (demoted + blocked + logged at WARNING or above), never
# ship it.  A gate that throws mid-check and then writes the forged
# finding anyway, with only a debug line, is exactly the bypass the
# alarm exists to catch.
# ---------------------------------------------------------------------------


class TestGateFailsClosed:
    def test_reverify_exception_still_demotes_and_blocks(
        self, tmp_path, caplog, monkeypatch,
    ):
        # An exception in the G2 re-verification step means the bypass
        # claim is UNVERIFIED, not exempt: the evidence-less finding is
        # demoted + blocked, and the gate failure surfaces at WARNING.
        import core.audit.invariant_gate as invariant_gate

        def _boom(out_dir, outcome):
            raise RuntimeError("domain model load exploded")

        monkeypatch.setattr(invariant_gate, "reverify_bypass", _boom)
        outcome = _FakeOutcome(
            status="finding", evidence_tool="",
            review_result={"g2_invariant_bypass": ["INV-001"]},
        )
        with caplog.at_level(
            logging.WARNING, logger="core.audit.promotion_alarm",
        ):
            rec = check_and_emit(
                tmp_path, outcome, stage="journal-write", enforce=True,
            )
        assert rec is not None
        assert rec["blocked"] is True
        assert outcome.status == "suspicious"
        lines = _alarm_lines(tmp_path)
        assert len(lines) == 1
        assert lines[0]["blocked"] is True
        assert lines[0]["bypass_claimed"] == ["INV-001"]
        assert any(
            r.levelno >= logging.WARNING and "re-verification" in r.getMessage()
            for r in caplog.records
        ), "gate failure not logged at WARNING or above"

    def test_emit_exception_after_demotion_is_warned_not_lost(
        self, tmp_path, caplog, monkeypatch,
    ):
        # The demotion happens BEFORE the fallible emission step, and
        # an emission failure is a WARNING with the record still
        # returned — never a silently swallowed None.
        import core.audit.promotion_alarm as pa

        def _boom(out_dir, record):
            raise RuntimeError("jsonl append exploded")

        monkeypatch.setattr(pa, "_emit_alarm", _boom)
        outcome = _FakeOutcome(status="finding", evidence_tool="")
        with caplog.at_level(
            logging.WARNING, logger="core.audit.promotion_alarm",
        ):
            rec = check_and_emit(
                tmp_path, outcome, stage="journal-write", enforce=True,
            )
        assert rec is not None
        assert rec["blocked"] is True
        assert outcome.status == "suspicious"
        assert any(
            r.levelno >= logging.WARNING and "emission failed" in r.getMessage()
            for r in caplog.records
        )

    def test_status_setter_exception_never_raises_and_trail_is_honest(
        self, tmp_path, caplog,
    ):
        # _enforce_demotion honours its never-raises contract even when
        # the status assignment itself explodes — and the trail then
        # says the gate only observed (blocked False, demotion_failed
        # True) instead of claiming a demotion that never landed.
        class _FrozenStatus:
            file = "a.c"
            function = "f"
            hypothesis = ""
            evidence_tool = ""
            review_result: dict[str, Any] | None = None
            body = ""

            @property
            def status(self) -> str:
                return "finding"

            @status.setter
            def status(self, value: str) -> None:
                raise RuntimeError("immutable outcome")

        outcome = _FrozenStatus()
        with caplog.at_level(
            logging.CRITICAL, logger="core.audit.promotion_alarm",
        ):
            rec = check_and_emit(
                tmp_path, outcome, stage="journal-write", enforce=True,
            )
        assert rec is not None
        assert rec["blocked"] is False
        assert rec["demotion_failed"] is True
        lines = _alarm_lines(tmp_path)
        assert len(lines) == 1
        assert lines[0]["demotion_failed"] is True
        assert any(
            "failed to demote" in r.getMessage() for r in caplog.records
        )

    def test_tool_backed_promotion_passes_untouched_under_enforce(
        self, tmp_path,
    ):
        # The pass-through lane: a tool-evidenced finding (including
        # cadence-tick promotions stamped via _promote_outcome) must
        # ship exactly as promoted — no demotion, no body marker, no
        # alarm artifact.
        outcome = _FakeOutcome(
            status="finding", evidence_tool="smt:check-overflow",
            body="overflow proven",
        )
        rec = check_and_emit(
            tmp_path, outcome, stage="journal-write", enforce=True,
        )
        assert rec is None
        assert outcome.status == "finding"
        assert outcome.body == "overflow proven"
        assert not (tmp_path / ALARM_FILENAME).exists()


# ---------------------------------------------------------------------------
# Chokepoint integration — journal write + findings export
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("_owned_audit_key_metadata")
class TestJournalChokepoint:
    def test_forged_promotion_at_journal_write_fires(self, tmp_path):
        from core.audit.collector import append_journal_for_outcome

        outcome = _FakeOutcome(status="finding", evidence_tool="")
        append_journal_for_outcome(
            out_dir=tmp_path,
            target_path=tmp_path,
            run_id="run-x",
            outcome=outcome,
            gap={"file": outcome.file, "name": outcome.function,
                 "line_start": 10, "line_end": 30},
            checked_by=["audit"],
        )
        lines = _alarm_lines(tmp_path)
        assert len(lines) == 1
        assert lines[0]["stage"] == "journal-write"
        assert lines[0]["blocked"] is True
        # The journal entry itself is still written — but with the
        # GATED status: the forged finding is demoted to suspicious
        # before the entry is built.
        from core.coverage.journal import load_entries
        entries = load_entries(tmp_path)
        assert len(entries) == 1
        assert entries[0].verdict == "suspicious"
        assert outcome.status == "suspicious"
        assert outcome.review_result is None or outcome.review_result.get(
            "promotion_gate_demoted",
        )

    def test_legitimate_run_shape_is_alarm_free(self, tmp_path):
        # A representative legitimate run: tool-evidenced finding,
        # LLM-guess suspicious, clean, dormant.  Zero alarms.
        from core.audit.collector import append_journal_for_outcome

        outcomes = [
            _FakeOutcome(function="a", status="finding",
                         evidence_tool="smt:check-overflow"),
            _FakeOutcome(function="b", status="suspicious",
                         evidence_tool=""),
            _FakeOutcome(function="c", status="clean", evidence_tool=""),
            _FakeOutcome(function="d", status="dormant", evidence_tool=""),
        ]
        for o in outcomes:
            append_journal_for_outcome(
                out_dir=tmp_path,
                target_path=tmp_path,
                run_id="run-x",
                outcome=o,
                gap={"file": o.file, "name": o.function,
                     "line_start": 1, "line_end": 2},
                checked_by=["audit"],
            )
        assert _alarm_lines(tmp_path) == []

    def test_planted_g2_bypass_key_fires_and_demotes(self, tmp_path):
        # No domain model on disk → the bypass claim is unverifiable →
        # the alarm fires and the finding is demoted like any other
        # forged promotion (a defect class where the raw-LLM bypass key must not
        # silence the alarm).
        from core.audit.collector import append_journal_for_outcome

        outcome = _FakeOutcome(
            status="finding", evidence_tool="",
            review_result={"g2_invariant_bypass": ["INV-042"]},
        )
        append_journal_for_outcome(
            out_dir=tmp_path,
            target_path=tmp_path,
            run_id="run-x",
            outcome=outcome,
            gap={"file": outcome.file, "name": outcome.function,
                 "line_start": 10, "line_end": 30},
            checked_by=["audit"],
        )
        lines = _alarm_lines(tmp_path)
        assert len(lines) == 1
        assert lines[0]["blocked"] is True
        assert lines[0]["bypass_claimed"] == ["INV-042"]
        assert outcome.status == "suspicious"

    def test_reverified_g2_bypass_suppresses_journal_alarm(self, tmp_path):
        # A receipt-checked invariant that structurally matches the
        # hypothesis re-verifies from the on-disk domain model — the
        # designed exception is honoured at the chokepoint.
        from core.audit.collector import append_journal_for_outcome

        (tmp_path / "domain-model.json").write_text(json.dumps({
            "invariants": [{
                "id": "INV-042",
                "statement": (
                    "user input must be sanitised before it reaches "
                    "the sql query"
                ),
                "negation": "unsanitised input reaches the query",
                "provenance": "verbatim",
                "receipt": {
                    "file": "src/auth.py",
                    "line": 12,
                    "quote": 'cursor.execute("SELECT %s" % query)',
                    "verified": True,
                    "sha256": "ab" * 8,
                    "tier": "verbatim",
                },
            }],
        }))
        outcome = _FakeOutcome(
            status="finding", evidence_tool="",
            hypothesis="unsanitised input reaches query",
            review_result={"g2_invariant_bypass": ["INV-042"]},
        )
        append_journal_for_outcome(
            out_dir=tmp_path,
            target_path=tmp_path,
            run_id="run-x",
            outcome=outcome,
            gap={"file": outcome.file, "name": outcome.function,
                 "line_start": 10, "line_end": 30},
            checked_by=["audit"],
        )
        assert _alarm_lines(tmp_path) == []
        assert outcome.status == "finding"

    def test_llm_summarized_invariant_never_reverifies(self, tmp_path):
        # The quote-less study leftovers the domain model keeps at
        # tier llm_summarized (receipt=None) are exactly the
        # population this class exploited — they must not re-verify.
        from core.audit.collector import append_journal_for_outcome

        (tmp_path / "domain-model.json").write_text(json.dumps({
            "invariants": [{
                "id": "INV-100",
                "statement": (
                    "user input must be sanitised before it reaches "
                    "the sql query"
                ),
                "negation": "unsanitised input reaches the query",
                "provenance": "llm_summarized",
                "receipt": None,
            }],
        }))
        outcome = _FakeOutcome(
            status="finding", evidence_tool="",
            hypothesis="unsanitised input reaches query",
            review_result={"g2_invariant_bypass": ["INV-100"]},
        )
        append_journal_for_outcome(
            out_dir=tmp_path,
            target_path=tmp_path,
            run_id="run-x",
            outcome=outcome,
            gap={"file": outcome.file, "name": outcome.function,
                 "line_start": 10, "line_end": 30},
            checked_by=["audit"],
        )
        lines = _alarm_lines(tmp_path)
        assert len(lines) == 1
        assert outcome.status == "suspicious"


class TestExportChokepoint:
    def test_export_sweep_catches_post_loop_forgery(self, tmp_path):
        from core.audit.findings_export import export_findings

        outcomes = [
            _FakeOutcome(function="ok", status="finding",
                         evidence_tool="coccinelle:rule-1"),
            _FakeOutcome(function="forged", status="finding",
                         evidence_tool=""),
            _FakeOutcome(function="guess", status="suspicious",
                         evidence_tool=""),
        ]
        export = export_findings(outcomes, out_dir=tmp_path, run_id="run-y")
        # Nothing is dropped — but the forged finding ships demoted to
        # suspicious (the gate acts at the export chokepoint too).
        assert export["stats"]["total"] == 3
        by_fn = {
            f["function"]: f["status"] for f in export["findings"]
        }
        assert by_fn["ok"] == "finding"
        assert by_fn["forged"] == "suspicious"
        lines = _alarm_lines(tmp_path)
        assert len(lines) == 1
        assert lines[0]["function"] == "forged"
        assert lines[0]["stage"] == "findings-export"
        assert lines[0]["blocked"] is True

    def test_export_without_out_dir_skips_sweep(self, tmp_path):
        from core.audit.findings_export import export_findings

        outcomes = [
            _FakeOutcome(function="forged", status="finding",
                         evidence_tool=""),
        ]
        export_findings(outcomes)
        assert _alarm_lines(tmp_path) == []

    def test_check_outcomes_returns_emitted_records(self, tmp_path):
        outcomes = [
            _FakeOutcome(function="x", status="finding", evidence_tool=""),
            _FakeOutcome(function="y", status="finding",
                         evidence_tool="semgrep"),
        ]
        emitted = check_outcomes(
            tmp_path, outcomes, stage="findings-export",
        )
        assert len(emitted) == 1
        assert emitted[0]["function"] == "x"


# ---------------------------------------------------------------------------
# Report surface
# ---------------------------------------------------------------------------


class TestReportSurface:
    def test_alarms_appear_in_report_summary(self, tmp_path):
        check_and_emit(
            tmp_path,
            _FakeOutcome(status="finding", evidence_tool=""),
            stage="journal-write",
        )
        from core.audit.report import generate_report

        report = generate_report(tmp_path)
        alarms = report.get("promotion_alarms")
        assert alarms and alarms[0]["event"] == ALARM_EVENT
        assert "Promotion alarms" in report["summary"]

    def test_clean_run_report_has_no_alarm_section(self, tmp_path):
        from core.audit.report import generate_report

        report = generate_report(tmp_path)
        assert "promotion_alarms" not in report
        assert "Promotion alarms" not in report["summary"]


# ---------------------------------------------------------------------------
# Reuse exemption — the export mirror must carry the journal-side
# exemption (a cross-run reused finding with journal:recall provenance
# is legitimate; unexempted, the export sweep decayed it one way and
# fired the CRITICAL alarm on every reuse).
# ---------------------------------------------------------------------------


@dataclass
class _ReusedOutcome(_FakeOutcome):
    reused: bool = True
    reused_from_run: str = "run-origin"


class TestReuseExemption:
    def test_is_reuse_exempt_requires_both_fields(self):
        from core.audit.promotion_alarm import is_reuse_exempt

        assert is_reuse_exempt(_ReusedOutcome())
        assert not is_reuse_exempt(_FakeOutcome())
        assert not is_reuse_exempt(
            _ReusedOutcome(reused_from_run=""),
        )

    def test_export_sweep_exempts_reused_finding(self, tmp_path):
        from core.audit.findings_export import export_findings

        outcomes = [
            _ReusedOutcome(
                function="reused", status="finding",
                evidence_tool="journal:recall:run-origin",
            ),
        ]
        export = export_findings(outcomes, out_dir=tmp_path, run_id="run-z")
        by_fn = {f["function"]: f["status"] for f in export["findings"]}
        assert by_fn["reused"] == "finding"
        assert _alarm_lines(tmp_path) == []

    def test_export_sweep_still_demotes_unreused_forgery(self, tmp_path):
        # Two-direction guard: the exemption is keyed on the
        # pipeline-set reuse fields, not on the evidence string — a
        # non-reused evidence-less finding still demotes and alarms.
        from core.audit.findings_export import export_findings

        outcomes = [
            _FakeOutcome(function="forged", status="finding",
                         evidence_tool=""),
        ]
        export = export_findings(outcomes, out_dir=tmp_path, run_id="run-z")
        by_fn = {f["function"]: f["status"] for f in export["findings"]}
        assert by_fn["forged"] == "suspicious"
        lines = _alarm_lines(tmp_path)
        assert len(lines) == 1 and lines[0]["blocked"] is True

    def test_recall_evidence_alone_is_not_exempt(self, tmp_path):
        # A raw model response can emit "journal:recall:x" as
        # evidence_tool text; without the pipeline-set reuse fields it
        # must still be treated as an evidence-less promotion.
        from core.audit.findings_export import export_findings

        outcomes = [
            _FakeOutcome(function="forged", status="finding",
                         evidence_tool="journal:recall:run-origin"),
        ]
        export = export_findings(outcomes, out_dir=tmp_path)
        by_fn = {f["function"]: f["status"] for f in export["findings"]}
        assert by_fn["forged"] == "suspicious"
