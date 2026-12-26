"""Tests for the tool-evidence producer.

Covers the single-record primitive
(``record_tool_evidence_outcome``), the bulk variant, and the CLI
``tool-evidence`` subcommand that joins orchestrated + validation
reports.
"""

from __future__ import annotations

import io
from collections.abc import Iterator
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.llm.scorecard import cli as cli_mod
from core.llm.scorecard.scorecard import EventType, ModelScorecard
from core.llm.scorecard.tool_evidence import (
    auto_back_prop_from_validate_run,
    record_tool_evidence_outcome,
    record_tool_evidence_outcomes,
)


@pytest.fixture
def _owned_tool_evidence_metadata(_isolated_scorecard_key: None, tmp_path: Path) -> Iterator[None]:
    from core.testing.key_metadata import _owned_test_key_metadata

    with _owned_test_key_metadata(tmp_path / "xdg-data"):
        yield


@pytest.fixture
def scorecard(tmp_path: Path) -> ModelScorecard:
    return ModelScorecard(tmp_path / "sc.json", shadow_rate=0.0)


def _stat(sc: ModelScorecard, dc: str, model: str, ev: str = EventType.TOOL_EVIDENCE):
    s = sc.get_stat(dc, model)
    if s is None:
        return (0, 0)
    return s.events[ev].correct, s.events[ev].incorrect


# ---------------------------------------------------------------------------
# Single-record primitive
# ---------------------------------------------------------------------------


class TestSingleRecord:
    @pytest.mark.usefixtures("_owned_tool_evidence_metadata")
    def test_agree_records_correct(self, scorecard):
        ok = record_tool_evidence_outcome(
            scorecard,
            model="claude-opus", rule_id="py/sql-injection",
            analysis_verdict=True, validation_verdict=True,
        )
        assert ok is True
        assert _stat(scorecard, "agentic:py/sql-injection", "claude-opus") == (1, 0)

    @pytest.mark.usefixtures("_owned_tool_evidence_metadata")
    def test_disagree_records_incorrect(self, scorecard):
        ok = record_tool_evidence_outcome(
            scorecard,
            model="claude-opus", rule_id="py/sql-injection",
            analysis_verdict=True, validation_verdict=False,
        )
        assert ok is True
        assert _stat(scorecard, "agentic:py/sql-injection", "claude-opus") == (0, 1)

    def test_inconclusive_skipped(self, scorecard):
        ok = record_tool_evidence_outcome(
            scorecard,
            model="claude-opus", rule_id="py/sql-injection",
            analysis_verdict=True, validation_verdict=None,
        )
        assert ok is False
        assert scorecard.get_stat("agentic:py/sql-injection", "claude-opus") is None

    def test_none_scorecard_no_op(self):
        ok = record_tool_evidence_outcome(
            None,
            model="m", rule_id="r",
            analysis_verdict=True, validation_verdict=True,
        )
        assert ok is False

    def test_missing_model_skipped(self, scorecard):
        ok = record_tool_evidence_outcome(
            scorecard,
            model="", rule_id="py/x",
            analysis_verdict=True, validation_verdict=False,
        )
        assert ok is False

    def test_missing_rule_id_skipped(self, scorecard):
        ok = record_tool_evidence_outcome(
            scorecard,
            model="m", rule_id="",
            analysis_verdict=True, validation_verdict=False,
        )
        assert ok is False

    @pytest.mark.usefixtures("_owned_tool_evidence_metadata")
    def test_finding_id_appears_in_sample(self, scorecard):
        record_tool_evidence_outcome(
            scorecard,
            model="claude-opus", rule_id="py/sql-injection",
            analysis_verdict=True, validation_verdict=False,
            finding_id="f-001",
            analysis_reasoning="model said tainted via request.GET",
        )
        s = scorecard.get_stat("agentic:py/sql-injection", "claude-opus")
        samples = [
            samp for samp in s.disagreement_samples
            if samp.get("event_type") == EventType.TOOL_EVIDENCE
        ]
        assert len(samples) == 1
        assert "request.GET" in samples[0]["this_reasoning"]
        assert "f-001" in samples[0]["other_reasoning"]
        assert "not exploitable" in samples[0]["other_reasoning"]


# ---------------------------------------------------------------------------
# Bulk variant
# ---------------------------------------------------------------------------


class TestBulkRecord:
    @pytest.mark.usefixtures("_owned_tool_evidence_metadata")
    def test_writes_one_per_record(self, scorecard):
        records = [
            {"model": "opus", "rule_id": "py/sql-injection",
             "analysis_verdict": True, "validation_verdict": True},
            {"model": "opus", "rule_id": "py/path-traversal",
             "analysis_verdict": True, "validation_verdict": False},
            {"model": "haiku", "rule_id": "py/sql-injection",
             "analysis_verdict": False, "validation_verdict": False},
        ]
        n = record_tool_evidence_outcomes(scorecard, records=records)
        assert n == 3
        assert _stat(scorecard, "agentic:py/sql-injection", "opus") == (1, 0)
        assert _stat(scorecard, "agentic:py/path-traversal", "opus") == (0, 1)
        assert _stat(scorecard, "agentic:py/sql-injection", "haiku") == (1, 0)

    @pytest.mark.usefixtures("_owned_tool_evidence_metadata")
    def test_inconclusive_records_skipped(self, scorecard):
        records = [
            {"model": "opus", "rule_id": "py/x",
             "analysis_verdict": True, "validation_verdict": None},
            {"model": "opus", "rule_id": "py/x",
             "analysis_verdict": True, "validation_verdict": True},
        ]
        n = record_tool_evidence_outcomes(scorecard, records=records)
        assert n == 1
        assert _stat(scorecard, "agentic:py/x", "opus") == (1, 0)

    @pytest.mark.usefixtures("_owned_tool_evidence_metadata")
    def test_malformed_records_skipped_not_aborting(self, scorecard):
        records = [
            "garbage",
            None,
            {"model": "opus", "rule_id": "py/x",
             "analysis_verdict": True, "validation_verdict": True},
        ]
        n = record_tool_evidence_outcomes(scorecard, records=records)  # type: ignore[arg-type]
        assert n == 1


# ---------------------------------------------------------------------------
# CLI tool-evidence subcommand: join orchestrated + validation reports
# ---------------------------------------------------------------------------


def _capture(handler, args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = handler(args)
    return rc, out.getvalue(), err.getvalue()


class TestCLIToolEvidence:
    @pytest.mark.usefixtures("_owned_tool_evidence_metadata")
    def test_joins_reports_and_records(self, tmp_path):
        analysis_path = tmp_path / "orchestrated.json"
        validation_path = tmp_path / "validation.json"
        sc_path = tmp_path / "sc.json"

        analysis_path.write_text(json.dumps({
            "results": [
                {"finding_id": "f1", "rule_id": "py/sql-injection",
                 "analysed_by": "claude-opus", "is_exploitable": True,
                 "reasoning": "tainted"},
                {"finding_id": "f2", "rule_id": "py/path-traversal",
                 "analysed_by": "claude-opus", "is_exploitable": True},
                # f3 absent from validation → skip
                {"finding_id": "f3", "rule_id": "py/x",
                 "analysed_by": "claude-opus", "is_exploitable": True},
            ],
        }))
        validation_path.write_text(json.dumps({
            "findings": [
                {"finding_id": "f1", "is_exploitable": True},
                {"finding_id": "f2", "is_exploitable": False},
                # f4 unknown to analysis → skip
                {"finding_id": "f4", "is_exploitable": True},
                # f5 inconclusive → skip
                {"finding_id": "f5", "is_exploitable": None},
            ],
        }))

        args = SimpleNamespace(
            path=sc_path,
            analysis=analysis_path,
            validation=validation_path,
            prefix="agentic",
        )
        rc, _, err = _capture(cli_mod.cmd_tool_evidence, args)
        assert rc == 0
        assert "tool_evidence event(s)" in err
        sc = ModelScorecard(sc_path)
        # f1: agreed → correct
        assert _stat(sc, "agentic:py/sql-injection", "claude-opus") == (1, 0)
        # f2: disagreed → incorrect
        assert _stat(sc, "agentic:py/path-traversal", "claude-opus") == (0, 1)
        # f3 / f4 / f5: skipped (no join / inconclusive)
        assert sc.get_stat("agentic:py/x", "claude-opus") is None

    def test_missing_analysis_file_returns_error(self, tmp_path):
        args = SimpleNamespace(
            path=tmp_path / "sc.json",
            analysis=tmp_path / "missing.json",
            validation=tmp_path / "validation.json",
            prefix="agentic",
        )
        # Validation file also missing — but analysis fail is checked
        # first; either way the command returns non-zero.
        rc, _, err = _capture(cli_mod.cmd_tool_evidence, args)
        assert rc == 2
        assert "cannot read" in err.lower()

    def test_malformed_json_returns_error(self, tmp_path):
        analysis_path = tmp_path / "orchestrated.json"
        validation_path = tmp_path / "validation.json"
        analysis_path.write_text("{not json")
        validation_path.write_text("{}")
        args = SimpleNamespace(
            path=tmp_path / "sc.json",
            analysis=analysis_path,
            validation=validation_path,
            prefix="agentic",
        )
        rc, _, err = _capture(cli_mod.cmd_tool_evidence, args)
        assert rc == 2

    @pytest.mark.usefixtures("_owned_tool_evidence_metadata")
    def test_skips_records_without_analysed_by(self, tmp_path):
        """Adversarial: an analysis record missing ``analysed_by``
        would otherwise get a fake ``"?"`` model and silently land
        on a no-one's cell. Skip + emit a notice instead."""
        analysis_path = tmp_path / "orchestrated.json"
        validation_path = tmp_path / "validation.json"
        sc_path = tmp_path / "sc.json"
        analysis_path.write_text(json.dumps({
            "results": [
                {"finding_id": "f1", "rule_id": "py/x",
                 "is_exploitable": True},  # no analysed_by
                {"finding_id": "f2", "rule_id": "py/x",
                 "analysed_by": "claude-opus", "is_exploitable": True},
            ],
        }))
        validation_path.write_text(json.dumps({
            "findings": [
                {"finding_id": "f1", "is_exploitable": True},
                {"finding_id": "f2", "is_exploitable": False},
            ],
        }))
        args = SimpleNamespace(
            path=sc_path, analysis=analysis_path, validation=validation_path,
            prefix="agentic",
        )
        rc, _, err = _capture(cli_mod.cmd_tool_evidence, args)
        assert rc == 0
        assert "skipped" in err
        sc = ModelScorecard(sc_path)
        # Only f2 recorded.
        assert _stat(sc, "agentic:py/x", "claude-opus") == (0, 1)
        # No "?"-keyed cell.
        assert sc.get_stat("agentic:py/x", "?") is None

    @pytest.mark.usefixtures("_owned_tool_evidence_metadata")
    def test_prefix_flag_routes_to_codeql_namespace(self, tmp_path):
        """``--prefix codeql`` routes events to ``codeql:<rule_id>``
        cells matching the existing prefilter producer's convention
        for /codeql consumers."""
        analysis_path = tmp_path / "orchestrated.json"
        validation_path = tmp_path / "validation.json"
        sc_path = tmp_path / "sc.json"
        analysis_path.write_text(json.dumps({
            "results": [
                {"finding_id": "f1", "rule_id": "py/sql-injection",
                 "analysed_by": "claude-opus", "is_exploitable": True},
            ],
        }))
        validation_path.write_text(json.dumps({
            "findings": [{"finding_id": "f1", "is_exploitable": True}],
        }))
        args = SimpleNamespace(
            path=sc_path, analysis=analysis_path, validation=validation_path,
            prefix="codeql",
        )
        rc, _, _ = _capture(cli_mod.cmd_tool_evidence, args)
        assert rc == 0
        sc = ModelScorecard(sc_path)
        # Cell under codeql:..., not agentic:...
        assert _stat(sc, "codeql:py/sql-injection", "claude-opus") == (1, 0)
        assert sc.get_stat("agentic:py/sql-injection", "claude-opus") is None

    def test_idempotency_reminder_in_output(self, tmp_path):
        """Operator guidance must state the LANDED contract: re-runs
        are idempotent per finding_id (atomic claim-and-record); the
        stale 'double-records' warning is gone and the real residual
        (seen-id eviction past the cap) is named instead."""
        analysis_path = tmp_path / "orchestrated.json"
        validation_path = tmp_path / "validation.json"
        sc_path = tmp_path / "sc.json"
        analysis_path.write_text(json.dumps({"results": []}))
        validation_path.write_text(json.dumps({"findings": []}))
        args = SimpleNamespace(
            path=sc_path, analysis=analysis_path, validation=validation_path,
            prefix="agentic",
        )
        _, _, err = _capture(cli_mod.cmd_tool_evidence, args)
        assert "double-records" not in err
        assert "idempotent" in err

    @pytest.mark.usefixtures("_owned_tool_evidence_metadata")
    def test_disabled_validation_run_names_itself_in_the_notice(
            self, tmp_path):
        """Run-context annotation: when the validation run executed
        with the sandbox disabled (its run dir's sandbox-summary.json
        carries the attribution), the operator sees that the truth
        signal came from an unsandboxed run. Notice only — recording
        is unchanged, and a hostile consent label never reaches the
        terminal raw. The analysis and validation artefacts live in
        SEPARATE run dirs and only the validation dir carries the
        attribution — the notice must come from the validation run
        (the truth-signal side), not the analysis dir."""
        analysis_dir = tmp_path / "analysis-run"
        validation_dir = tmp_path / "validation-run"
        analysis_dir.mkdir()
        validation_dir.mkdir()
        analysis_path = analysis_dir / "orchestrated.json"
        validation_path = validation_dir / "validation.json"
        sc_path = tmp_path / "sc.json"
        analysis_path.write_text(json.dumps({
            "results": [
                {"finding_id": "f1", "rule_id": "py/x",
                 "analysed_by": "claude-opus", "is_exploitable": True},
            ],
        }))
        validation_path.write_text(json.dumps({
            "findings": [{"finding_id": "f1", "is_exploitable": True}],
        }))
        (validation_dir / "sandbox-summary.json").write_text(json.dumps({
            "cli_sandbox_disabled": True,
            "disable_consent": "interactive-tty\x1b]0;evil\x07",
        }))
        args = SimpleNamespace(
            path=sc_path, analysis=analysis_path,
            validation=validation_path, prefix="agentic",
        )
        rc, _, err = _capture(cli_mod.cmd_tool_evidence, args)
        assert rc == 0
        assert "run context" in err
        assert "sandbox DISABLED" in err
        assert "unsandboxed" in err
        assert "\x1b" not in err
        # Recording itself is unchanged by the annotation.
        sc = ModelScorecard(sc_path)
        assert _stat(sc, "agentic:py/x", "claude-opus") == (1, 0)

    def test_sandboxed_validation_run_has_no_run_context_notice(
            self, tmp_path):
        analysis_path = tmp_path / "orchestrated.json"
        validation_path = tmp_path / "validation.json"
        analysis_path.write_text(json.dumps({"results": []}))
        validation_path.write_text(json.dumps({"findings": []}))
        args = SimpleNamespace(
            path=tmp_path / "sc.json", analysis=analysis_path,
            validation=validation_path, prefix="agentic",
        )
        rc, _, err = _capture(cli_mod.cmd_tool_evidence, args)
        assert rc == 0
        assert "run context" not in err

    @pytest.mark.usefixtures("_owned_tool_evidence_metadata")
    def test_isolation_from_cheap_short_circuit(self, tmp_path):
        """tool-evidence events go to TOOL_EVIDENCE slot only;
        cheap-tier counters that drive the auto-policy gate are
        untouched."""
        sc_path = tmp_path / "sc.json"
        sc = ModelScorecard(sc_path, shadow_rate=0.0)
        for _ in range(20):
            sc.record_event(
                "agentic:py/x", "claude-opus",
                EventType.CHEAP_SHORT_CIRCUIT, "correct",
            )
        before = sc.get_stat("agentic:py/x", "claude-opus").events[
            EventType.CHEAP_SHORT_CIRCUIT
        ]

        analysis_path = tmp_path / "orchestrated.json"
        validation_path = tmp_path / "validation.json"
        analysis_path.write_text(json.dumps({
            "results": [
                {"finding_id": "f1", "rule_id": "py/x",
                 "analysed_by": "claude-opus", "is_exploitable": True},
            ],
        }))
        validation_path.write_text(json.dumps({
            "findings": [
                {"finding_id": "f1", "is_exploitable": False},
            ],
        }))
        args = SimpleNamespace(
            path=sc_path,
            analysis=analysis_path,
            validation=validation_path,
            prefix="agentic",
        )
        _capture(cli_mod.cmd_tool_evidence, args)
        after = sc.get_stat("agentic:py/x", "claude-opus").events[
            EventType.CHEAP_SHORT_CIRCUIT
        ]
        assert (before.correct, before.incorrect) == (after.correct, after.incorrect)


# ---------------------------------------------------------------------------
# Auto back-prop from /validate run-end
# ---------------------------------------------------------------------------


class TestAutoBackPropFromValidateRun:
    """`/validate` writes its report and then auto-feeds the scorecard: a
    co-located orchestrated_report.json + findings.json get joined by
    finding_id and one TOOL_EVIDENCE event lands per concluded verdict."""

    def _write_run(self, run: Path, analysis_records, validation_findings):
        run.mkdir(parents=True, exist_ok=True)
        (run / "orchestrated_report.json").write_text(
            json.dumps({"results": analysis_records}), encoding="utf-8")
        (run / "findings.json").write_text(
            json.dumps({"findings": validation_findings}), encoding="utf-8")

    @pytest.mark.usefixtures("_owned_tool_evidence_metadata")
    def test_join_emits_one_event_per_concluded_finding(self, tmp_path, scorecard):
        run = tmp_path / "validate-run"
        self._write_run(
            run,
            analysis_records=[
                {"finding_id": "f-1", "rule_id": "py/sqli",
                 "analysed_by": "claude-opus", "is_exploitable": True},
                {"finding_id": "f-2", "rule_id": "py/xss",
                 "analysed_by": "haiku", "is_exploitable": True},
            ],
            validation_findings=[
                {"finding_id": "f-1", "is_exploitable": True},   # agree
                {"finding_id": "f-2", "is_exploitable": False},  # disagree
            ],
        )
        n = auto_back_prop_from_validate_run(run, scorecard=scorecard)
        assert n == 2
        # f-1: agree -> correct on the opus cell
        opus = _stat(scorecard, "agentic:py/sqli", "claude-opus")
        assert opus == (1, 0)
        # f-2: disagree -> incorrect on the haiku cell
        haiku = _stat(scorecard, "agentic:py/xss", "haiku")
        assert haiku == (0, 1)

    def test_inconclusive_skipped(self, tmp_path, scorecard):
        run = tmp_path / "v"
        self._write_run(
            run,
            analysis_records=[{"finding_id": "f", "rule_id": "r",
                               "analysed_by": "m", "is_exploitable": True}],
            validation_findings=[{"finding_id": "f", "is_exploitable": None}],
        )
        assert auto_back_prop_from_validate_run(run, scorecard=scorecard) == 0

    def test_analysis_abstention_skipped(self, tmp_path, scorecard):
        # Schema-nulled AND absent is_exploitable are the same
        # abstention: neither may be recorded as a "not exploitable"
        # analysis verdict against the validation outcome (the
        # absent-key shape used to default to False and mint a
        # fabricated correct/incorrect event).
        run = tmp_path / "v"
        self._write_run(
            run,
            analysis_records=[
                {"finding_id": "f1", "rule_id": "r",
                 "analysed_by": "m", "is_exploitable": None},
                {"finding_id": "f2", "rule_id": "r",
                 "analysed_by": "m"},  # key absent
            ],
            validation_findings=[
                {"finding_id": "f1", "is_exploitable": False},
                {"finding_id": "f2", "is_exploitable": False},
            ],
        )
        assert auto_back_prop_from_validate_run(run, scorecard=scorecard) == 0

    def test_abstained_analysis_never_scored_as_negative(self, tmp_path, scorecard):
        """An analysis record with NO is_exploitable field (an
        abstained / errored analysis shape) issued no verdict — the
        back-prop must skip it. Pre-fix the default-False read booked
        it as an explicit not-exploitable verdict against the
        validator: here that minted an INCORRECT cell for a model
        that never concluded anything."""
        run = tmp_path / "v"
        self._write_run(
            run,
            analysis_records=[{"finding_id": "f", "rule_id": "r",
                               "analysed_by": "m"}],  # no verdict field
            validation_findings=[{"finding_id": "f", "is_exploitable": True}],
        )
        assert auto_back_prop_from_validate_run(run, scorecard=scorecard) == 0
        assert _stat(scorecard, "agentic:r", "m") == (0, 0)

    def test_missing_files_returns_zero(self, tmp_path, scorecard):
        """No orchestrated_report.json (standalone /validate) → silent 0."""
        run = tmp_path / "empty"
        run.mkdir()
        (run / "findings.json").write_text("{}")
        assert auto_back_prop_from_validate_run(run, scorecard=scorecard) == 0

    def test_no_attributable_model_skipped(self, tmp_path, scorecard):
        run = tmp_path / "v"
        self._write_run(
            run,
            analysis_records=[{"finding_id": "f", "rule_id": "r",
                               "is_exploitable": True}],   # no analysed_by
            validation_findings=[{"finding_id": "f", "is_exploitable": True}],
        )
        assert auto_back_prop_from_validate_run(run, scorecard=scorecard) == 0

    def test_top_level_non_dict_does_not_crash(self, tmp_path, scorecard):
        """List / scalar JSON in either report → 0 (no AttributeError on
        `.get`). Adversarial: hand-edits or upstream corruption mustn't crash."""
        run = tmp_path / "v"
        run.mkdir()
        (run / "orchestrated_report.json").write_text("[]")        # list
        (run / "findings.json").write_text('{"findings": []}')
        assert auto_back_prop_from_validate_run(run, scorecard=scorecard) == 0
        (run / "orchestrated_report.json").write_text("42")        # scalar
        assert auto_back_prop_from_validate_run(run, scorecard=scorecard) == 0

    def test_rejects_non_str_analysed_by(self, tmp_path, scorecard):
        """`analysed_by` must be a non-empty string — a list/dict would
        stringify to nonsense and silently mangle attribution."""
        run = tmp_path / "v"
        self._write_run(
            run,
            analysis_records=[{"finding_id": "f", "rule_id": "r",
                               "analysed_by": ["a", "b"],          # bad shape
                               "is_exploitable": True}],
            validation_findings=[{"finding_id": "f", "is_exploitable": True}],
        )
        assert auto_back_prop_from_validate_run(run, scorecard=scorecard) == 0

    def test_rejects_non_bool_is_exploitable(self, tmp_path, scorecard):
        """A stringy verdict ('yes') shouldn't be silently truthy-coerced —
        JSON spec says bool; anything else is a corrupt upstream record."""
        run = tmp_path / "v"
        self._write_run(
            run,
            analysis_records=[{"finding_id": "f", "rule_id": "r",
                               "analysed_by": "m", "is_exploitable": True}],
            validation_findings=[{"finding_id": "f", "is_exploitable": "yes"}],
        )
        assert auto_back_prop_from_validate_run(run, scorecard=scorecard) == 0
