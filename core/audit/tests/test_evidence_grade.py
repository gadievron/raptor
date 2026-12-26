"""Tests for core.audit.evidence_grade."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
from types import SimpleNamespace
from typing import Any
import unicodedata

import pytest

from core.audit.evidence_grade import (
    VALID_EVIDENCE_TOOLS,
    Confidence,
    EvidenceSource,
    _default_confidence,
    finding_confidence,
    _format_evidence_chain,
    grade_evidence,
    grade_evidence_record,
    grade_review_result,
    is_tool_evidence,
    is_verification_evidence,
    iter_verification_receipts,
    sanitize_llm_evidence_tool,
)


class TestEvidenceSource:
    def test_mechanical_sources_are_high(self):
        mechanical = [
            EvidenceSource.TREE_SITTER,
            EvidenceSource.TAINT_APPROX,
            EvidenceSource.CALL_GRAPH,
            EvidenceSource.JOERN,
            EvidenceSource.SEMGREP,
            EvidenceSource.CODEQL,
        ]
        for src in mechanical:
            assert _default_confidence(src) == Confidence.HIGH

    def test_llm_sources_are_low(self):
        assert _default_confidence(EvidenceSource.LLM_INFERRED) == Confidence.LOW
        assert _default_confidence(EvidenceSource.LLM_SPEC) == Confidence.LOW

    def test_dynamic_sources_are_high(self):
        assert _default_confidence(EvidenceSource.DYNAMIC_SANITIZER) == Confidence.HIGH
        assert _default_confidence(EvidenceSource.DYNAMIC_FRIDA) == Confidence.HIGH

    def test_dynamic_crash_is_medium(self):
        assert _default_confidence(EvidenceSource.DYNAMIC_CRASH) == Confidence.MEDIUM

    def test_dark_verify_is_high(self):
        assert _default_confidence(EvidenceSource.DARK_VERIFY) == Confidence.HIGH

    def test_compilation_is_medium(self):
        assert _default_confidence(EvidenceSource.COMPILATION) == Confidence.MEDIUM

    def test_corroborated_llm_is_medium(self):
        assert _default_confidence(EvidenceSource.LLM_CORROBORATED) == Confidence.MEDIUM


class TestGradeEvidence:
    def test_creates_graded_evidence(self):
        ge = grade_evidence(EvidenceSource.JOERN, "3 flows found")
        assert ge.source == EvidenceSource.JOERN
        assert ge.confidence == Confidence.HIGH
        assert ge.description == "3 flows found"

    def test_confidence_override(self):
        ge = grade_evidence(
            EvidenceSource.LLM_INFERRED, "hypothesis",
            confidence_override=Confidence.HIGH,
        )
        assert ge.confidence == Confidence.HIGH

    def test_to_dict(self):
        ge = grade_evidence(
            EvidenceSource.SEMGREP, "match",
            detail="rule: tainted-format-string",
        )
        d = ge.to_dict()
        assert d["source"] == "mechanical:semgrep"
        assert d["confidence"] == "high"
        assert d["description"] == "match"
        assert d["detail"] == "rule: tainted-format-string"

    def test_to_dict_no_detail(self):
        ge = grade_evidence(EvidenceSource.JOERN, "flow")
        d = ge.to_dict()
        assert "detail" not in d

    def test_priority_ordering(self):
        high = grade_evidence(EvidenceSource.JOERN, "x")
        med = grade_evidence(EvidenceSource.NEGATIVE_SPACE, "y")
        low = grade_evidence(EvidenceSource.LLM_INFERRED, "z")
        assert high.priority < med.priority < low.priority


class TestFindingConfidence:
    def test_empty_chain_is_low(self):
        assert finding_confidence([]) == Confidence.LOW

    def test_single_high(self):
        chain = [grade_evidence(EvidenceSource.JOERN, "flow")]
        assert finding_confidence(chain) == Confidence.HIGH

    def test_single_low(self):
        chain = [grade_evidence(EvidenceSource.LLM_INFERRED, "guess")]
        assert finding_confidence(chain) == Confidence.LOW

    def test_mechanical_plus_llm_upgrades(self):
        chain = [
            grade_evidence(EvidenceSource.JOERN, "flow"),
            grade_evidence(EvidenceSource.LLM_INFERRED, "hypothesis"),
        ]
        conf = finding_confidence(chain)
        assert conf == Confidence.HIGH

    def test_multiple_low_stays_low(self):
        chain = [
            grade_evidence(EvidenceSource.LLM_INFERRED, "a"),
            grade_evidence(EvidenceSource.LLM_SPEC, "b"),
        ]
        assert finding_confidence(chain) == Confidence.LOW

    def test_dynamic_is_high(self):
        chain = [grade_evidence(EvidenceSource.DYNAMIC_SANITIZER, "crash")]
        assert finding_confidence(chain) == Confidence.HIGH


@dataclass
class FakeEvidenceRecord:
    file: str = "a.c"
    function: str = "f"
    sink_unreachable: bool = False
    taint_approx: Any | None = None
    taint_summary: Any | None = None
    joern_flows: list[Any] = field(default_factory=list)
    imported_joern_flows: list[Any] = field(default_factory=list)
    joern_unguarded_sinks: list[Any] = field(default_factory=list)
    codeql_alerts: list[Any] = field(default_factory=list)
    semgrep_hits: list[Any] = field(default_factory=list)
    negative_space: list[Any] = field(default_factory=list)
    binary_sink_edges: list[Any] = field(default_factory=list)


@dataclass
class FakeTaintApprox:
    dangerous_flows: dict[int, list] = field(default_factory=dict)
    has_opaque_flow: bool = False
    params: list = field(default_factory=list)


class TestGradeEvidenceRecord:
    def test_empty_record(self):
        rec = FakeEvidenceRecord()
        items = grade_evidence_record(rec)
        assert items == []

    def test_taint_approx(self):
        rec = FakeEvidenceRecord(
            taint_approx=FakeTaintApprox(
                dangerous_flows={0: [("sink", 0)]},
                params=["buf"],
            ),
        )
        items = grade_evidence_record(rec)
        assert len(items) == 1
        assert items[0].source == EvidenceSource.TAINT_APPROX

    def test_joern_flows(self):
        rec = FakeEvidenceRecord(joern_flows=[{"flow": 1}, {"flow": 2}])
        items = grade_evidence_record(rec)
        assert any(e.source == EvidenceSource.JOERN for e in items)
        assert "2 Joern CPG flows" in items[0].description

    def test_multiple_sources(self):
        rec = FakeEvidenceRecord(
            joern_flows=[{"f": 1}],
            semgrep_hits=[{"h": 1}],
            negative_space=[{"n": 1}],
        )
        items = grade_evidence_record(rec)
        sources = {e.source for e in items}
        assert EvidenceSource.JOERN in sources
        assert EvidenceSource.SEMGREP in sources
        assert EvidenceSource.NEGATIVE_SPACE in sources

    def test_sink_unreachable(self):
        rec = FakeEvidenceRecord(sink_unreachable=True)
        items = grade_evidence_record(rec)
        assert len(items) == 1
        assert items[0].source == EvidenceSource.CALL_GRAPH

    def test_binary_edges(self):
        rec = FakeEvidenceRecord(
            binary_sink_edges=[{"edge": 1}],
        )
        items = grade_evidence_record(rec)
        assert items[0].source == EvidenceSource.BINARY_ORACLE


class TestGradeReviewResult:
    def test_empty_result(self):
        assert grade_review_result(None) == []
        assert grade_review_result({}) == []

    def test_hypothesis(self):
        items = grade_review_result({"hypothesis": "buffer overflow"})
        assert len(items) == 1
        assert items[0].source == EvidenceSource.LLM_INFERRED

    def test_spec_deviation(self):
        items = grade_review_result({
            "spec_deviation": {
                "deviation": "missing length check",
                "expected": "check len",
                "actual": "no check",
            },
        })
        assert any(e.source == EvidenceSource.LLM_SPEC for e in items)

    def test_typestate_confirmed_without_context_is_llm_inferred(self):
        # ``typestate_violation`` is parsed model JSON. Without the
        # pipeline confirming typestate context was injected for this
        # function, a fabricated ``confirmed: true`` must not mint a
        # ``mechanical:`` namespace item nor HIGH confidence.
        items = grade_review_result({
            "typestate_violation": {
                "confirmed": True,
                "violation_kind": "double_free",
                "type_name": "malloc/free",
            },
        })
        assert not any(e.source == EvidenceSource.TYPESTATE for e in items)
        assert not any(e.confidence == Confidence.HIGH for e in items)
        ts = [e for e in items if "double_free" in e.description]
        assert len(ts) == 1
        assert ts[0].source == EvidenceSource.LLM_INFERRED

    def test_typestate_confirmed_with_matching_context_corroborated(self):
        ctx = [SimpleNamespace(
            type_name="malloc/free", violation_kind="double_free",
        )]
        items = grade_review_result(
            {
                "typestate_violation": {
                    "confirmed": True,
                    "violation_kind": "double_free",
                    "type_name": "malloc/free",
                },
            },
            typestate_context=ctx,
        )
        ts = [e for e in items if "double_free" in e.description]
        assert len(ts) == 1
        assert ts[0].source == EvidenceSource.LLM_CORROBORATED
        assert ts[0].confidence == Confidence.MEDIUM

    def test_typestate_confirmed_type_mismatch_not_corroborated(self):
        # Context was injected, but for a DIFFERENT resource type than
        # the model's claim names — no corroboration.
        ctx = [SimpleNamespace(
            type_name="fopen/fclose", violation_kind="missing_cleanup",
        )]
        items = grade_review_result(
            {
                "typestate_violation": {
                    "confirmed": True,
                    "violation_kind": "double_free",
                    "type_name": "malloc/free",
                },
            },
            typestate_context=ctx,
        )
        ts = [e for e in items if "double_free" in e.description]
        assert len(ts) == 1
        assert ts[0].source == EvidenceSource.LLM_INFERRED

    def test_typestate_unconfirmed_skipped(self):
        items = grade_review_result({
            "typestate_violation": {
                "confirmed": False,
                "violation_kind": "double_free",
            },
        })
        ts = [e for e in items if e.source == EvidenceSource.TYPESTATE]
        assert len(ts) == 0

    def test_evidence_tool_dynamic(self):
        items = grade_review_result({}, evidence_tool="dynamic:sanitizer")
        assert any(e.source == EvidenceSource.DYNAMIC_SANITIZER for e in items)

    def test_evidence_tool_dynamic_crash(self):
        items = grade_review_result({}, evidence_tool="dynamic:crash")
        crash = [e for e in items if e.source == EvidenceSource.DYNAMIC_CRASH]
        assert len(crash) == 1
        assert crash[0].confidence == Confidence.MEDIUM

    def test_evidence_tool_joern(self):
        items = grade_review_result({}, evidence_tool="joern")
        assert any(e.source == EvidenceSource.JOERN for e in items)

    def test_evidence_tool_semgrep(self):
        items = grade_review_result({}, evidence_tool="semgrep")
        assert any(e.source == EvidenceSource.SEMGREP for e in items)

    def test_evidence_tool_codeql(self):
        items = grade_review_result({}, evidence_tool="codeql")
        assert any(e.source == EvidenceSource.CODEQL for e in items)

    def test_evidence_tool_coccinelle(self):
        items = grade_review_result({}, evidence_tool="coccinelle")
        assert any(e.source == EvidenceSource.COCCINELLE for e in items)

    def test_evidence_tool_smt(self):
        items = grade_review_result({}, evidence_tool="smt:check-overflow")
        assert any(e.source == EvidenceSource.SMT for e in items)

    def test_evidence_tool_dark_verify_confirmed(self):
        items = grade_review_result({}, evidence_tool="dark_verify:sanitizer-violation")
        assert any(e.source == EvidenceSource.DARK_VERIFY for e in items)

    def test_evidence_tool_dark_verify_refuted(self):
        items = grade_review_result({}, evidence_tool="dark_verify:refuted")
        dv = [e for e in items if e.source == EvidenceSource.DARK_VERIFY]
        assert dv == []

    def test_evidence_tool_compilation(self):
        items = grade_review_result({}, evidence_tool="compilation")
        assert any(e.source == EvidenceSource.COMPILATION for e in items)

    def test_evidence_tool_plus_joined(self):
        items = grade_review_result({}, evidence_tool="semgrep+joern")
        sources = {e.source for e in items}
        assert EvidenceSource.SEMGREP in sources
        assert EvidenceSource.JOERN in sources

    def test_evidence_tool_plus_joined_no_duplicates(self):
        items = grade_review_result({}, evidence_tool="semgrep+semgrep")
        semgrep = [e for e in items if e.source == EvidenceSource.SEMGREP]
        assert len(semgrep) == 1

    def test_malformed_plus_stamp_not_graded(self):
        assert grade_review_result({}, evidence_tool="semgrep+") == []
        assert grade_review_result({}, evidence_tool="+joern") == []
        assert grade_review_result({}, evidence_tool="semgrep++joern") == []

    def test_cli_namespaced_stamps_grade(self):
        for bare in ("joern", "semgrep", "codeql", "coccinelle", "smt"):
            cli = f"{bare}:cli"
            assert is_tool_evidence(cli), cli
            items = grade_review_result({}, evidence_tool=cli)
            assert len(items) > 0, f"{cli} should grade"

    def test_cli_namespaced_stamps_leave_namespaced_unchanged(self):
        for ns in ("dynamic:sanitizer", "dark_verify:sanitizer-violation", "frida:token-at-sink"):
            assert ":" in ns
            assert is_tool_evidence(ns)


class TestFormatEvidenceChain:
    def test_empty_chain(self):
        assert _format_evidence_chain([]) == ""

    def test_renders_sorted_by_priority(self):
        chain = [
            grade_evidence(EvidenceSource.LLM_INFERRED, "guess"),
            grade_evidence(EvidenceSource.JOERN, "flow"),
        ]
        text = _format_evidence_chain(chain)
        joern_pos = text.index("joern")
        llm_pos = text.index("inferred")
        assert joern_pos < llm_pos

    def test_includes_confidence_tag(self):
        chain = [grade_evidence(EvidenceSource.SEMGREP, "match")]
        text = _format_evidence_chain(chain)
        assert "[HIGH]" in text
        assert "semgrep" in text


class TestIsToolEvidence:
    """is_tool_evidence rejects LLM-hallucinated stamps."""

    def test_canonical_stamps_accepted(self):
        for stamp in VALID_EVIDENCE_TOOLS:
            assert is_tool_evidence(stamp), stamp

    def test_namespaced_composites_accepted(self):
        assert is_tool_evidence("semgrep:rule-123")
        assert is_tool_evidence("critique:prefilter:rule-id")
        assert not is_tool_evidence("smt:path_feasibility")
        assert is_tool_evidence("sarif_cache:hit")
        assert is_tool_evidence("dynamic:sanitizer")
        assert is_tool_evidence("frida:token-at-sink")
        assert is_tool_evidence("dark_verify:sanitizer-violation")

    def test_llm_hallucinations_rejected(self):
        assert not is_tool_evidence("Semgrep")
        assert not is_tool_evidence("CodeQL")
        assert not is_tool_evidence("llm")
        assert not is_tool_evidence("llm-claimed:codeql")

    def test_triage_stamps_are_provenance_not_tool_evidence(self):
        # A 500-token batch glance (or the skip classifier) records
        # which shortcut produced the verdict — it never ran a tool.
        # Blessing it used to short-circuit refutation gates, the G2
        # finding gate, and the promotion alarm.
        assert not is_tool_evidence("triage:batch")
        assert not is_tool_evidence("triage:classifier")
        assert not is_tool_evidence("semgrep+triage:batch")

    def test_plus_joined_multi_tool_accepted(self):
        assert is_tool_evidence("semgrep+joern")
        assert is_tool_evidence("semgrep+joern+codeql")
        assert is_tool_evidence("semgrep:rule-123+joern")

    def test_plus_joined_with_hallucination_rejected(self):
        assert not is_tool_evidence("semgrep+llm")
        assert not is_tool_evidence("Semgrep+joern")

    def test_empty_and_none_rejected(self):
        assert not is_tool_evidence("")
        assert not is_tool_evidence("none")


class TestDetectionVariantFirewall:
    def test_arithmetic_flow_observation_does_not_confirm_a_defect(self, monkeypatch):
        import core.audit.evidence_grade as owner

        stamp = "joern:xf:taint_to_arithmetic"
        assert not is_tool_evidence(stamp)
        assert not is_verification_evidence(stamp)
        monkeypatch.setattr(owner, "_channel_detection_classifier", lambda namespace: None)
        assert not is_tool_evidence(stamp)
        assert not is_verification_evidence(stamp)

    """Detection-grade rule-id variants are corroboration, never full
    tool evidence — for EVERY channel, as classified by the channel's
    own is_detection_rule_id."""

    def test_naming_variants_are_not_tool_evidence(self):
        # fail_open / ptr_lifecycle / lock_region previously slipped
        # the firewall: a lone -naming stamp passed as full evidence.
        for stamp in (
            "fail_open:handler-outcome-naming",
            "fail_open:ignored-return-naming",
            "ptr_lifecycle:stale-alias-naming",
            "lock_region:callback-under-lock-naming",
            "resource_bounds:unbounded-accumulation-naming",
            "release_order:release-before-verify-naming",
        ):
            assert not is_tool_evidence(stamp), stamp

    def test_majority_and_unreceipted_variants_rejected(self):
        for stamp in (
            "consistency:return-check-majority",
            "protocol_state:invariant-violated-unreceipted",
            "protocol_state:dead-state-field",
            "protocol_state:unvalidated-peer-write",
        ):
            assert not is_tool_evidence(stamp), stamp

    def test_full_grade_channel_stamps_still_qualify(self):
        for stamp in (
            "fail_open:handler-outcome",
            "ptr_lifecycle:stale-alias",
            "lock_region:callback-under-lock",
            "consistency:return-check",
            "release_order:release-before-verify",
            "protocol_state:invariant-violated",
        ):
            assert is_tool_evidence(stamp), stamp

    def test_variant_riding_a_receipt_composite_qualifies(self):
        assert is_tool_evidence("smt:check-overflow+ptr_lifecycle:stale-alias-naming")
        assert is_tool_evidence("fail_open:handler-outcome-naming+coccinelle")

    def test_smt_detection_verbs_are_not_tool_evidence(self):
        # Incident regression (openssh instrumented corpus): these
        # stamps backed 88 exported tool_backed findings with 0
        # survivors through /validate — the channel's own role table
        # (sweep._SMT_VERB_ROLES) already classified them detection,
        # but the firewall never consulted it.
        for stamp in (
            "smt:check-oob",
            "smt:check-oob:witness",
            "smt:check-negative-bypass:witness",
            "smt:check-toctou",
            "smt:check-null-propagation",
            "smt:check-null-deref",
            "smt:check-auth-bypass",
            "smt:check-resource-leak",
            "smt:check-early-release",
            "smt:check-lock-domain",
            "smt:check-overflow-to-oob",
            "smt:check-negative-bypass",
            "smt:invariant-preservation",
        ):
            assert not is_tool_evidence(stamp), stamp

    def test_smt_verification_verbs_and_witnesses_qualify(self):
        # Verification-role source arithmetic receipts retain their role;
        # supplied guard models are diagnostic even with concrete values.
        for stamp in (
            "smt:check-overflow",
            "smt:check-overflow:witness",
        ):
            assert is_tool_evidence(stamp), stamp

    def test_bare_joern_reachability_is_not_tool_evidence(self):
        # joern:live / joern:pre_sweep are guard-blind reachability —
        # detection-role at the promotion sites; grading them as
        # sustain-capable evidence here let the same receipt hold an
        # LLM-authored claim against demotion (the trap-flap shape
        # survived only through re-review dice).
        assert not is_tool_evidence("joern:live")
        assert not is_tool_evidence("joern:pre_sweep")

    def test_caller_constraint_presence_cannot_confirm_a_claim(self):
        assert not is_tool_evidence("joern:xf:caller_constraint")
        assert not is_verification_evidence("joern:xf:caller_constraint")

    def test_detection_component_cannot_acquire_confirmation_in_a_composite(self):
        for stamp in ("semgrep:rule-1+joern:xf:caller_constraint",
                      "joern:xf:caller_constraint+semgrep:rule-1"):
            assert is_verification_evidence(stamp)
            chain = grade_review_result({"hypothesis": "candidate"}, stamp)
            assert EvidenceSource.SEMGREP in {entry.source for entry in chain}
            assert EvidenceSource.JOERN not in {entry.source for entry in chain}

    def test_caller_constraint_role_fallback_is_detection_only(self, monkeypatch):
        import core.audit.evidence_grade as owner

        monkeypatch.setattr(owner, "_channel_detection_classifier", lambda namespace: None)
        assert owner._is_detection_variant("joern:xf:caller_constraint")
        assert not is_verification_evidence("joern:xf:caller_constraint")

    def test_joern_verification_stamps_still_qualify(self):
        for stamp in (
            "joern",
            "joern:flow",
            "joern:guard-dominance",
            "joern:taint:parse_header->memcpy",
        ):
            assert is_tool_evidence(stamp), stamp

    def test_joern_live_riding_a_receipt_composite_qualifies(self):
        assert is_tool_evidence("semgrep:rule-1+joern:live")
        assert not is_tool_evidence("joern:live+joern:pre_sweep")

    def test_joern_firewall_matches_channel_classifier(self):
        from core.audit.evidence_grade import _is_detection_variant
        from core.audit.joern_verify import (
            DETECTION_STAMPS,
            is_detection_rule_id,
        )

        for stamp in sorted(DETECTION_STAMPS) + ["joern:flow", "joern"]:
            assert _is_detection_variant(stamp) == \
                is_detection_rule_id(stamp), stamp

    def test_referee_does_not_sustain_on_bare_joern_live(self):
        # The verdict-weight consumer: a prior journal entry whose only
        # receipt is bare reachability must not be graded tool-evidenced
        # (an LLM-only /validate ruling can then demote it).
        from core.audit.feedback import _prior_has_tool_evidence

        class _Entry:
            evidence_tools = ["joern:live"]

        assert _prior_has_tool_evidence(_Entry()) is False

    def test_matches_each_channel_classifier(self):
        """The firewall must agree with every channel's own contract."""
        import importlib

        from core.audit.evidence_grade import _is_detection_variant
        for namespace, mod_name in (
            ("consistency", "core.audit.peer_evidence"),
            ("fail_open", "core.audit.fail_open_verify"),
            ("lock_region", "core.audit.lock_region"),
            ("ptr_lifecycle", "core.audit.ptr_lifecycle"),
            ("release_order", "core.audit.release_order"),
            ("resource_bounds", "core.audit.resource_bounds"),
            ("protocol_state", "core.audit.protocol_state"),
        ):
            mod = importlib.import_module(mod_name)
            suffix = mod.DETECTION_VARIANT_SUFFIX
            variant = f"{namespace}:x{suffix}"
            assert _is_detection_variant(variant) == \
                mod.is_detection_rule_id(variant), variant


class TestSanitizeLlmEvidenceTool:
    """LLM-supplied evidence_tool values must not pass is_tool_evidence."""

    def test_exact_tool_names_namespaced(self):
        for name in ("semgrep", "joern", "codeql", "smt"):
            result = sanitize_llm_evidence_tool(name)
            assert result.startswith("llm-claimed:"), name
            assert not is_tool_evidence(result), name

    def test_llm_self_descriptions_collapsed(self):
        for val in ("llm", "manual review", "code review", "none", "n/a", ""):
            assert sanitize_llm_evidence_tool(val) == ""

    def test_already_prefixed_unchanged(self):
        assert sanitize_llm_evidence_tool("llm-claimed:joern") == "llm-claimed:joern"

    def test_none_input(self):
        assert sanitize_llm_evidence_tool(None) == ""

    def test_whitespace_stripped(self):
        assert sanitize_llm_evidence_tool("  semgrep  ").startswith("llm-claimed:")


class TestProvenanceWrappers:
    """``clean-refuted:<tool>`` wraps a real receipt in promotion
    provenance — the inner stamp decides, on its own merits."""

    def test_wrapped_tool_qualifies(self):
        assert not is_tool_evidence("clean-refuted:smt")
        assert is_tool_evidence("clean-refuted:smt:check-overflow")
        assert is_tool_evidence("clean-refuted:semgrep+joern")

    def test_wrapper_alone_is_not_evidence(self):
        assert not is_tool_evidence("clean-refuted:")
        assert not is_tool_evidence("clean-refuted:llm-claimed:smt")

    def test_wrapped_detection_variant_still_may_not_convict(self):
        # Wrapping must not launder a detection-role stamp into
        # promoting evidence.
        assert not is_tool_evidence("clean-refuted:consistency:x-majority")

    def test_llm_claimed_namespacing_survives_wrapping(self):
        assert not is_tool_evidence(
            sanitize_llm_evidence_tool("clean-refuted:smt"),
        )


class TestLiveProducerNamespaces:
    """Producer namespaces the firewall was missing: genuine pipeline
    stamps (never reachable from raw model output — sanitization
    namespaces those under llm-claimed:) must grade as tool evidence
    instead of tripping the chokepoint demotion + CRITICAL alarm."""

    def test_live_producer_stamps_qualify(self):
        for stamp in (
            "lifecycle",                        # _proactive_validate
            "api_boundary:caller-contract",     # api_boundary.RULE_ID
            "integer_truncation:trunc-assign",  # binary-context sweeps
            "proto_length:len-mismatch",
            "struct_field:field-oob",
            "validate:observed_runtime",        # validate_bridge
            "validate:replayed_crash",
            "validate:confirmed-history",       # findings_export receipt
        ):
            assert is_tool_evidence(stamp), stamp

    def test_llm_claimed_variants_still_rejected(self):
        for stamp in (
            "llm-claimed:lifecycle",
            "llm-claimed:validate:observed_runtime",
            "llm-claimed:insufficient_guard_smt:witness",
        ):
            assert not is_tool_evidence(stamp), stamp


class TestCompositePolicy:
    """'+'-composite judgment: known parts decide; model-authored
    parts poison; unknown pipeline producers are ignored."""

    def test_all_known_namespaces_accepted(self):
        assert not is_tool_evidence("smt:path-feasible")
        assert is_tool_evidence("smt:path-feasible+lifecycle")
        assert is_tool_evidence(
            "api_boundary:caller-contract+integer_truncation:t1",
        )

    def test_mixed_unknown_part_judged_by_known_parts(self):
        # A producer namespace this table hasn't learned yet must not
        # veto the real receipt next to it (the CRITICAL-alarm-on-
        # legitimate-runs shape).
        assert is_tool_evidence("semgrep+future_producer:rule-1")
        assert is_tool_evidence("future_producer:rule-1+joern:flow")
        # ...but unknown parts alone still prove nothing.
        assert not is_tool_evidence("future_producer:rule-1")

    def test_llm_claimed_part_poisons_whole_composite(self):
        # sanitize prefixes the FULL raw model string, so the model
        # wrote "foo+semgrep" — the semgrep part is claim, not receipt.
        assert not is_tool_evidence("llm-claimed:foo+semgrep")
        assert not is_tool_evidence("semgrep+llm-claimed:foo")
        assert not is_tool_evidence("llm-claimed:foo+dynamic:crash")

    def test_miscased_tool_name_poisons(self):
        # Pipeline stamps are lowercase by construction; a miscased
        # spelling is model-authored text.
        assert not is_tool_evidence("Semgrep+joern")
        assert not is_tool_evidence("joern+CodeQL:rule")

    def test_detection_composite_does_not_qualify(self):
        # Multiple namespaces do not establish independent premises.
        assert not is_tool_evidence(
            "consistency:return-check-majority"
            "+fail_open:handler-outcome-naming",
        )
        assert not is_tool_evidence("consistency:return-check-majority")
        # Two variants of ONE namespace are correlated, not
        # independent — never the aggregation shape.
        assert not is_tool_evidence(
            "consistency:return-check-majority"
            "+consistency:flag-mode-majority",
        )


class TestSanitizedCompositeOrdering:
    """A model-claimed multi-tool composite stays claim-tier under
    EVERY sanitize ordering a consumer can apply — and the sanitized
    form stays displayable (never silently dropped).

    sanitize_llm_evidence_tool is applied whole-string by some
    consumers and per-"+"-part by others, and downstream code
    re-splits and re-joins stamps. No ordering of those operations may
    launder the claim back to verification grade: the prefix-lead
    rule, the claim-tail break, and the contaminated-composite rule
    each close one ordering, and these pins hold all three shut.
    """

    # A claim whose text names a genuine verification receipt plus a
    # detection variant — raw, the receipt part would qualify.
    CLAIMED_MIXED = "smt:check-overflow+consistency:return-check-majority"
    # Historical aggregation-shaped claims remain non-verification.
    CLAIMED_AGGREGATION = (
        "consistency:return-check-majority"
        "+fail_open:handler-outcome-naming"
    )

    def test_raw_shapes_would_qualify(self):
        # Control: the pins below prove sanitization is what demotes
        # these composites, not that the spellings were worthless.
        assert is_verification_evidence(self.CLAIMED_MIXED)
        assert not is_verification_evidence(self.CLAIMED_AGGREGATION)

    def test_whole_string_sanitize_never_verifies(self):
        for raw in (self.CLAIMED_MIXED, self.CLAIMED_AGGREGATION):
            sanitized = sanitize_llm_evidence_tool(raw)
            assert not is_verification_evidence(sanitized)
            assert not is_tool_evidence(sanitized)
            # Displayable, not dropped: the claim text survives under
            # the llm-claimed: namespace.
            assert sanitized == f"llm-claimed:{raw}"

    def test_per_part_sanitize_never_verifies(self):
        for raw in (self.CLAIMED_MIXED, self.CLAIMED_AGGREGATION):
            sanitized = "+".join(
                p for p in (
                    sanitize_llm_evidence_tool(part.strip())
                    for part in raw.split("+")
                ) if p
            )
            assert not is_verification_evidence(sanitized)
            assert not is_tool_evidence(sanitized)
            assert all(
                part.startswith("llm-claimed:")
                for part in sanitized.split("+")
            )

    def test_resplit_reorder_never_verifies(self):
        # A consumer that splits a whole-string-sanitized stamp on "+"
        # and re-joins in any order must not surface an un-prefixed
        # tail part ahead of the claim marker.
        for raw in (self.CLAIMED_MIXED, self.CLAIMED_AGGREGATION):
            parts = sanitize_llm_evidence_tool(raw).split("+")
            reordered = "+".join(reversed(parts))
            assert not is_verification_evidence(reordered)
            # And the individual tail parts earn nothing alone.
            for part in parts:
                if not part.startswith("llm-claimed:"):
                    assert not is_verification_evidence(part)

    def test_genuine_receipt_before_claim_marker_still_verifies(self):
        # The documented evidence-combine shape stays open: a PIPELINE
        # receipt joined ahead of a sanitized claim keeps its status.
        assert is_verification_evidence(
            "smt:check-overflow+llm-claimed:smt",
        )


class TestCompositePoisonParity:
    """A composite ``is_tool_evidence`` rejects as model-authored must
    never carry the strictly greater merge-tie authority of
    ``is_verification_evidence``.

    Before the ``_poisons_verification`` pre-scan, receipt iteration
    judged each ``+``-part on its own, so a poisoned composite
    ("semgrep+manual", "frida:token-at-sink+triage:batch") failed
    receipt admission yet still broke merge ties. No pipeline producer
    mints these shapes — the promotion alarm stays quiet on legitimate
    runs — so only laundered stamps lose anything here.
    """

    _POISONED = (
        # _POISON_NAMESPACES next to a genuine receipt.
        "semgrep+triage:batch",
        "frida:token-at-sink+triage:batch",
        "semgrep+git_history",
        # _LLM_ONLY_EVIDENCE vocabulary next to a genuine receipt.
        "semgrep+manual",
        "frida:token-at-sink+llm",
        # Empty part: pipeline joins never emit one — malformed,
        # model-shaped text.
        "semgrep+",
        "frida:token-at-sink+",
        "+semgrep",
        # Miscased spelling of a known receipt.
        "frida:token-at-sink+Semgrep",
        "joern+CodeQL:rule",
    )

    def test_poisoned_composites_fail_both_predicates(self):
        for stamp in self._POISONED:
            assert not is_tool_evidence(stamp), stamp
            assert not is_verification_evidence(stamp), stamp
            assert list(iter_verification_receipts(stamp)) == [], stamp

    def test_merge_tiebreak_chokepoint_rejects_poisoned_composites(self):
        from core.audit.pipeline import _is_verification_evidence
        for stamp in self._POISONED:
            assert not _is_verification_evidence(stamp), stamp

    def test_evidence_combine_shape_keeps_verification(self):
        # The one documented shape where verif > tool is deliberate:
        # a genuine receipt joined AHEAD of a sanitized model claim.
        # The pre-scan must stop at the claim marker — everything
        # after it is the claim's own text, not independent parts.
        for stamp in (
            "smt:check-overflow:witness+llm-claimed:smt",
            "smt:check-overflow+llm-claimed:smt+manual",
            "smt:check-overflow+llm-claimed:smt+triage:batch",
        ):
            assert is_verification_evidence(stamp), stamp

    def test_clean_and_unknown_composites_keep_verification(self):
        # Unknown producer namespaces stay ignored, never poisonous —
        # the CRITICAL-alarm-on-legitimate-runs shape must not return.
        for stamp in (
            "semgrep+joern",
            "frida:token-at-sink+semgrep",
            "semgrep+future_producer:rule-1",
            "clean-refuted:smt:check-overflow:witness",
        ):
            assert is_verification_evidence(stamp), stamp


class TestNonMechanicalLead:
    """The lead rule ('a stamp whose FIRST part is non-mechanical is
    never verification') judges the first part the way the per-part
    loop judges every part — stripped and lowercased. Testing the raw
    string let a single leading space or a miscased marker slip the
    lead past the rule, after which the loop skipped the prefilter
    part and admitted the receipt behind it."""

    @pytest.mark.parametrize("stamp", [
        "prefilter:x+semgrep",
        " prefilter:x+semgrep",
        "\tprefilter:x+semgrep",
        "\N{NO-BREAK SPACE}prefilter:x+semgrep",
        "Prefilter:x+semgrep",
        " llm-claimed:smt+semgrep",
        "LLM-Claimed:smt+semgrep",
    ])
    def test_non_mechanical_lead_never_verifies(self, stamp):
        assert not is_verification_evidence(stamp), stamp
        assert list(iter_verification_receipts(stamp)) == [], stamp

    def test_receipt_lead_keeps_verification(self):
        # The rule binds the LEAD only: a receipt-led stamp with a
        # later prefilter part stays admitted.
        assert is_verification_evidence("semgrep+prefilter:x")


class TestProducerStampClosure:
    """Mechanical closure of pipeline evidence_tool producers against
    the evidence-grade firewall.

    Every stamp a pipeline producer can commit on a ``finding``-status
    outcome must satisfy ``is_tool_evidence`` — a producer outside the
    registry fires the CRITICAL promotion alarm on legitimate runs and
    is demoted at export (the same enumeration-boundary shape has now
    produced firewall gaps twice). The sweep enumerates the real
    producers from source: constructor keywords, promotion/stamp
    helpers, and attribute assignments, resolving function-local
    constant bindings (including paired ``status, stamp = ...`` tuple
    assigns, so a stamp only ever committed with a non-``finding``
    status is not a violation)."""

    _AUDIT_ROOT = Path(__file__).resolve().parents[1]

    # Stamps a producer deliberately commits only on demotable /
    # non-finding outcomes, keyed to the ONLY modules (paths relative
    # to core/audit) allowed to write them. The exemption is
    # per-producer, not per-spelling: a second writer of the same
    # stamp fails the census even though the spelling is listed, so
    # the behavioral guarantee stays attached to the audited
    # chokepoint. Additions require a behavioral test proving the
    # stamp never rides a "finding" status at the named producer.
    #
    # dynamic:exception — detection role in the exact-spelling
    # registry; its single producer
    # (core.audit.dynamic_sweep.apply_dynamic_stamp, the chokepoint
    # the orchestrator's dynamic-validation seam calls) routes
    # finding → suspicious in the same step as the stamp. Behavioral
    # proof against the LIVE chokepoint:
    # test_dynamic_sweep_forgery.py (exception-grade cases assert
    # status == "suspicious" after stamping).
    _DELIBERATELY_DEMOTABLE: dict = {
        "dynamic:exception": ("dynamic_sweep.py",),
    }

    @classmethod
    def _deliberately_demotable(cls, loc, stamp) -> bool:
        modules = cls._DELIBERATELY_DEMOTABLE.get(stamp, ())
        return any(str(loc).startswith(f"{m}:") for m in modules)

    @classmethod
    def _modules(cls):
        import ast as _ast

        for path in sorted(cls._AUDIT_ROOT.rglob("*.py")):
            parts = path.relative_to(cls._AUDIT_ROOT).parts
            if "tests" in parts or "scripts" in parts:
                continue
            source = path.read_text()
            tree = _ast.parse(source)
            # Keep checking every module's syntax, but avoid walking modules
            # that cannot contain a producer recognized by either census.
            # Python normalizes identifiers, including attributes/keywords,
            # so an ASCII-only prefilter would miss equivalent spellings.
            normalized = unicodedata.normalize("NFKC", source)
            if any(name in normalized for name in (
                "evidence_tool", "_promote_outcome", "_stamp_evidence",
            )):
                yield path, tree

    @pytest.mark.parametrize("source", [
        'outcome.evidence_tool = "semgrep"',
        'emit(status="finding", evidence_tool="semgrep")',
        '_promote_outcome(outcome, "semgrep")',
        '_stamp_evidence(outcome, "semgrep")',
        'outcome.ｅｖｉｄｅｎｃｅ_ｔｏｏｌ = "semgrep"',
        'emit(status="finding", ｅｖｉｄｅｎｃｅ_ｔｏｏｌ="semgrep")',
        '_ｓｔａｍｐ_ｅｖｉｄｅｎｃｅ(outcome, "semgrep")',
    ], ids=["attribute", "keyword", "promotion", "stamp", "unicode-attribute",
            "unicode-keyword", "unicode-stamp"])
    def test_module_filter_retains_producer_spellings(self, tmp_path, monkeypatch, source):
        path = tmp_path / "producer.py"
        path.write_text(source)
        monkeypatch.setattr(type(self), "_AUDIT_ROOT", tmp_path)
        assert [p for p, _tree in self._modules()] == [path]

    def test_unrelated_modules_do_not_reach_producer_walks(self, tmp_path, monkeypatch):
        (tmp_path / "unrelated.py").write_text("def unrelated():\n    return 1\n")
        monkeypatch.setattr(type(self), "_AUDIT_ROOT", tmp_path)
        assert list(self._modules()) == []

    def test_unrelated_module_syntax_is_still_checked(self, tmp_path, monkeypatch):
        (tmp_path / "broken.py").write_text("def broken(\n")
        monkeypatch.setattr(type(self), "_AUDIT_ROOT", tmp_path)
        with pytest.raises(SyntaxError):
            list(self._modules())

    @staticmethod
    def _scopes(tree):
        """Yield (scope_node, body_statements) for the module and each
        function, so constant resolution stays function-local."""
        import ast as _ast

        yield tree, tree.body
        for node in _ast.walk(tree):
            if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                yield node, node.body

    @staticmethod
    def _scope_local_nodes(scope_node):
        """Walk scope_node's subtree WITHOUT descending into nested
        scopes (functions, classes, lambdas): a class-body field
        default like ``evidence_tool: str = ""`` is a binding in the
        CLASS namespace, not the module's — letting it leak into the
        module pass resolves unrelated function-local Names against
        it and fabricates violations.

        The narrowing loses cross-scope resolution (a call reading a
        closure variable bound in an enclosing function is no longer
        resolved), which is the documented trade: scope-local truth
        over an over-approximation that manufactures bindings no
        producer ever commits."""
        import ast as _ast

        _NESTED = (
            _ast.FunctionDef, _ast.AsyncFunctionDef,
            _ast.ClassDef, _ast.Lambda,
        )
        stack = list(_ast.iter_child_nodes(scope_node))
        while stack:
            node = stack.pop()
            yield node
            if not isinstance(node, _NESTED):
                stack.extend(_ast.iter_child_nodes(node))

    @classmethod
    def _local_bindings(cls, scope_node):
        """name -> set of str constants assigned in this scope, plus
        the list of paired tuple-assign bindings ({name: const|None}).

        Nested scopes are pruned via ``_scope_local_nodes``: a
        class-level assignment is a field/attribute default (e.g. a
        dataclass's ``evidence_tool: str = ""``), not a binding of
        the like-named LOCAL at a producer call site — resolving it
        minted a phantom empty stamp for a call whose actual argument
        is a runtime-computed local. Nothing real is lost to the
        prune: a class attribute used at a call site is an
        ``Attribute`` node (never a bare ``Name``), and nested
        functions still get their own scope pass via ``_scopes``.
        """
        import ast as _ast

        consts: dict = {}
        pairs: list = []
        for node in cls._scope_local_nodes(scope_node):
            if isinstance(node, _ast.Assign):
                for target in node.targets:
                    if (
                        isinstance(target, _ast.Tuple)
                        and isinstance(node.value, _ast.Tuple)
                        and len(target.elts) == len(node.value.elts)
                        and all(isinstance(t, _ast.Name) for t in target.elts)
                    ):
                        pair = {}
                        for t, v in zip(target.elts, node.value.elts):
                            val = (
                                v.value
                                if isinstance(v, _ast.Constant)
                                and isinstance(v.value, str) else None
                            )
                            pair[t.id] = val
                            if val is not None:
                                consts.setdefault(t.id, set()).add(val)
                        pairs.append(pair)
                    elif isinstance(target, _ast.Name) and isinstance(
                        node.value, _ast.Constant,
                    ) and isinstance(node.value.value, str):
                        consts.setdefault(target.id, set()).add(
                            node.value.value,
                        )
            elif isinstance(node, _ast.AnnAssign) and isinstance(
                node.target, _ast.Name,
            ) and isinstance(node.value, _ast.Constant) and isinstance(
                node.value.value, str,
            ):
                consts.setdefault(node.target.id, set()).add(
                    node.value.value,
                )
        return consts, pairs

    @classmethod
    def _finding_stamps(cls):
        """Enumerate (location, stamp) for every constant-resolvable
        stamp a producer can commit alongside status="finding"."""
        import ast as _ast

        found: list = []
        call_sites = 0
        for path, tree in cls._modules():
            rel = path.relative_to(cls._AUDIT_ROOT)
            for scope, _body in cls._scopes(tree):
                consts, pairs = cls._local_bindings(scope)
                for node in _ast.walk(scope):
                    if not isinstance(node, _ast.Call):
                        continue
                    kw = {k.arg: k.value for k in node.keywords if k.arg}
                    fn = node.func
                    fn_name = (
                        fn.id if isinstance(fn, _ast.Name)
                        else fn.attr if isinstance(fn, _ast.Attribute)
                        else ""
                    )
                    # Promotion / stamping helpers: the tool argument
                    # becomes the receipt of a finding-status outcome.
                    if fn_name in ("_promote_outcome", "_stamp_evidence"):
                        args = list(node.args)
                        tool = args[1] if len(args) > 1 else kw.get("tool")
                        if isinstance(tool, _ast.Constant) and isinstance(
                            tool.value, str,
                        ):
                            found.append((f"{rel}:{node.lineno}", tool.value))
                        elif isinstance(tool, _ast.JoinedStr) and tool.values:
                            first = tool.values[0]
                            if isinstance(first, _ast.Constant):
                                # A prefixed receipt: the prefix must be
                                # a known namespace or a provenance
                                # wrapper (judged at runtime on the
                                # wrapped receipt).
                                found.append((
                                    f"{rel}:{node.lineno}",
                                    ("prefix", str(first.value)),
                                ))
                        continue
                    if "evidence_tool" not in kw or "status" not in kw:
                        continue
                    call_sites += 1
                    status_node, ev_node = kw["status"], kw["evidence_tool"]

                    def _resolve(n):
                        if isinstance(n, _ast.Constant) and isinstance(
                            n.value, str,
                        ):
                            return {n.value}, None
                        if isinstance(n, _ast.Name):
                            return set(consts.get(n.id, ())), n.id
                        return set(), None

                    status_vals, status_name = _resolve(status_node)
                    ev_vals, ev_name = _resolve(ev_node)
                    if "finding" not in status_vals:
                        continue
                    if status_name and ev_name:
                        # Paired tuple assigns bind status and stamp
                        # together — only stamps paired with "finding"
                        # are commitments the firewall must accept.
                        paired = [
                            p for p in pairs
                            if status_name in p and ev_name in p
                        ]
                        if paired:
                            for p in paired:
                                if p[status_name] == "finding" and p[
                                    ev_name
                                ] is not None:
                                    found.append((
                                        f"{rel}:{node.lineno}", p[ev_name],
                                    ))
                            continue
                    for stamp in ev_vals:
                        found.append((f"{rel}:{node.lineno}", stamp))
        return found, call_sites

    # Full AST parse + producer-site walk of every core/audit runtime
    # module with function-local constant resolution — genuinely heavy;
    # over the fast tier's budget. The attribute-writer sibling keeps a
    # sweep of the same closure in the default tier.
    @pytest.mark.slow
    def test_every_finding_producer_stamp_passes_the_firewall(self):
        from core.audit.evidence_grade import (
            _PROVENANCE_WRAPPERS,
            _TOOL_NAMESPACES,
        )

        found, call_sites = self._finding_stamps()
        # Non-vacuity: the sweep must actually see the producer
        # surface (helper literals and constructor sites both exist).
        assert call_sites >= 3, "sweep no longer sees producer calls"
        assert len(found) >= 2, "sweep no longer resolves any stamps"
        violations = []
        for loc, stamp in found:
            if isinstance(stamp, tuple):  # ("prefix", value)
                prefix = stamp[1]
                ns = prefix.split(":", 1)[0]
                if ns not in _TOOL_NAMESPACES and not any(
                    prefix.startswith(w) or w.startswith(prefix)
                    for w in _PROVENANCE_WRAPPERS
                ):
                    violations.append((loc, prefix))
                continue
            if self._deliberately_demotable(loc, stamp):
                continue
            if not is_tool_evidence(stamp):
                violations.append((loc, stamp))
        assert not violations, (
            "finding-status producers commit stamps the evidence-grade "
            f"firewall rejects (CRITICAL-alarm + export demotion): "
            f"{violations}"
        )

    def test_class_field_default_does_not_bind_at_module_scope(self):
        """Regression: the module pass once collected bindings with a
        full-subtree walk, so a dataclass field default (class-body
        ``evidence_tool: str = ""``) bound as a module constant and
        resolved an unrelated function-local ``evidence_tool`` Name to
        "" — fabricating a receipt-less stamp at a producer whose
        runtime value is a joined tool list."""
        import ast as _ast
        import textwrap

        tree = _ast.parse(textwrap.dedent('''
            MOD_TOOL = "joern"

            class Outcome:
                evidence_tool: str = ""
                other = "llm"

            def producer(entry):
                evidence_tool = "+".join(entry.tools)
                emit(status="finding", evidence_tool=evidence_tool)

            def local_producer():
                local_tool = "semgrep"
                emit(status="finding", evidence_tool=local_tool)
        '''))
        consts, _pairs = self._local_bindings(tree)
        assert consts.get("MOD_TOOL") == {"joern"}
        assert "evidence_tool" not in consts
        assert "other" not in consts
        funcs = {
            n.name: n for n in _ast.walk(tree)
            if isinstance(n, _ast.FunctionDef)
        }
        fconsts, _ = self._local_bindings(funcs["local_producer"])
        assert fconsts.get("local_tool") == {"semgrep"}

    @pytest.mark.wall_budget(30)  # Deliberate AST census over the full audit runtime tree.
    def test_attribute_stamp_writers_pass_the_firewall(self):
        """Promotion paths that stamp via ``outcome.evidence_tool = X``
        (dynamic sweep, dark-verify) — every constant they can write
        must be firewall-known or deliberately demotable."""
        import ast as _ast

        found = []
        for path, tree in self._modules():
            rel = path.relative_to(self._AUDIT_ROOT)
            for node in _ast.walk(tree):
                if not isinstance(node, _ast.Assign):
                    continue
                for target in node.targets:
                    if (
                        isinstance(target, _ast.Attribute)
                        and target.attr == "evidence_tool"
                        and isinstance(node.value, _ast.Constant)
                        and isinstance(node.value.value, str)
                        and node.value.value
                    ):
                        found.append(
                            (f"{rel}:{node.lineno}", node.value.value),
                        )
        assert found, "sweep no longer sees attribute stamp writers"
        violations = [
            (loc, stamp) for loc, stamp in found
            if not self._deliberately_demotable(loc, stamp)
            and not is_tool_evidence(stamp)
        ]
        assert not violations, (
            "attribute stamp writers emit firewall-rejected stamps: "
            f"{violations}"
        )

    def test_demotable_exemption_is_per_producer(self):
        """The hatch names the chokepoint, not just the spelling: a
        SECOND writer of a demotable stamp (e.g. the orchestrator
        re-inlining the exception stamp without the demotion) must
        fail the census even though the spelling is listed."""
        assert self._deliberately_demotable(
            "dynamic_sweep.py:1", "dynamic:exception")
        assert not self._deliberately_demotable(
            "orchestrator.py:4675", "dynamic:exception")
        assert not self._deliberately_demotable(
            "dynamic_sweep_extra.py:1", "dynamic:exception")
        assert not self._deliberately_demotable(
            "dynamic_sweep.py:1", "dynamic:not-observed")


class TestStampPartOrderClosure:
    """Mechanical closure of stamp-part consumers against positional
    trust.

    ``is_verification_evidence`` stops scanning at the first
    ``llm-claimed:`` part — everything after the claim marker is
    quarantined by POSITION in the composite. A consumer that splits an
    ``evidence_tool`` composite on ``"+"`` and sorts, set-dedups, or
    otherwise re-orders the parts before rejoining could surface a
    quarantined tail part ahead of the claim marker and mint
    verification grade from a model claim. This census enumerates every
    runtime ``.split("+")`` site under core/ and packages/ and asserts
    none feeds ``sorted()``/``set()``/``frozenset()``/``reversed()``
    (or an in-place ``.sort()``, or a set-shaped comprehension) into a
    ``"+".join``. Order-preserving rejoins (plain lists, strip
    comprehensions, generator expressions) stay open — only re-ordering
    shapes are violations.
    """

    _REPO_ROOT = Path(__file__).resolve().parents[3]
    _REORDERERS = ("sorted", "set", "frozenset", "reversed")

    @classmethod
    def _runtime_modules(cls):
        for top in ("core", "packages"):
            for path in sorted((cls._REPO_ROOT / top).rglob("*.py")):
                parts = path.relative_to(cls._REPO_ROOT).parts
                if "tests" in parts or "scripts" in parts:
                    continue
                yield path

    @staticmethod
    def _scopes(tree):
        import ast as _ast

        yield tree
        for node in _ast.walk(tree):
            if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                yield node

    @staticmethod
    def _scope_nodes(scope_node):
        """Walk *scope_node* without descending into nested scopes
        (same per-scope narrowing as TestProducerStampClosure)."""
        import ast as _ast

        for child in _ast.iter_child_nodes(scope_node):
            if isinstance(child, (
                _ast.FunctionDef, _ast.AsyncFunctionDef,
                _ast.ClassDef, _ast.Lambda,
            )):
                continue
            yield child
            yield from TestStampPartOrderClosure._scope_nodes(child)

    @classmethod
    def _is_split_call(cls, node) -> bool:
        import ast as _ast

        return (
            isinstance(node, _ast.Call)
            and isinstance(node.func, _ast.Attribute)
            and node.func.attr == "split"
            and len(node.args) >= 1
            and isinstance(node.args[0], _ast.Constant)
            and node.args[0].value == "+"
        )

    @classmethod
    def _is_parts_expr(cls, node, parts_names: set) -> bool:
        """Expression yielding split-on-plus parts (order preserved)."""
        import ast as _ast

        if cls._is_split_call(node):
            return True
        if isinstance(node, _ast.Name):
            return node.id in parts_names
        if isinstance(node, (_ast.ListComp, _ast.GeneratorExp)):
            return any(
                cls._is_parts_expr(g.iter, parts_names)
                for g in node.generators
            )
        if (
            isinstance(node, _ast.Call)
            and isinstance(node.func, _ast.Name)
            and node.func.id in ("list", "tuple")
        ):
            return bool(node.args) and cls._is_parts_expr(
                node.args[0], parts_names,
            )
        return False

    @classmethod
    def _is_reordered_parts(
        cls, node, parts_names: set, reorder_names: set,
    ) -> bool:
        """Expression yielding split parts in a DIFFERENT order."""
        import ast as _ast

        if isinstance(node, _ast.Name):
            return node.id in reorder_names
        if (
            isinstance(node, _ast.Call)
            and isinstance(node.func, _ast.Name)
            and node.func.id in cls._REORDERERS
        ):
            return bool(node.args) and cls._is_parts_expr(
                node.args[0], parts_names,
            )
        if isinstance(node, _ast.SetComp):
            return any(
                cls._is_parts_expr(g.iter, parts_names)
                for g in node.generators
            )
        return False

    @classmethod
    def _scope_violations(cls, scope, rel) -> tuple:
        import ast as _ast

        nodes = list(cls._scope_nodes(scope))
        split_sites = sum(1 for n in nodes if cls._is_split_call(n))
        parts_names: set = set()
        reorder_names: set = set()
        # Two passes give one-hop transitivity (parts -> alias ->
        # reordered alias) without a full fixpoint.
        for _ in range(2):
            for node in nodes:
                target = None
                if isinstance(node, _ast.Assign) and len(
                    node.targets,
                ) == 1 and isinstance(node.targets[0], _ast.Name):
                    target = node.targets[0].id
                elif isinstance(node, _ast.AnnAssign) and isinstance(
                    node.target, _ast.Name,
                ) and node.value is not None:
                    target = node.target.id
                if target is None:
                    continue
                if cls._is_parts_expr(node.value, parts_names):
                    parts_names.add(target)
                elif cls._is_reordered_parts(
                    node.value, parts_names, reorder_names,
                ):
                    reorder_names.add(target)
        violations = []
        for node in nodes:
            if not isinstance(node, _ast.Call):
                continue
            fn = node.func
            if not isinstance(fn, _ast.Attribute):
                continue
            if (
                fn.attr == "join"
                and isinstance(fn.value, _ast.Constant)
                and fn.value.value == "+"
                and node.args
                and cls._is_reordered_parts(
                    node.args[0], parts_names, reorder_names,
                )
            ):
                violations.append((
                    f"{rel}:{node.lineno}",
                    "re-ordered split('+') parts rejoined with '+'",
                ))
            elif (
                fn.attr == "sort"
                and isinstance(fn.value, _ast.Name)
                and fn.value.id in parts_names
            ):
                violations.append((
                    f"{rel}:{node.lineno}",
                    "in-place sort of split('+') parts",
                ))
        return violations, split_sites

    @staticmethod
    def _has_split_separator(text: str) -> bool:
        import ast as _ast
        import io
        import tokenize

        if '.split("+")' in text or ".split('+')" in text:
            return True
        # A one-character constant has one nonempty literal token. Remove
        # escaped physical newlines before checking its possible spellings;
        # tokenisation and AST analysis still consume the original source.
        literal_text = text.replace("\\\n", "")
        if not any(spelling in literal_text for spelling in (
            '"+"', "'+'", r"\x2b", r"\x2B", r"\u002b", r"\u002B",
            r"\U0000002b", r"\U0000002B", r"\53", r"\053", r"\N{",
        )):
            return False
        if re.search(r"\bsplit\b", unicodedata.normalize("NFKC", literal_text)) is None:
            return False
        previous = ""
        state = None
        try:
            for token in tokenize.generate_tokens(io.StringIO(text).readline):
                if token.type in (tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE):
                    continue
                if state == "function":
                    if token.string == "(":
                        state = "argument"
                    elif token.string != ")":
                        state = None
                elif state == "argument":
                    if token.type == tokenize.STRING:
                        if _ast.literal_eval(token.string) == "+":
                            return True
                    elif token.string != "(":
                        state = None
                if (previous == "." and token.type == tokenize.NAME
                        and unicodedata.normalize("NFKC", token.string) == "split"):
                    state = "function"
                previous = token.string
        except (tokenize.TokenError, SyntaxError, ValueError):
            # Let the full parser handle malformed source and literals.
            return True
        return False

    @classmethod
    def _census(cls) -> tuple:
        import ast as _ast

        violations: list = []
        split_sites = 0
        for path in cls._runtime_modules():
            text = path.read_text(encoding="utf-8", errors="replace")
            # The AST accepts whitespace, escaped separators and NFKC
            # attribute names. Text filtering must admit all those forms.
            if not cls._has_split_separator(text):
                continue
            rel = path.relative_to(cls._REPO_ROOT)
            for scope in cls._scopes(_ast.parse(text)):
                v, s = cls._scope_violations(scope, rel)
                violations.extend(v)
                split_sites += s
        return violations, split_sites

    @pytest.mark.parametrize("splitter", [
        'ev.split ("+")',
        'ev.split(\n    "+"\n)',
        r'ev.split("\x2b")',
        r'ev.split("\N{PLUS SIGN}")',
        'ev.ｓｐｌｉｔ("+")',
        'ev.split("" "+")',
        'ev.split("' + "\\\n" + '+")',
        '(ev.split)("+")',
        '(ev. # fixture formatting\nsplit("+"))',
        r'ev.split("\53")',
        r'ev.split("\053")',
        r'ev.split("\u002b")',
        r'ev.split("\U0000002B")',
        'ev.split("""+""")',
    ], ids=["spaced", "multiline", "hex-separator", "named-separator", "nfkc-name",
            "adjacent-literals", "continued-literal", "parenthesised-method", "comment-gap",
            "short-octal", "long-octal", "short-unicode", "long-unicode", "triple-quoted"])
    def test_census_admits_ast_split_spellings(self, tmp_path, splitter):
        path = tmp_path / "consumer.py"

        class FixtureCensus(TestStampPartOrderClosure):
            _REPO_ROOT = tmp_path

            @classmethod
            def _runtime_modules(cls):
                return [path]

        for reordered in (False, True):
            parts = f"sorted({splitter})" if reordered else splitter
            path.write_text(f"def f(ev):\n    return '+'.join({parts})\n", encoding="utf-8")
            violations, split_sites = FixtureCensus._census()
            assert split_sites == 1
            assert bool(violations) is reordered

    def test_no_runtime_consumer_reorders_stamp_parts(self):
        violations, split_sites = self._census()
        # Non-vacuity: the census must actually see the consumer
        # surface (evidence_grade, llm_review, orchestrator, export
        # all split composites today).
        assert split_sites >= 10, (
            "census no longer sees split('+') consumer sites"
        )
        assert not violations, (
            "stamp-part consumers re-order '+'-joined parts before "
            "rejoining — part order is load-bearing (the first "
            "llm-claimed: part quarantines everything after it): "
            f"{violations}"
        )

    def test_detector_catches_reorder_shapes(self):
        import ast as _ast

        bad_snippets = (
            'def f(ev):\n'
            '    return "+".join(sorted(ev.split("+")))\n',

            'def f(ev):\n'
            '    return "+".join(set(ev.split("+")))\n',

            'def f(ev):\n'
            '    parts = [p.strip() for p in ev.split("+")]\n'
            '    ordered = sorted(parts)\n'
            '    return "+".join(ordered)\n',

            'def f(ev):\n'
            '    parts = ev.split("+")\n'
            '    parts.sort()\n'
            '    return "+".join(parts)\n',

            'def f(ev):\n'
            '    return "+".join({p.strip() for p in ev.split("+")})\n',
        )
        for snippet in bad_snippets:
            hits = [
                v
                for scope in self._scopes(_ast.parse(snippet))
                for v in self._scope_violations(scope, "synthetic.py")[0]
            ]
            assert hits, f"detector missed a reorder shape:\n{snippet}"

    def test_detector_ignores_order_preserving_consumers(self):
        import ast as _ast

        ok_snippets = (
            # Fresh collections (not split parts) may sort freely.
            'def f(a, b):\n'
            '    return "+".join(sorted({a, b}))\n',

            # Order-preserving rejoin of split parts.
            'def f(ev):\n'
            '    parts = ev.split("+")\n'
            '    return "+".join(parts)\n',

            # The documented strip-and-rejoin hygiene shape.
            'def f(ev):\n'
            '    return "+".join(p.strip() for p in ev.split("+"))\n',
        )
        for snippet in ok_snippets:
            hits = [
                v
                for scope in self._scopes(_ast.parse(snippet))
                for v in self._scope_violations(scope, "synthetic.py")[0]
            ]
            assert not hits, f"detector over-flags a benign shape:\n{snippet}"


@pytest.mark.parametrize("stamp", [
    "smt", "clean-refuted:smt", "clean-refuted:clean-refuted:smt",
    "smt+smt:check-oob", "smt+ptr_lifecycle:stale-alias-naming",
])
def test_unqualified_smt_receipts_do_not_verify(stamp):
    assert not is_tool_evidence(stamp)
    assert not is_verification_evidence(stamp)
    assert grade_review_result({}, evidence_tool=stamp) == []


@pytest.mark.parametrize("stamp", [
    "smt:check-overflow", "smt:check-array-bounds",
    "clean-refuted:smt:check-overflow", "smt+codeql:dataflow",
])
def test_source_receipts_survive_bare_smt_retirement(stamp):
    assert is_tool_evidence(stamp)
    assert is_verification_evidence(stamp)
    if not stamp.startswith("clean-refuted:"):
        assert grade_review_result({}, evidence_tool=stamp)


def test_unqualified_smt_is_not_classifier_fallback_evidence(monkeypatch):
    import core.audit.evidence_grade as module

    monkeypatch.setattr(module, "_channel_detection_classifier", lambda _: None)
    assert not is_tool_evidence("smt")
    assert not is_tool_evidence("clean-refuted:smt")
    assert is_tool_evidence("smt:check-overflow")
