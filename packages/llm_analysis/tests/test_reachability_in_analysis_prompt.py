"""Tests for reachability evidence surfacing in the analysis prompt (C1).

Pre-C1 the analysis prompt rendered only ``priority="high"`` from the
metadata. The reachability pre-pass enriches every checklist function
with priority/priority_reason/caller_count_*/direct_caller_names — all
invisible to the LLM analysis prompt that decides is_exploitable.

C1 surfaces this data:
  * NOT_CALLED (priority=low) becomes a "Verdict: NOT_CALLED" line.
  * REACHABLE-via-decorator (priority_reason=framework_callable) and
    REACHABLE-via-registration-call (priority_reason=
    registered_via_call) become explicit "Verdict: REACHABLE via X" lines.
  * Caller counts (direct/transitive/uncertain) become a summary line.
  * Direct caller names become a comma-separated list (capped at 10).

No verdict mutation; this is information-only. The matching system-
prompt section ("REACHABILITY ENGAGEMENT") tells the LLM how to
integrate the data into its is_exploitable reasoning.
"""

from __future__ import annotations

from packages.llm_analysis.prompts.analysis import (
    _format_metadata_for_block,
    _format_reachability_block,
)


# ---------------------------------------------------------------------------
# Verdict line surfaces priority + reason
# ---------------------------------------------------------------------------


class TestVerdictLine:
    def test_priority_low_renders_not_called(self):
        out = _format_reachability_block({
            "priority": "low",
            "priority_reason": "reachability:not_called",
        })
        assert "Verdict: NOT_CALLED" in out
        assert "reachability:not_called" in out

    def test_priority_low_default_reason(self):
        out = _format_reachability_block({"priority": "low"})
        assert "Verdict: NOT_CALLED" in out
        assert "no callers in project" in out

    def test_function_missing_from_the_binary_is_context_beside_a_verdict(self):
        note = "BINARY_ORACLE_ABSENT"
        absent = {"binary_oracle": {"classification": "absent", "binaries": [{"tier": "full"}]}}
        assert note in _format_reachability_block(absent)
        both = _format_reachability_block({**absent, "priority": "low"})
        assert note in both and "Verdict: NOT_CALLED" in both
        assert note not in _format_reachability_block(
            {"binary_oracle": {"classification": "present", "binaries": [{"tier": "full"}]}})
        assert note not in _format_reachability_block(
            {"binary_oracle": {"classification": "absent", "binaries": [{"tier": "symbol_only"}]}})

    def test_framework_callable_reason_renders_reachable(self):
        out = _format_reachability_block({
            "priority_reason": "reachability:framework_callable",
        })
        assert "Verdict: REACHABLE" in out
        assert "framework decorator dispatch" in out

    def test_registered_via_call_reason_renders_reachable(self):
        out = _format_reachability_block({
            "priority_reason": "reachability:registered_via_call",
        })
        assert "Verdict: REACHABLE" in out
        assert "registration call" in out
        assert "handler passed as argument" in out

    def test_module_aborts_renders_distinct_verdict(self):
        # S4: a whole-file load abort gets its own verdict line,
        # distinct from NOT_CALLED — the function's def never runs.
        out = _format_reachability_block({
            "priority": "low",
            "priority_reason": "reachability:module_aborts",
        })
        assert "Verdict: MODULE_ABORTS_ON_LOAD" in out
        # Must NOT mislabel it as NOT_CALLED.
        assert "NOT_CALLED" not in out

    def test_lexical_dead_renders_distinct_verdict(self):
        # S3: function inside an always-false guard gets its own
        # verdict line, distinct from NOT_CALLED.
        out = _format_reachability_block({
            "priority": "low",
            "priority_reason": "reachability:lexical_dead",
        })
        assert "Verdict: LEXICAL_DEAD" in out
        assert "NOT_CALLED" not in out

    def test_no_path_from_entry_renders_distinct_verdict(self):
        # U7: dead-island gets its own verdict line, distinct from
        # NOT_CALLED — the function HAS callers, just none reachable from
        # an entry.
        out = _format_reachability_block({
            "priority": "low",
            "priority_reason": "reachability:no_path_from_entry",
        })
        assert "Verdict: NO_PATH_FROM_ENTRY" in out
        assert "NOT_CALLED" not in out

    def test_no_priority_no_verdict_line(self):
        # Priority not set + no framework reason → no verdict line.
        # Caller counts may still render below.
        out = _format_reachability_block({})
        assert "Verdict" not in out

    def test_priority_high_does_not_render_verdict_line(self):
        # priority=high is the architectural-role signal already
        # rendered by _format_metadata_for_block — the reachability
        # block doesn't duplicate it as a verdict.
        out = _format_reachability_block({
            "priority": "high",
            "priority_reason": "entry_point",
        })
        assert "Verdict" not in out


# ---------------------------------------------------------------------------
# Caller graph summary
# ---------------------------------------------------------------------------


class TestCallerGraphSummary:
    def test_direct_only(self):
        out = _format_reachability_block({"caller_count_direct": 3})
        assert "Caller graph: 3 direct" in out

    def test_direct_and_transitive_different(self):
        out = _format_reachability_block({
            "caller_count_direct": 3,
            "caller_count_transitive": 12,
        })
        assert "3 direct" in out
        assert "12 transitive" in out

    def test_transitive_equal_to_direct_omits_transitive(self):
        # When transitive == direct, the function has no further-out
        # callers; rendering "3 direct, 3 transitive" is noise.
        out = _format_reachability_block({
            "caller_count_direct": 3,
            "caller_count_transitive": 3,
        })
        assert "3 direct" in out
        assert "transitive" not in out

    def test_uncertain_callers_rendered_with_explanation(self):
        out = _format_reachability_block({
            "caller_count_direct": 0,
            "caller_count_uncertain": 2,
        })
        assert "0 direct" in out
        assert "2 uncertain" in out
        assert "indirection" in out.lower()

    def test_zero_callers_renders(self):
        # Explicit "0 direct" is signal — must render, not be omitted.
        out = _format_reachability_block({"caller_count_direct": 0})
        assert "0 direct" in out

    def test_none_callers_omits_graph_line(self):
        # caller_count_direct=None (enricher didn't run) → no line.
        out = _format_reachability_block({})
        assert "Caller graph" not in out


# ---------------------------------------------------------------------------
# Direct caller names list
# ---------------------------------------------------------------------------


class TestDirectCallerNames:
    def test_renders_list(self):
        out = _format_reachability_block({
            "direct_caller_names": [
                "auth.py:handle_login",
                "api/users.py:create_user",
            ],
        })
        assert "auth.py:handle_login" in out
        assert "api/users.py:create_user" in out
        assert out.count("Direct callers:") == 1

    def test_caps_at_10_names_with_overflow_count(self):
        names = [f"f{i}.py:fn{i}" for i in range(15)]
        out = _format_reachability_block({"direct_caller_names": names})
        # First 10 appear; +5 more is summarised.
        for i in range(10):
            assert f"f{i}.py:fn{i}" in out
        assert "+5 more" in out
        # The 11th through 15th names are NOT in the output verbatim
        # — capped.
        for i in range(10, 15):
            assert f"f{i}.py:fn{i}" not in out

    def test_empty_names_list_omits_line(self):
        out = _format_reachability_block({"direct_caller_names": []})
        assert "Direct callers" not in out

    def test_missing_names_omits_line(self):
        out = _format_reachability_block({})
        assert "Direct callers" not in out


# ---------------------------------------------------------------------------
# Combined rendering (the realistic per-finding scenario)
# ---------------------------------------------------------------------------


class TestCombinedRendering:
    def test_dead_function_full_block(self):
        # A function the substrate marked NOT_CALLED.
        out = _format_reachability_block({
            "priority": "low",
            "priority_reason": "reachability:not_called",
            "caller_count_direct": 0,
            "caller_count_transitive": 0,
            "direct_caller_names": [],
        })
        assert out.startswith("Reachability:")
        assert "Verdict: NOT_CALLED" in out
        assert "0 direct" in out
        # Empty names list → no Direct callers line.
        assert "Direct callers" not in out

    def test_live_function_with_callers(self):
        out = _format_reachability_block({
            "caller_count_direct": 3,
            "caller_count_transitive": 12,
            "direct_caller_names": [
                "auth.py:handle_login",
                "api/users.py:create_user",
                "tests/test_auth.py:test_e2e",
            ],
        })
        assert "Verdict" not in out  # no priority signal set
        assert "3 direct" in out
        assert "12 transitive" in out
        assert "auth.py:handle_login" in out

    def test_framework_callable_with_zero_static_callers(self):
        # Flask-route shape: framework dispatches at runtime,
        # static graph has no callers. The C1 surfacing should
        # make BOTH facts visible to the LLM.
        out = _format_reachability_block({
            "priority_reason": "reachability:framework_callable",
            "caller_count_direct": 0,
            "caller_count_transitive": 0,
        })
        assert "Verdict: REACHABLE" in out
        assert "framework decorator dispatch" in out
        assert "0 direct" in out

    def test_no_signals_returns_empty(self):
        # Metadata with none of the reachability fields → empty
        # string (no "Reachability:" header emitted).
        out = _format_reachability_block({
            "class_name": "MyClass",
            "return_type": "int",
        })
        assert out == ""

    def test_integration_through_format_metadata_for_block(self):
        # End-to-end: the wrapper function appends the reachability
        # block to the existing metadata output, with the existing
        # fields preserved.
        out = _format_metadata_for_block({
            "class_name": "ApiRouter",
            "return_type": "Response",
            "priority": "low",
            "priority_reason": "reachability:not_called",
            "caller_count_direct": 0,
        })
        assert "Class: ApiRouter" in out
        assert "Return type: Response" in out
        assert "Reachability:" in out
        assert "Verdict: NOT_CALLED" in out
        assert "0 direct" in out


# ---------------------------------------------------------------------------
# C2: --allow-unreachable conditional system-prompt addendum
# ---------------------------------------------------------------------------


class TestAllowUnreachableAddendum:
    """The system prompt grows an in-isolation-mode addendum when
    the operator passes --allow-unreachable. The addendum overrides
    the Stage C REACHABILITY ENGAGEMENT guidance — for CTF / vendor
    snippet / exploit-research / intentional dead-code review.
    Default behaviour (engagement required) unchanged."""

    def _bundle(self, **kw):
        from packages.llm_analysis.prompts.analysis import (
            build_analysis_prompt_bundle,
        )
        return build_analysis_prompt_bundle(
            rule_id="r", level="warning",
            file_path="src/v.py", start_line=1, end_line=1,
            message="m", **kw,
        )

    def _system(self, bundle):
        return next(m.content for m in bundle.messages if m.role == "system")

    def test_default_omits_addendum(self):
        bundle = self._bundle()
        system = self._system(bundle)
        assert "IN-ISOLATION MODE" not in system
        assert "suspended" not in system.lower()

    def test_allow_unreachable_appends_addendum(self):
        bundle = self._bundle(allow_unreachable=True)
        system = self._system(bundle)
        assert "IN-ISOLATION MODE" in system
        assert "REACHABILITY ENGAGEMENT" in system
        assert "suspended" in system.lower()

    def test_addendum_appears_after_base_instructions(self):
        # The addendum is meant to OVERRIDE the C1 Stage C
        # engagement guidance — must appear AFTER it in the prompt
        # so the LLM's last-instruction-wins behaviour favours the
        # addendum. Use the unique Stage C lead-in phrase as the
        # anchor (the addendum doesn't use this exact wording).
        bundle = self._bundle(allow_unreachable=True)
        system = self._system(bundle)
        stage_c_pos = system.find('If the metadata block contains a "Reachability:"')
        addendum_pos = system.find("IN-ISOLATION MODE")
        assert stage_c_pos != -1, "Stage C engagement anchor missing"
        assert addendum_pos != -1, "Addendum header missing"
        assert addendum_pos > stage_c_pos, (
            f"Addendum (pos {addendum_pos}) must follow Stage C "
            f"engagement text (pos {stage_c_pos}) so it overrides"
        )

    def test_addendum_propagates_from_finding_builder(self):
        # build_analysis_prompt_bundle_from_finding forwards the
        # flag to the underlying builder.
        from packages.llm_analysis.prompts.analysis import (
            build_analysis_prompt_bundle_from_finding,
        )
        bundle = build_analysis_prompt_bundle_from_finding(
            {
                "rule_id": "r", "level": "warning",
                "file_path": "src/v.py", "start_line": 1, "end_line": 1,
                "message": "m", "metadata": {"name": "fn"},
            },
            allow_unreachable=True,
        )
        system = self._system(bundle)
        assert "IN-ISOLATION MODE" in system
