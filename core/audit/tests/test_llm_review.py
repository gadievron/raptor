"""Tests for core.audit.llm_review — LLM review function factory."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, ClassVar

import pytest

from core.audit.llm_review import (
    REVIEW_SCHEMA,
    _counter_hypothesis_is_compelling,
    _is_content_filter_error,
    make_review_fn,
)
from core.audit.orchestrator import (
    OrchestratorConfig,
    ReviewOutcome,
    _ContentFilterError,
)


@dataclass
class FakeStructuredResponse:
    result: dict[str, Any]
    raw: str = ""
    cost: float = 0.01
    model: str = "test-model"
    tokens_used: int = 100


class FakeLLMClient:
    def __init__(self, result: dict[str, Any], *, raise_exc: Exception | None = None):
        self._result = result
        self._raise_exc = raise_exc
        self.calls = []

    def generate_structured(self, prompt, schema, **kwargs):
        self.calls.append({"prompt": prompt, "schema": schema, **kwargs})
        if self._raise_exc:
            raise self._raise_exc
        return FakeStructuredResponse(result=self._result)


class TestIsContentFilterError:
    def test_content_filter_message(self):
        assert _is_content_filter_error(RuntimeError("Response blocked by content filter"))

    def test_model_refused(self):
        assert _is_content_filter_error(RuntimeError("Model refused request: safety"))

    def test_safety_filter(self):
        assert _is_content_filter_error(RuntimeError("safety filter triggered"))

    def test_normal_error(self):
        assert not _is_content_filter_error(RuntimeError("connection timeout"))

    def test_empty_message(self):
        assert not _is_content_filter_error(RuntimeError(""))


class TestMakeReviewFn:
    def _config(self, tmp_path: Path) -> OrchestratorConfig:
        target = tmp_path / "target"
        target.mkdir()
        out = tmp_path / "out"
        out.mkdir()
        return OrchestratorConfig(target_path=target, out_dir=out)

    def _ctx(self) -> dict[str, Any]:
        return {
            "file": "src/auth.c",
            "function": "check_pw",
            "line_start": 1,
            "line_end": 10,
            "source": "int check_pw() { return 0; }",
        }

    def test_basic_review(self, tmp_path: Path):
        client = FakeLLMClient({
            "status": "clean",
            "body": "no issues found",
            "hypothesis": "buffer overflow",
            "evidence_tool": "codeql",
        })
        review_fn = make_review_fn(client)
        outcome = review_fn(self._ctx(), self._config(tmp_path))

        assert isinstance(outcome, ReviewOutcome)
        assert outcome.status == "clean"
        assert outcome.body == "no issues found"
        assert outcome.hypothesis == "buffer overflow"
        assert outcome.model == "test-model"
        assert outcome.cost_usd == 0.01
        assert outcome.review_result is not None
        assert outcome.review_result["status"] == "clean"

    def test_constraints_in_review_result(self, tmp_path: Path):
        client = FakeLLMClient({
            "status": "suspicious",
            "body": "needs bounds check",
            "constraints": [
                {"kind": "parameter", "target": "len", "rule": "must be <= 1024"},
            ],
        })
        review_fn = make_review_fn(client)
        outcome = review_fn(self._ctx(), self._config(tmp_path))

        assert outcome.review_result["constraints"][0]["kind"] == "parameter"

    def test_content_filter_raises(self, tmp_path: Path):
        client = FakeLLMClient(
            {},
            raise_exc=RuntimeError("Response blocked by content filter"),
        )
        review_fn = make_review_fn(client)

        with pytest.raises(_ContentFilterError):
            review_fn(self._ctx(), self._config(tmp_path))

    def test_non_filter_error_propagates(self, tmp_path: Path):
        client = FakeLLMClient(
            {},
            raise_exc=ConnectionError("timeout"),
        )
        review_fn = make_review_fn(client)

        with pytest.raises(ConnectionError):
            review_fn(self._ctx(), self._config(tmp_path))

    def test_invalid_status_becomes_suspicious(self, tmp_path: Path):
        client = FakeLLMClient({
            "status": "INVALID",
            "body": "something",
        })
        review_fn = make_review_fn(client)
        outcome = review_fn(self._ctx(), self._config(tmp_path))
        assert outcome.status == "suspicious"

    @pytest.mark.parametrize("payload", [
        "I cannot analyse this function.",
        ["a", "b"],
        7,
    ])
    def test_non_dict_result_degrades_to_suspicious(
        self, tmp_path: Path, payload: Any,
    ):
        """The schema requests an object but a model can return any
        JSON value — the review must complete as a suspicious
        body-only outcome, not AttributeError on the status read."""
        client = FakeLLMClient(payload)
        review_fn = make_review_fn(client)
        outcome = review_fn(self._ctx(), self._config(tmp_path))
        assert outcome.status == "suspicious"
        assert str(payload) in (outcome.review_result or {}).get("body", "")

    def test_prompt_includes_context(self, tmp_path: Path):
        client = FakeLLMClient({"status": "clean", "body": "ok"})
        review_fn = make_review_fn(client, system_prompt="be thorough")
        review_fn(self._ctx(), self._config(tmp_path))

        assert len(client.calls) == 1
        assert "check_pw" in client.calls[0]["prompt"]
        assert client.calls[0]["system_prompt"] == "be thorough"

    def test_schema_passed_through(self, tmp_path: Path):
        client = FakeLLMClient({"status": "clean", "body": "ok"})
        review_fn = make_review_fn(client)
        review_fn(self._ctx(), self._config(tmp_path))

        assert client.calls[0]["schema"] == REVIEW_SCHEMA

    def test_custom_schema(self, tmp_path: Path):
        custom = {"type": "object", "properties": {"status": {"type": "string"}}}
        client = FakeLLMClient({"status": "clean", "body": "ok"})
        review_fn = make_review_fn(client, schema=custom)
        review_fn(self._ctx(), self._config(tmp_path))

        assert client.calls[0]["schema"] == custom


    def test_hypotheses_array_extracted(self, tmp_path: Path):
        client = FakeLLMClient({
            "status": "suspicious",
            "body": "multiple issues",
            "hypothesis": "integer underflow",
            "hypotheses": [
                {"mechanism": "integer underflow in outlen", "confidence": "medium"},
                {"mechanism": "page-cache corruption via aliasing", "confidence": "low",
                 "counter": "src and dst may not alias"},
            ],
        })
        review_fn = make_review_fn(client)
        outcome = review_fn(self._ctx(), self._config(tmp_path))
        assert outcome.hypotheses is not None
        assert len(outcome.hypotheses) == 2
        assert outcome.hypotheses[0]["mechanism"] == "integer underflow in outlen"
        assert outcome.hypotheses[1]["confidence"] == "low"
        assert outcome.hypotheses[1]["counter"] == "src and dst may not alias"

    def test_evidence_tool_sanitised(self, tmp_path: Path):
        """LLM-claimed tool names get llm-claimed: prefix, not passed raw."""
        client = FakeLLMClient({
            "status": "finding",
            "body": "overflow",
            "hypothesis": "buffer overflow",
            "evidence_tool": "semgrep",
        })
        review_fn = make_review_fn(client)
        outcome = review_fn(self._ctx(), self._config(tmp_path))
        assert outcome.evidence_tool == "llm-claimed:semgrep"

    def test_evidence_tool_manual_cleared(self, tmp_path: Path):
        """LLM saying 'manual' produces empty evidence_tool."""
        client = FakeLLMClient({
            "status": "clean",
            "body": "ok",
            "evidence_tool": "manual code review",
        })
        review_fn = make_review_fn(client)
        outcome = review_fn(self._ctx(), self._config(tmp_path))
        assert outcome.evidence_tool == ""

    def test_hypotheses_empty_when_not_provided(self, tmp_path: Path):
        client = FakeLLMClient({
            "status": "clean",
            "body": "no issues",
        })
        review_fn = make_review_fn(client)
        outcome = review_fn(self._ctx(), self._config(tmp_path))
        assert outcome.hypotheses is None

    def test_hypotheses_filters_invalid_entries(self, tmp_path: Path):
        client = FakeLLMClient({
            "status": "suspicious",
            "body": "some issue",
            "hypotheses": [
                {"mechanism": "real hypothesis", "confidence": "high"},
                {"confidence": "low"},  # missing mechanism
                "not a dict",
            ],
        })
        review_fn = make_review_fn(client)
        outcome = review_fn(self._ctx(), self._config(tmp_path))
        assert outcome.hypotheses is not None
        assert len(outcome.hypotheses) == 1
        assert outcome.hypotheses[0]["mechanism"] == "real hypothesis"


class TestFormatContextExtensions:
    """Test that fuzz_coverage and batch_context appear in formatted prompts."""

    def test_fuzz_coverage_in_prompt(self):
        from core.audit.context import format_context_for_prompt
        ctx = {
            "file": "a.c",
            "function": "f",
            "line_start": 1,
            "fuzz_coverage": {
                "harness": "fuzz_input",
                "iterations": 100000,
                "crashes": 2,
            },
        }
        prompt = format_context_for_prompt(ctx)
        assert "fuzz_input" in prompt
        assert "100000" in prompt
        assert "does NOT replace review" in prompt
        assert "Crashes found" in prompt

    def test_batch_context_in_prompt(self):
        from core.audit.context import format_context_for_prompt
        ctx = {
            "file": "a.c",
            "function": "f",
            "line_start": 1,
            "batch_context": ["tiny1 (L1-3)", "tiny2 (L4-6)"],
        }
        prompt = format_context_for_prompt(ctx)
        assert "Batch review" in prompt
        assert "tiny1 (L1-3)" in prompt
        assert "tiny2 (L4-6)" in prompt

    def test_no_fuzz_no_section(self):
        from core.audit.context import format_context_for_prompt
        ctx = {"file": "a.c", "function": "f", "line_start": 1}
        prompt = format_context_for_prompt(ctx)
        assert "Fuzz coverage" not in prompt
        assert "Batch review" not in prompt


class TestCounterHypothesis:
    def test_empty_not_compelling(self):
        assert not _counter_hypothesis_is_compelling("")

    def test_short_not_compelling(self):
        assert not _counter_hypothesis_is_compelling("maybe bad")

    def test_dismissive_not_compelling(self):
        text = "No plausible attack vector exists for this function."
        assert not _counter_hypothesis_is_compelling(text)

    def test_specific_overflow_compelling(self):
        text = (
            "If the caller passes a length greater than the buffer size, "
            "the memcpy at line 42 would produce a heap buffer overflow "
            "allowing attacker-controlled write past the allocation."
        )
        assert _counter_hypothesis_is_compelling(text)

    def test_specific_null_deref_compelling(self):
        text = (
            "When the allocation fails and returns null, the subsequent "
            "dereference at line 15 would crash. An attacker could trigger "
            "this via a large allocation request."
        )
        assert _counter_hypothesis_is_compelling(text)

    def test_vague_without_mechanism_not_compelling(self):
        text = "This function could potentially be problematic in some edge cases."
        assert not _counter_hypothesis_is_compelling(text)

    def test_na_not_compelling(self):
        assert not _counter_hypothesis_is_compelling("N/A")

    def test_schema_has_counter_hypothesis_field(self):
        assert "counter_hypothesis" in REVIEW_SCHEMA["properties"]

    def test_escalation_on_compelling_counter(self):
        client = FakeLLMClient({
            "status": "clean",
            "body": "Function looks safe.",
            "counter_hypothesis": (
                "If the input buffer is larger than MAX_SIZE, the "
                "memcpy would overflow the stack buffer by up to "
                "256 bytes, allowing attacker-controlled overwrite."
            ),
        })
        config = OrchestratorConfig(
            target_path=Path("/fake"),
            out_dir=Path("/fake/out"),
        )
        review_fn = make_review_fn(client)
        ctx = {
            "file": "a.c",
            "function": "parse",
            "line_start": 1,
            "source": "void parse(char *input) {}",
            "metadata": {},
            "callers": [],
            "callees": [],
            "sinks": [],
            "trust_surface": {},
        }
        outcome = review_fn(ctx, config)
        assert outcome.status == "suspicious"

    def test_refuting_counter_not_compelling(self):
        """A counter that argues AGAINST the vulnerability (refutation
        direction) is an argument for clean — it must not escalate,
        despite being full of mechanism vocabulary. Live corpus shape:
        a review refuted an SMT check-early-release signal plus three
        fresh mechanisms (refcount, TOCTOU, aliasing) and was
        re-escalated to suspicious off its own refuting counter."""
        text = (
            "Contesting my own prior escalation counter: the state is "
            "read only to skip fairness rotation — no pointer, size, or "
            "privilege derives from it; the trigger is an internal "
            "allocation failure, not attacker-supplied data. A "
            "self-inflicted degradation is a quality wart, not a "
            "vulnerability. Every other hypothesis, including the "
            "tool's use-after-free claim and three fresh mechanisms "
            "(refcount ownership, generation TOCTOU, ctx aliasing), "
            "was refuted with specific lock/refcount evidence from "
            "this function's own code."
        )
        assert not _counter_hypothesis_is_compelling(text)

    def test_no_re_escalation_on_refuting_counter(self):
        client = FakeLLMClient({
            "status": "clean",
            "body": "All hypotheses refuted with code evidence.",
            "counter_hypothesis": (
                "The prior pass kept suspicious, but the use-after-free "
                "claim was refuted with specific lock/refcount evidence: "
                "the pin/put lifecycle brackets all uses. Not a "
                "vulnerability."
            ),
        })
        config = OrchestratorConfig(
            target_path=Path("/fake"),
            out_dir=Path("/fake/out"),
        )
        review_fn = make_review_fn(client)
        ctx = {
            "file": "a.c",
            "function": "init_ctx",
            "line_start": 1,
            "source": "int init_ctx() { return 0; }",
            "metadata": {},
            "callers": [],
            "callees": [],
            "sinks": [],
            "trust_surface": {},
        }
        outcome = review_fn(ctx, config)
        assert outcome.status == "clean"

    def test_no_escalation_on_dismissive_counter(self):
        client = FakeLLMClient({
            "status": "clean",
            "body": "Function is safe.",
            "counter_hypothesis": "No plausible attack vector.",
        })
        config = OrchestratorConfig(
            target_path=Path("/fake"),
            out_dir=Path("/fake/out"),
        )
        review_fn = make_review_fn(client)
        ctx = {
            "file": "a.c",
            "function": "safe_fn",
            "line_start": 1,
            "source": "int safe_fn() { return 0; }",
            "metadata": {},
            "callers": [],
            "callees": [],
            "sinks": [],
            "trust_surface": {},
        }
        outcome = review_fn(ctx, config)
        assert outcome.status == "clean"


class TestDefaultSystemPrompt:
    def test_default_prompt_used_when_none(self):
        from core.audit.llm_review import _DEFAULT_SYSTEM_PROMPT
        calls = []

        class SpyClient:
            config = None

            def generate_structured(self, prompt, schema, *, system_prompt=None, **kw):
                calls.append(system_prompt)

                class R:
                    result: ClassVar[dict] = {
                        "status": "clean", "body": "ok", "hypotheses": [],
                    }
                    model = "test"
                    cost = 0.0
                return R()

        review_fn = make_review_fn(SpyClient())
        config = OrchestratorConfig(
            target_path=Path("/fake"), out_dir=Path("/fake/out"),
        )
        ctx = {
            "file": "a.c", "function": "f", "line_start": 1,
            "source": "int f() {}", "metadata": {},
            "callers": [], "callees": [], "sinks": [], "trust_surface": {},
        }
        review_fn(ctx, config)
        assert len(calls) == 1
        assert calls[0] is _DEFAULT_SYSTEM_PROMPT

    def test_explicit_prompt_overrides_default(self):
        calls = []

        class SpyClient:
            config = None

            def generate_structured(self, prompt, schema, *, system_prompt=None, **kw):
                calls.append(system_prompt)

                class R:
                    result: ClassVar[dict] = {
                        "status": "clean", "body": "ok", "hypotheses": [],
                    }
                    model = "test"
                    cost = 0.0
                return R()

        custom = "You are a custom auditor."
        review_fn = make_review_fn(SpyClient(), system_prompt=custom)
        config = OrchestratorConfig(
            target_path=Path("/fake"), out_dir=Path("/fake/out"),
        )
        ctx = {
            "file": "a.c", "function": "f", "line_start": 1,
            "source": "int f() {}", "metadata": {},
            "callers": [], "callees": [], "sinks": [], "trust_surface": {},
        }
        review_fn(ctx, config)
        assert len(calls) == 1
        assert calls[0] == custom


# ------------------------------------------------------------------
# reading_list schema/prompt gating (P37 — study loop beyond C/C++)
# ------------------------------------------------------------------


class TestReadingListLanguageGate:
    """The reading_list gate is lifted per-language as resolution
    support lands: the schema and system prompt must name every
    study-supported language, keep the omit instruction for the rest,
    and keep source study separate from language-reference topics. Empty
    request lists must remain valid."""

    def test_supported_language_registry(self) -> None:
        from core.audit.llm_review import STUDY_SUPPORTED_LANGUAGES
        for lang in ("C", "C++", "Python", "Go", "Java",
                     "JavaScript", "TypeScript", "Rust", "PHP",
                     "Kotlin", "C#", "Swift"):
            assert lang in STUDY_SUPPORTED_LANGUAGES

    def test_schema_no_longer_c_only(self) -> None:
        from core.audit.llm_review import REVIEW_SCHEMA
        desc = REVIEW_SCHEMA["properties"]["reading_list"]["description"]
        assert "C/C++ targets only" not in desc
        for lang in ("Python", "Go", "Java", "Rust"):
            assert lang in desc

    def test_schema_keeps_omit_for_unsupported(self) -> None:
        from core.audit.llm_review import REVIEW_SCHEMA
        desc = REVIEW_SCHEMA["properties"]["reading_list"]["description"]
        assert "omit for other languages" in desc

    def test_schema_requests_subjects_without_forcing_assumptions(self) -> None:
        from core.audit.llm_review import REVIEW_SCHEMA
        desc = REVIEW_SCHEMA["properties"]["reading_list"]["description"]
        assert "Empty is valid" in desc
        assert "at least one external contract" not in desc
        item = REVIEW_SCHEMA["properties"]["reading_list"]["items"]
        assert "subject" in item["properties"] and "question" not in item["properties"]

    def test_blind_schema_shares_gate(self) -> None:
        from core.audit.llm_review import REVIEW_SCHEMA_BLIND
        desc = (
            REVIEW_SCHEMA_BLIND["properties"]["reading_list"]["description"]
        )
        assert "C/C++ targets only" not in desc
        assert "Python" in desc

    def test_prompt_missing_knowledge_lists_languages(self) -> None:
        from core.audit.llm_review import (
            _DEFAULT_SYSTEM_PROMPT,
            _QUALITY_SYSTEM_PROMPT,
        )
        for prompt in (_DEFAULT_SYSTEM_PROMPT, _QUALITY_SYSTEM_PROMPT):
            assert "MISSING KNOWLEDGE (C/C++, Python, Go, Java, " \
                   "JavaScript/TypeScript, Rust, PHP, " \
                   "Kotlin, C#, and Swift)" in prompt
            assert "C/C++ only" not in prompt
            assert "cannot resolve assumptions in other languages" \
                   not in prompt
            # omit rule retained for languages without a resolver
            assert "For other languages, omit reading_list" in prompt
            assert "at least one external contract" not in prompt
            assert "Empty request lists are valid" in prompt
            assert "language_reference_requests" in prompt


class _CannedResponseClient:
    """Stub LLM client returning one canned response object."""

    def __init__(self, response):
        self._response = response

    def generate(self, prompt, **kwargs):
        return self._response


class TestRuleRefinementResponsePayload:
    """call_llm_for_rule_refinement must read the production client's
    ``.content`` payload — the old ``hasattr(response, "text")`` check
    never matched LLMResponse, so the refinement leg returned the
    dataclass repr, which never parses as rule YAML."""

    def _refine(self, response):
        from types import SimpleNamespace

        from core.audit.llm_review import call_llm_for_rule_refinement

        return call_llm_for_rule_refinement(
            "refine", SimpleNamespace(),
            client=_CannedResponseClient(response),
        )

    def test_content_attribute_wins(self) -> None:
        class _R:
            content = "rules: []"

            def __repr__(self) -> str:
                return "LLMResponse(content='rules: []')"

        assert self._refine(_R()) == "rules: []"

    def test_legacy_text_attribute_still_read(self) -> None:
        class _R:
            text = "rules: []"

        assert self._refine(_R()) == "rules: []"

    def test_plain_string_passthrough(self) -> None:
        assert self._refine("rules: []") == "rules: []"

    def test_non_string_content_falls_through_to_text(self) -> None:
        class _R:
            content = None
            text = "rules: []"

        assert self._refine(_R()) == "rules: []"


class TestDeadLlmOnlyEvidenceRemoved:
    def test_module_local_duplicate_gone(self) -> None:
        # The live vocabulary is core.audit.evidence_grade._LLM_ONLY_EVIDENCE
        # (delegated to via _normalize_evidence_tool); the module-local
        # copy here was dead and could silently drift from the real one.
        import core.audit.llm_review as llm_review

        assert not hasattr(llm_review, "_LLM_ONLY_EVIDENCE")
        from core.audit.evidence_grade import _LLM_ONLY_EVIDENCE
        assert "manual" in _LLM_ONLY_EVIDENCE


class TestConstraintKindSchemaValidation:
    """Structured-output validation of constraints[].kind.

    Review models recurrently emit kind="invariant"; a strictly
    five-valued enum turned each such review into a schema-validation
    failure (the whole review lost, error_class="internal", no in-run
    retry). "invariant" is now accepted by the enum and coerced to
    "state" at extraction; a genuinely unknown kind must still fail
    validation.
    """

    @staticmethod
    def _review_with_kind(kind: str) -> dict[str, Any]:
        return {
            "hypothesis": "h",
            "counter_hypothesis": "c",
            "counter_direction": "refutes_vuln",
            "hypotheses": [],
            "body": "b",
            "cwe": "",
            "verdict_rationale": "r",
            "status": "clean",
            "constraints": [
                {"kind": kind, "target": "len", "rule": "len <= cap"},
            ],
        }

    def test_invariant_kind_passes_validation(self) -> None:
        pytest.importorskip("pydantic")
        from core.audit.llm_review import REVIEW_SCHEMA
        from core.llm.providers import _dict_schema_to_pydantic

        model = _dict_schema_to_pydantic(REVIEW_SCHEMA)
        validated = model.model_validate(self._review_with_kind("invariant"))
        assert validated.constraints[0].kind == "invariant"

    def test_unknown_kind_still_fails_validation(self) -> None:
        pydantic = pytest.importorskip("pydantic")
        from core.audit.llm_review import REVIEW_SCHEMA
        from core.llm.providers import _dict_schema_to_pydantic

        model = _dict_schema_to_pydantic(REVIEW_SCHEMA)
        with pytest.raises(pydantic.ValidationError):
            model.model_validate(self._review_with_kind("bogus_kind"))

    def test_blind_schema_shares_constraints_property(self) -> None:
        # REVIEW_SCHEMA_BLIND reuses the property object by reference,
        # so the widened enum covers blind first-pass reviews too.
        from core.audit.llm_review import REVIEW_SCHEMA, REVIEW_SCHEMA_BLIND

        assert (
            REVIEW_SCHEMA_BLIND["properties"]["constraints"]
            is REVIEW_SCHEMA["properties"]["constraints"]
        )


@pytest.mark.parametrize("status,hypothesis", [
    ("suspicious", "Invalid caller argument raises a local exception; attacker path and wider consequence are unknown."),
    ("finding", "Attacker-controlled input changes a parsed authorization target, conditional on the application using it for access checks."),
    ("finding", "An unauthenticated request reaches an unhandled exception that terminates the shared service process."),
])
def test_default_security_prompt_separates_exception_impact_without_rewriting_verdict(
        tmp_path, status, hypothesis):
    """Capture the actual factory call; this is prompt DATA, not a G grant."""
    harness = TestMakeReviewFn()
    client = FakeLLMClient({"status": status, "body": hypothesis,
                            "hypothesis": hypothesis})
    reviewer = make_review_fn(client, escalate_clean=False)
    outcome = reviewer(harness._ctx(), harness._config(tmp_path))
    assert len(client.calls) == 1
    system = client.calls[0]["system_prompt"]
    assert "exception confined to one request do not by themselves establish" in system
    assert "attacker-controlled route to the input" in system
    assert "termination of a shared service/process" in system
    assert "application-dependent authorization" in system
    assert "request bounded caller/context evidence" in system
    assert "do not force a clean status from missing context" in system
    assert outcome.status == status
    assert outcome.hypothesis == hypothesis
    assert client.calls[0]["schema"] == REVIEW_SCHEMA


@pytest.mark.parametrize("quality,override", [(True, None), (False, "Explicit bounded custom review instructions.")])
def test_exception_security_guidance_does_not_replace_quality_or_explicit_prompt(
        tmp_path, quality, override):
    from core.audit.pipeline import ReviewMode
    harness = TestMakeReviewFn()
    client = FakeLLMClient({"status": "suspicious", "body": "Unresolved premise.",
                            "hypothesis": "Unresolved premise."})
    reviewer = make_review_fn(client, mode=ReviewMode.QUALITY if quality else ReviewMode.SECURITY,
                              system_prompt=override, escalate_clean=False)
    outcome = reviewer(harness._ctx(), harness._config(tmp_path))
    assert len(client.calls) == 1
    system = client.calls[0]["system_prompt"]
    assert "SECURITY IMPACT FOR EXCEPTIONS" not in system
    if override is not None:
        assert system == override
    else:
        assert "a code reviewer looking for defects" in system
    assert outcome.status == "suspicious"
