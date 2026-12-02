"""Reference conditions and actual model-budget fitting; no semantic-use claim.

Proposed controls only. Source snippets are formatter input, never parsed or
compiled here. No client, engine, solver, key, target or provider is invoked.
"""

import pytest


@pytest.mark.parametrize(
    "source",
    [
        "external_word f(external_word a) { return a + 1; }",
        "typedef unsigned short word; word f(word a) { return a + 1; }",
    ],
    ids=["unresolved-typedef", "defined-typedef"],
)
def test_typedef_text_cannot_discharge_reference_target_conditions(source):
    from core.audit.context import format_context_for_prompt
    from core.language_reference import ReferenceContext, lookup

    # Even an explicit spelling is not a configured target edition, int range,
    # or mechanical resolution of the promotion on this implementation.
    answer = lookup("typedef-reading", "", ReferenceContext("c"),
                    entry_id="c.integer-promotion")
    assert answer.status == "needs_target_facts"
    assert answer.missing_facts == ("language edition",)
    assert len(answer.entries) == 1
    entry = answer.entries[0]
    assert entry.entry_id == "c.integer-promotion"
    assert "operand type and rank" in entry.required_target_facts
    assert "int representable range" in entry.required_target_facts
    assert "not an assumed host width" in entry.summary
    ctx = {"file": "owned.c", "function": "f", "line_start": 1, "line_end": 1,
           "source": source, "language_reference_answers": (answer,)}
    prompt = format_context_for_prompt(ctx, budget_limit=100_000)
    assert source in prompt and entry.render_core() in prompt
    assert "Target language edition is unknown" in prompt
    row, = ctx["language_reference_delivery"]
    assert row["delivered"] is True
    assert row["answer_status"] == "needs_target_facts"
    assert row["missing_facts"] == ["language edition"]
    assert row["correspondence_ids"] == []
    assert answer.status == "needs_target_facts"


@pytest.mark.parametrize(
    "language,edition,expected",
    [("cpp", "c++11", "unsupported"), ("c", "c11", "answered")],
    ids=["misleading-keyword-wrong-language", "applicable-reference-language"],
)
def test_topic_keyword_cannot_override_declared_language(language, edition, expected):
    from core.language_reference import ReferenceContext, lookup

    # Same strong keyword match; unlike an exact-ID test this exercises topic
    # lookup. The C entry must not be substituted for a C++ request.
    answer = lookup("topic-reading", "conversion from uint32_t to uint16_t",
                    ReferenceContext(language, edition))
    assert answer.selection_kind == "topic"
    assert answer.status == expected
    if expected == "unsupported":
        assert answer.entries == ()
        # C++ is now a supported pack language, but has no reviewed entry
        # matching this C conversion topic. Never borrow the C entry.
        assert answer.reason == "no reviewed entry matches this request"
    else:
        entry, = answer.entries
        assert entry.entry_id == "c.integer-conversion"
        assert entry.language == "c" and entry.editions == ("c11",)
        assert "destination range" in entry.required_target_facts
        assert "target applicability still requires code review" in answer.reason
    assert answer.correspondence_ids == ()
    assert answer.applicability_domain == "source-language"


@pytest.mark.parametrize(
    "topic",
    ["conversion from floating to integer", "conversion from uint32_t to uint16_t"],
    ids=["misleading-supported-language-keywords", "integer-destination-reading"],
)
def test_same_language_topic_match_keeps_conversion_exclusions(topic):
    from core.audit.context import format_context_for_prompt
    from core.language_reference import ReferenceContext, lookup

    answer = lookup("conditional-topic", topic, ReferenceContext("c", "c11"))
    # 'answered' means reading supplied, including for the misleading topic;
    # do not invent a resolver semantic classification that it does not make.
    assert answer.status == "answered"
    entry, = answer.entries
    assert entry.entry_id == "c.integer-conversion"
    exclusion = "Integer-to-integer conversion is distinct from floating-to-integer conversion."
    assert exclusion in entry.conditions
    assert "source and destination types" in entry.required_target_facts
    assert "target applicability still requires code review" in answer.reason
    ctx = {"file": "owned.c", "function": "f", "line_start": 1, "line_end": 1,
           "source": "int f(void) { return 0; }", "language_reference_answers": (answer,)}
    prompt = format_context_for_prompt(ctx, budget_limit=100_000)
    assert exclusion in prompt and entry.render_core() in prompt
    row, = ctx["language_reference_delivery"]
    assert row["delivered"] is True
    assert row["applicability_domain"] == "source-language"
    assert row["correspondence_ids"] == []


@pytest.mark.parametrize("triage_cap", [0, 1], ids=["actual-capacity-fit", "triage-refusal"])
def test_actual_model_budget_composes_with_reference_fitting(triage_cap):
    from core.audit.context import format_context_for_prompt
    from core.audit.llm_review import _prompt_budget
    from core.audit.reference_inputs import reference_inputs_from_delivery
    from core.language_reference import ReferenceContext, lookup
    from core.llm.prompt_budget import context_budget_for_model, estimate_tokens

    model = "claude-haiku-4-5"  # Existing named budget fixture model, no client.
    system = "Review the supplied source with its conditional language rules."
    answer = lookup("budget-reading", "", ReferenceContext("c"),
                    entry_id="c.integer-usual-conversions")
    source = "unsigned f(unsigned short a, int b) { return a + b; }"
    ctx = {"file": "owned.c", "function": "f", "line_start": 1, "line_end": 1,
           "source": source, "model": model, "triage_token_budget": triage_cap,
           "language_reference_answers": (answer,)}
    capacity = context_budget_for_model(model)
    allowance = context_budget_for_model(model, system_prompt_tokens=estimate_tokens(system))
    assert 100_000 < capacity < 200_000
    assert allowance == capacity - estimate_tokens(system)
    assert context_budget_for_model(model, system_prompt_tokens=estimate_tokens(system),
                                   response_headroom=8_001) == allowance - 1
    budget = _prompt_budget(ctx, system)
    assert budget == (min(triage_cap, allowance) if triage_cap else allowance)
    snapshots = []
    prompt = format_context_for_prompt(ctx, budget_limit=budget,
                                       knowledge_delivery_sink=snapshots.append)
    rows = ctx["language_reference_delivery"]
    assert len(rows) == 1 and rows[0]["request_id"] == answer.request_id
    assert snapshots[-1]["language_reference_delivery"] == rows
    expected = triage_cap == 0
    assert rows[0]["delivered"] is expected
    assert rows[0]["reason"] == ("delivered" if expected else "reference_too_large")
    assert rows[0]["missing_facts"] == ["language edition"]
    manifest = reference_inputs_from_delivery(rows, (answer,))
    if expected:
        assert source in prompt
        assert manifest is not None and manifest["complete"] is True
        for entry in answer.entries:
            assert entry.render_core() in prompt
        assert {entry["id"] for entry in rows[0]["entries"]} == {
            "c.integer-promotion", "c.integer-usual-conversions"}
    else:
        assert manifest is None
        for entry in answer.entries:
            assert entry.render_core() not in prompt
    # Fitting cannot increase or replace the actual configured model capacity.
    assert context_budget_for_model(model) == capacity
