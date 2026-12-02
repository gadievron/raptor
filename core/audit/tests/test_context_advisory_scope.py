"""Partial source and neighbour claims cannot render as independent proof."""

import pytest

from core.audit.context import _enrich_callees_with_source, format_context_for_prompt
from core.audit.orchestrator import ReviewOutcome, _collect_chain_findings


def _context(**extra):
    return dict(file="api.c", function="caller", source="void caller(void) {}",
                line_start=1, line_end=1, language="c", **extra)


def test_bounded_callee_prefix_is_not_presented_as_complete_contract(tmp_path):
    lines = ["void initialize(struct state *s) {\n"]
    lines += ["    touch(s);\n"] * 25
    lines += ["    s->ready = 1;\n", "}\n"]
    (tmp_path / "api.c").write_text("".join(lines))
    callees = [dict(file="api.c", name="initialize", line_start=1)]
    # No measured end: this deliberately exercises the bounded prefix path.
    _enrich_callees_with_source(callees, tmp_path, None)
    snippet = callees[0]["source_snippet"]
    assert len(snippet.splitlines()) <= 20
    assert "s->ready" not in snippet
    prompt = format_context_for_prompt(_context(callees=callees))
    assert "Source snippets are bounded excerpts" in prompt
    assert "does not prove absence from the callee" in prompt
    assert "initialize" in prompt


@pytest.mark.parametrize("direction", ["caller", "callee"])
@pytest.mark.parametrize("status", ["finding", "suspicious"])
@pytest.mark.parametrize("reference", ["llm-claimed:semgrep", "semgrep:rule-17"])
def test_real_chain_producer_does_not_upgrade_reported_reference(direction, status, reference):
    caller, callee = ("f", "g")
    current, neighbour = (caller, callee) if direction == "callee" else (callee, caller)
    prior = ReviewOutcome(file="api.c", function=neighbour, line=4,
                          status=status, body="", hypothesis="Potential overwrite",
                          evidence_tool=reference)
    edges = [dict(caller_file="api.c", caller=caller, callee_file="api.c", callee=callee)]
    chain = _collect_chain_findings(
        f"api.c:{current}", edges, {f"api.c:{neighbour}": prior},
        occurrence=("api.c", current, 1),
        occurrences={("api.c", current): 1, ("api.c", neighbour): 4},
    )
    assert len(chain) == 1
    assert chain[0]["evidence_tool"] == reference
    prompt = format_context_for_prompt(_context(chain_findings=chain))
    assert "not independent proof" in prompt
    assert "If the reported defect is valid" in prompt
    assert "reported evidence reference: " + reference in prompt
    assert "confirmed by" not in prompt
    assert "Potential overwrite" in prompt
    assert prior.status == status
