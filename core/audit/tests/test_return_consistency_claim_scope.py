"""Return census observations do not refute unrelated or unchecked uses."""
import pytest

from core.audit.callsite_consistency import build_return_census
from core.audit.consistency_verify import run_consistency_check
from core.audit.orchestrator import _run_tool_chain
from core.testing import force_census_regex_fallback, ts_parser_available


@pytest.fixture(params=["native", "regex"])
def tier(request, monkeypatch):
    if request.param == "regex":
        force_census_regex_fallback(monkeypatch)
    elif not ts_parser_available("c"):
        pytest.skip("optional C grammar unavailable")


def invoke(tmp_path, text, hypothesis, *, function="subject", file="a.c"):
    # The fallback extractor binds function headers on their own line.
    # Keep the same actual operations/assertions on both extraction tiers.
    text = text.replace("{ ", "{\n    ").replace(" }", "\n}")
    texts = {"a.c": text}
    census = build_return_census(texts)
    return run_consistency_check(
        tmp_path, file, function, hypothesis,
        source_texts=texts, census=census,
    )


@pytest.mark.parametrize("body", [
    "int n = extent(); return n * 4096;",
    "return extent();",
    "if (extent() < 0) return -1; return 0;",
    "extent(); return 0;",
])
def test_arithmetic_claim_not_refuted_or_confirmed_by_usage(tmp_path, tier, body):
    result = invoke(tmp_path, "int subject(void) { " + body + " }",
                    "Integer overflow in count * size depends on extent() definition")
    assert result.outcome == "inconclusive"
    assert result.reason.startswith("return-claim-unbound")


@pytest.mark.parametrize("body", [
    "int n = extent(); return n * 4096;",
    "return extent();",
])
def test_consumed_and_propagated_are_not_checks(tmp_path, tier, body):
    result = invoke(tmp_path, "int subject(void) { " + body + " }",
                    "Other callers check the return value of extent(); this one does not")
    assert result.outcome == "inconclusive"
    assert result.reason.startswith("return-value-consumed-not-checked")


def test_real_tested_site_still_refutes_missing_check(tmp_path, tier):
    result = invoke(tmp_path, "int subject(void) { if (extent() < 0) return -1; return 0; }",
                    "Other callers check the return value of extent(); this one does not")
    assert result.outcome == "refuted"
    assert result.reason.startswith("site-tests-the-value")


@pytest.mark.parametrize("file,function", [("a.c", "missing"), ("b.c", "subject")])
def test_peer_site_does_not_replace_claimed_site(tmp_path, tier, file, function):
    result = invoke(tmp_path, "int subject(void) { extent(); return 0; }",
                    "Other callers check the return value of extent(); this one discards it",
                    file=file, function=function)
    assert result.outcome == "inconclusive"
    assert result.reason.startswith("return-site-unbound")


def test_cwe_seeded_real_chain_keeps_arithmetic_unadjudicated(tmp_path, tier):
    text = "int subject(void) { int n = extent(); return n * 4096; }"
    class Config:
        target_path = tmp_path
        out_dir = None
        codeql_db_path = None
        project_sinks = None
        consistency_census = build_return_census({"a.c": text})
        consistency_source_texts = {"a.c": text}
        consistency_wur_functions = frozenset()
    result = _run_tool_chain(
        [{"type": "consistency", "config": {}}], config=Config(),
        file_path="a.c", function_name="subject", source=text,
        hypothesis="Integer overflow in count * size depends on extent() definition",
        line_start=1, cwe="CWE-252",
    )
    assert not result
    assert result.outcomes
    assert all(x.verdict == "inconclusive" for x in result.outcomes)
    assert result.refutation(file="a.c", function="subject", line_start=1,
                             hypothesis="Integer overflow in count * size depends on extent() definition") is None


@pytest.mark.parametrize("hypothesis", [
    "The return value of extent() is checked against the wrong limit, allowing an oversized copy.",
    "Other callers check the return value of extent() against a cap; this one checks the wrong cap.",
    "Unchecked arithmetic overflow after the return value of extent() is checked.",
])
def test_presence_of_a_comparison_does_not_prove_its_correctness(tmp_path, tier, hypothesis):
    result = invoke(tmp_path, "int subject(void) { if (extent() < 1024) return -1; return 0; }", hypothesis)
    assert result.outcome == "inconclusive"
    assert result.reason.startswith("return-value-consumed-not-checked")
