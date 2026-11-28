"""Tests for multi-model correlation engine."""

import sys
from pathlib import Path


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).parents[3]))

from packages.llm_analysis.correlation import correlate_results, _build_clusters


def _make_result(finding_id, analyses):
    """Build a result dict with multi_model_analyses."""
    return {
        "finding_id": finding_id,
        "rule_id": "sqli",
        "multi_model_analyses": analyses,
    }


def _make_analysis(model, exploitable, score=0.8, ruling="validated"):
    return {
        "model": model,
        "is_exploitable": exploitable,
        "exploitability_score": score,
        "ruling": ruling,
        "reasoning": f"{model} says {'yes' if exploitable else 'no'}",
    }


class TestCorrelateResults:
    def test_empty_input(self):
        result = correlate_results({})
        assert result["agreement_matrix"] == {}
        assert result["clusters"] == []
        assert result["unique_insights"] == []
        assert result["confidence_signals"] == {}
        assert result["summary"]["total_correlated"] == 0

    def test_skips_single_model_findings(self):
        results = {
            "f-001": _make_result("f-001", [
                _make_analysis("gemini", True),
            ]),
        }
        result = correlate_results(results)
        assert result["summary"]["total_correlated"] == 0

    def test_skips_findings_without_analyses(self):
        results = {
            "f-001": {"finding_id": "f-001", "is_exploitable": True},
        }
        result = correlate_results(results)
        assert result["summary"]["total_correlated"] == 0

    def test_unanimous_exploitable(self):
        results = {
            "f-001": _make_result("f-001", [
                _make_analysis("gemini", True),
                _make_analysis("gpt-5", True),
            ]),
        }
        result = correlate_results(results)
        assert result["confidence_signals"]["f-001"] == "high"
        assert result["summary"]["agreed"] == 1
        assert result["summary"]["disputed"] == 0
        assert result["summary"]["models"] == ["gemini", "gpt-5"]

    def test_unanimous_not_exploitable(self):
        results = {
            "f-001": _make_result("f-001", [
                _make_analysis("gemini", False),
                _make_analysis("gpt-5", False),
            ]),
        }
        result = correlate_results(results)
        assert result["confidence_signals"]["f-001"] == "high-negative"
        assert result["summary"]["agreed"] == 1

    def test_disputed(self):
        results = {
            "f-001": _make_result("f-001", [
                _make_analysis("gemini", True),
                _make_analysis("gpt-5", False),
            ]),
        }
        result = correlate_results(results)
        assert result["confidence_signals"]["f-001"] == "disputed"
        assert result["summary"]["disputed"] == 1

    def test_disputed_unique_insights(self):
        results = {
            "f-001": _make_result("f-001", [
                _make_analysis("gemini", True),
                _make_analysis("gpt-5", False),
                _make_analysis("claude", True),
            ]),
        }
        result = correlate_results(results)
        assert result["confidence_signals"]["f-001"] == "disputed"
        # gpt-5 is the minority (1 not-exploitable vs 2 exploitable)
        assert len(result["unique_insights"]) == 1
        assert result["unique_insights"][0]["model"] == "gpt-5"
        assert result["unique_insights"][0]["verdict"] is False

    def test_agreement_matrix_structure(self):
        results = {
            "f-001": _make_result("f-001", [
                _make_analysis("gemini", True, score=0.9),
                _make_analysis("gpt-5", True, score=0.7),
            ]),
        }
        result = correlate_results(results)
        matrix = result["agreement_matrix"]
        assert "f-001" in matrix
        assert "gemini" in matrix["f-001"]
        assert matrix["f-001"]["gemini"]["is_exploitable"] is True
        assert matrix["f-001"]["gemini"]["exploitability_score"] == 0.9

    def test_multiple_findings(self):
        results = {
            "f-001": _make_result("f-001", [
                _make_analysis("gemini", True),
                _make_analysis("gpt-5", True),
            ]),
            "f-002": _make_result("f-002", [
                _make_analysis("gemini", False),
                _make_analysis("gpt-5", True),
            ]),
        }
        result = correlate_results(results)
        assert result["summary"]["total_correlated"] == 2
        assert result["summary"]["agreed"] == 1
        assert result["summary"]["disputed"] == 1

    def test_reasoning_truncated(self):
        long_reasoning = "x" * 500
        results = {
            "f-001": _make_result("f-001", [
                {"model": "gemini", "is_exploitable": True,
                 "exploitability_score": 0.9, "ruling": "ok",
                 "reasoning": long_reasoning},
                {"model": "gpt-5", "is_exploitable": False,
                 "exploitability_score": 0.2, "ruling": "no",
                 "reasoning": "short"},
            ]),
        }
        result = correlate_results(results)
        for insight in result["unique_insights"]:
            assert len(insight["reasoning"]) <= 200


class TestBuildClusters:
    def test_no_clusters_for_singletons(self):
        matrix = {
            "f-001": {"gemini": {"is_exploitable": True}},
        }
        clusters = _build_clusters(matrix, {})
        assert clusters == []

    def test_same_pattern_clusters(self):
        matrix = {
            "f-001": {"gemini": {"is_exploitable": True}, "gpt-5": {"is_exploitable": True}},
            "f-002": {"gemini": {"is_exploitable": True}, "gpt-5": {"is_exploitable": True}},
        }
        results = {
            "f-001": {"rule_id": "sqli"},
            "f-002": {"rule_id": "sqli"},
        }
        clusters = _build_clusters(matrix, results)
        assert len(clusters) == 1
        assert clusters[0]["pattern"] == "unanimous"
        assert clusters[0]["models_agreed"] is True
        assert sorted(clusters[0]["finding_ids"]) == ["f-001", "f-002"]
        assert "sqli" in clusters[0]["shared_rules"]

    def test_different_patterns_no_cluster(self):
        matrix = {
            "f-001": {"gemini": {"is_exploitable": True}, "gpt-5": {"is_exploitable": True}},
            "f-002": {"gemini": {"is_exploitable": True}, "gpt-5": {"is_exploitable": False}},
        }
        clusters = _build_clusters(matrix, {})
        assert clusters == []

    def test_split_pattern_cluster(self):
        matrix = {
            "f-001": {"gemini": {"is_exploitable": True}, "gpt-5": {"is_exploitable": False}},
            "f-002": {"gemini": {"is_exploitable": True}, "gpt-5": {"is_exploitable": False}},
        }
        clusters = _build_clusters(matrix, {})
        assert len(clusters) == 1
        assert clusters[0]["pattern"] == "split"
        assert clusters[0]["models_agreed"] is False

    def test_abstention_is_its_own_pattern(self):
        """An abstained model (verdict field absent — errored /
        refused record shapes) is a different agreement pattern from
        an explicit False vote. Pre-fix the pattern key defaulted a
        MISSING is_exploitable to False, clustering a finding whose
        second model never produced a verdict together with findings
        that model actually ruled not-exploitable."""
        matrix = {
            "f-001": {"gemini": {"is_exploitable": True},
                      "gpt-5": {"reasoning": "request timed out"}},
            "f-002": {"gemini": {"is_exploitable": True},
                      "gpt-5": {"is_exploitable": False}},
        }
        clusters = _build_clusters(matrix, {})
        assert clusters == []

    def test_matching_abstentions_still_cluster(self):
        # Two-direction: identical (voter, abstainer) patterns DO
        # group — the key change only separates abstention from
        # False; missing-key and schema-nulled None are the SAME
        # abstention pattern (read_verdict folds both to None).
        matrix = {
            "f-001": {"gemini": {"is_exploitable": True},
                      "gpt-5": {"reasoning": "request timed out"}},
            "f-002": {"gemini": {"is_exploitable": True},
                      "gpt-5": {"is_exploitable": None}},
        }
        clusters = _build_clusters(matrix, {})
        assert len(clusters) == 1
        assert sorted(clusters[0]["finding_ids"]) == ["f-001", "f-002"]

    def test_all_abstain_panel_is_not_unanimous(self):
        """A panel where every member abstained (None verdicts —
        errored / refused / schema-failed models) must not mint a
        "unanimous" cluster from zero actual verdicts: pre-fix
        None == None satisfied the agreement check while the same
        findings' confidence signals correctly read no-verdict."""
        matrix = {
            "f-001": {"gemini": {"is_exploitable": None},
                      "gpt-5": {"is_exploitable": None}},
            "f-002": {"gemini": {"is_exploitable": None},
                      "gpt-5": {"is_exploitable": None}},
        }
        clusters = _build_clusters(matrix, {})
        assert len(clusters) == 1
        assert clusters[0]["pattern"] == "no-verdict"
        assert clusters[0]["models_agreed"] is False

    def test_abstainer_does_not_break_unanimity(self):
        """Mirror direction: real voters agreeing + one abstainer is
        still unanimous — abstentions never create (or mask) a
        dispute (the tally contract)."""
        matrix = {
            "f-001": {"gemini": {"is_exploitable": True},
                      "gpt-5": {"is_exploitable": True},
                      "mistral": {"is_exploitable": None}},
            "f-002": {"gemini": {"is_exploitable": True},
                      "gpt-5": {"is_exploitable": True},
                      "mistral": {"is_exploitable": None}},
        }
        clusters = _build_clusters(matrix, {})
        assert len(clusters) == 1
        assert clusters[0]["pattern"] == "unanimous"
        assert clusters[0]["models_agreed"] is True

    def test_multiple_clusters(self):
        matrix = {
            "f-001": {"gemini": {"is_exploitable": True}, "gpt-5": {"is_exploitable": True}},
            "f-002": {"gemini": {"is_exploitable": True}, "gpt-5": {"is_exploitable": True}},
            "f-003": {"gemini": {"is_exploitable": False}, "gpt-5": {"is_exploitable": False}},
            "f-004": {"gemini": {"is_exploitable": False}, "gpt-5": {"is_exploitable": False}},
        }
        clusters = _build_clusters(matrix, {})
        assert len(clusters) == 2


class TestAbstentions:
    """Missing/null is_exploitable is an abstention, never a False
    vote — pre-fix bool(None) turned errored models into 'not
    exploitable' verdicts."""

    def test_abstainer_plus_agreeing_verdicts_still_high(self):
        results = {
            "f-001": _make_result("f-001", [
                _make_analysis("gemini", True),
                _make_analysis("gpt-5", True),
                _make_analysis("claude", None),  # errored — abstains
            ]),
        }
        result = correlate_results(results)
        assert result["confidence_signals"]["f-001"] == "high"

    def test_single_real_verdict_with_abstainers_not_disputed(self):
        results = {
            "f-001": _make_result("f-001", [
                _make_analysis("gemini", True),
                _make_analysis("gpt-5", None),
                _make_analysis("claude", None),
            ]),
        }
        result = correlate_results(results)
        # One real verdict + abstainers is unanimous-among-voters,
        # not a 2-1 majority against.
        assert result["confidence_signals"]["f-001"] == "high"
        assert result["unique_insights"] == []

    def test_all_abstain_is_not_high_negative(self):
        results = {
            "f-001": _make_result("f-001", [
                _make_analysis("gemini", None),
                _make_analysis("gpt-5", None),
            ]),
        }
        result = correlate_results(results)
        # Zero real verdicts must never mint 'high-negative'.
        assert result["confidence_signals"]["f-001"] == "no-verdict"
        assert result["summary"]["agreed"] == 0
        assert result["summary"]["disputed"] == 0

    def test_missing_key_is_abstention_too(self):
        analyses = [
            _make_analysis("gemini", False),
            {"model": "gpt-5", "reasoning": "errored"},  # no key at all
            _make_analysis("claude", False),
        ]
        results = {"f-001": _make_result("f-001", analyses)}
        result = correlate_results(results)
        assert result["confidence_signals"]["f-001"] == "high-negative"

    def test_disputed_majority_excludes_abstainers(self):
        results = {
            "f-001": _make_result("f-001", [
                _make_analysis("gemini", True),
                _make_analysis("gpt-5", True),
                _make_analysis("claude", False),
                _make_analysis("mistral", None),  # abstains
            ]),
        }
        result = correlate_results(results)
        assert result["confidence_signals"]["f-001"] == "disputed"
        # Minority is the single dissenting REAL vote, not the
        # abstainer-inflated fake majority.
        minority = [u["model"] for u in result["unique_insights"]
                    if u["finding_id"] == "f-001"]
        assert minority == ["claude"]


class TestStaleVerdictNormalisation:
    """The active model's per-model entry is refreshed from the
    post-pipeline top-level result — but a present-but-None top-level
    field must never convert a real vote into an abstention."""

    @staticmethod
    def _results(top_exploitable):
        return {
            "f1": {
                "analysed_by": "m1",
                "is_exploitable": top_exploitable,
                "exploitability_score": 0.9,
                "ruling": None,
                "multi_model_analyses": [
                    {"model": "m1", "is_exploitable": True,
                     "exploitability_score": 0.9},
                    {"model": "m2", "is_exploitable": False,
                     "exploitability_score": 0.1},
                ],
            },
        }

    def test_present_none_does_not_clobber_vote(self):
        results = self._results(top_exploitable=None)
        out = correlate_results(results)
        # m1's real True vote survives; the panel stays a 1v1 dispute
        # instead of collapsing to a single-voter "high-negative".
        assert out["agreement_matrix"]["f1"]["m1"]["is_exploitable"] is True
        assert out["confidence_signals"]["f1"] == "disputed"

    def test_real_value_still_normalises(self):
        # Two-direction: a genuine post-pipeline flip IS pulled in.
        results = self._results(top_exploitable=False)
        out = correlate_results(results)
        assert out["agreement_matrix"]["f1"]["m1"]["is_exploitable"] is False
        assert out["confidence_signals"]["f1"] == "high-negative"


class TestTieHandling:
    """A 1-vs-1 dispute has no majority — neither side may be framed
    as the dissenting minority against an implied consensus."""

    @staticmethod
    def _tied():
        return {
            "f1": {
                "analysed_by": "m1",
                "is_exploitable": True,
                "multi_model_analyses": [
                    {"model": "m1", "is_exploitable": True,
                     "reasoning": "yes"},
                    {"model": "m2", "is_exploitable": False,
                     "reasoning": "no"},
                ],
            },
        }

    def test_even_split_lists_both_sides_with_own_verdicts(self):
        out = correlate_results(self._tied())
        insights = out["unique_insights"]
        assert len(insights) == 2
        by_model = {i["model"]: i for i in insights}
        assert by_model["m1"]["verdict"] is True
        assert by_model["m2"]["verdict"] is False
        assert all(i["tie"] is True for i in insights)

    def test_real_minority_still_framed_as_minority(self):
        # Two-direction: a genuine 2v1 keeps the minority framing.
        results = {
            "f1": {
                "analysed_by": "m1",
                "is_exploitable": True,
                "multi_model_analyses": [
                    {"model": "m1", "is_exploitable": True},
                    {"model": "m2", "is_exploitable": True},
                    {"model": "m3", "is_exploitable": False,
                     "reasoning": "dissent"},
                ],
            },
        }
        out = correlate_results(results)
        insights = out["unique_insights"]
        assert len(insights) == 1
        assert insights[0]["model"] == "m3"
        assert insights[0]["verdict"] is False
        assert "tie" not in insights[0]


class TestJunkVerdictShapes:
    def test_string_false_does_not_manufacture_a_dispute(self):
        # Schema drift from a less-sanitized producer (cached/merged
        # multi_model_analyses JSON): model B's verdict arrives as the
        # STRING "false". Boolean coercion in the tally counted it as
        # an EXPLOITABLE vote while the strict model lists in the same
        # function read it as an abstention — the output claimed a
        # "disputed" finding with a one-sided tie listing only model
        # A. Honest answer: one real False vote, one abstainer —
        # high-negative.
        results = {
            "f1": {
                "analysed_by": "model-a",
                "is_exploitable": False,
                "multi_model_analyses": [
                    {"model": "model-a", "is_exploitable": False,
                     "reasoning": "clean"},
                    {"model": "model-b", "is_exploitable": "false",
                     "reasoning": "clean too"},
                ],
            },
        }
        out = correlate_results(results)
        assert out["confidence_signals"]["f1"] == "high-negative"
        assert out["unique_insights"] == []
        assert out["summary"]["disputed"] == 0

    def test_junk_true_shape_never_casts_an_exploitable_vote(self):
        # Same rule on the other side: "true"/1 is not a vote either.
        results = {
            "f1": {
                "analysed_by": "model-a",
                "is_exploitable": False,
                "multi_model_analyses": [
                    {"model": "model-a", "is_exploitable": False},
                    {"model": "model-b", "is_exploitable": "true"},
                    {"model": "model-c", "is_exploitable": 1},
                ],
            },
        }
        out = correlate_results(results)
        assert out["confidence_signals"]["f1"] == "high-negative"
