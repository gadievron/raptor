"""Tests for orchestrator, CC dispatch, cost tracking, and structural grouping."""

import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

# packages/llm_analysis/tests/test_orchestrator.py -> repo root
if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).parents[3]))

from packages.llm_analysis.cc_dispatch import (
    build_schema,
)
from packages.llm_analysis.orchestrator import (
    CUTOFF_SKIP_CONSENSUS,
    CostTracker,
    _check_self_contradiction,
    _merge_results,
    _structural_grouping,
    orchestrate,
)
from packages.llm_analysis.prompts.schemas import FINDING_RESULT_SCHEMA
from packages.llm_analysis.tasks import (
    AggregationTask,
    ConsensusTask,
    ExploitTask,
)


@pytest.fixture(autouse=True)
def _isolated_defense_telemetry(monkeypatch):
    from core.testing.telemetry import pin_defense_telemetry

    pin_defense_telemetry(monkeypatch)


def _own_folders_only():
    """An environment without keys, in which RAPTOR still uses the folders of this test."""
    names = ("RAPTOR_DIR", "HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME",
             "RAPTOR_CONFIG", "RAPTOR_SCORECARD_PATH", "RAPTOR_REGISTRY_HOME")
    return {name: os.environ[name] for name in names if name in os.environ}


def test_the_emptied_environment_keeps_the_files_of_the_test():
    kept = _own_folders_only()
    for name in ("RAPTOR_CONFIG", "RAPTOR_SCORECARD_PATH", "XDG_DATA_HOME"):
        assert kept[name] == os.environ[name]
    assert not [name for name in kept if "KEY" in name or "TOKEN" in name]


def _make_prep_report(findings=None, mode="prep_only"):
    """Create a minimal prep report dict."""
    if findings is None:
        findings = [_make_finding("finding-001", "py/sql-injection", "db.py", 42)]
    return {
        "mode": mode,
        "processed": len(findings),
        "analyzed": 0,
        "exploitable": 0,
        "results": findings,
    }


def _make_finding(finding_id, rule_id, file_path, start_line):
    """Create a minimal finding dict."""
    return {
        "finding_id": finding_id,
        "rule_id": rule_id,
        "file_path": file_path,
        "start_line": start_line,
        "end_line": start_line + 3,
        "level": "error",
        "message": f"Potential {rule_id}",
        "code": "# code here",
        "surrounding_context": "# context here",
    }


def _make_cc_result(finding_id, exploitable=True, score=0.85):
    """Create a valid CC sub-agent result dict.

    Two correctness contracts the validator + cc_dispatch enforce:

    1. Every field weighted in ``core.llm.response_validation``'s
       _FINDING_RESULT_WEIGHTS table needs a value (None is fine for
       nullable fields). Missing high-weight fields drop the
       quality score below 0.5 → cc_dispatch logs a low-quality
       warning and may override is_exploitable.

    2. Self-consistency: ``false_positive_reason`` MUST be None
       when ``is_true_positive=True`` (a true positive is by
       definition NOT a false positive). The validator at
       packages.llm_analysis.validation flags otherwise.

    This fixture sets is_true_positive=True regardless of
    exploitability — a finding can be a true positive AND
    not-exploitable (the bug is real but unreachable) — so
    false_positive_reason stays None throughout.
    """
    return {
        "finding_id": finding_id,
        "is_true_positive": True,
        "is_exploitable": exploitable,
        "exploitability_score": score,
        "confidence": "high" if exploitable else "low",
        "severity_assessment": "high" if exploitable else "low",
        "ruling": "exploitable" if exploitable else "not_exploitable",
        "reasoning": "Test reasoning",
        "attack_scenario": "Test scenario" if exploitable else None,
        "exploit_code": "# exploit" if exploitable else None,
        "patch_code": "# patch",
        "cvss_vector": (
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            if exploitable else None
        ),
        "cvss_score_estimate": 9.8 if exploitable else None,
        "vuln_type": "sql_injection" if exploitable else None,
        "cwe_id": "CWE-89" if exploitable else None,
        "dataflow_summary": (
            "input → query" if exploitable else None
        ),
        "remediation": "use parameterised queries" if exploitable else None,
        # ``is_true_positive=True`` above means this finding is NOT
        # a false positive, so the reason field MUST be None — see
        # contract (2) in the docstring.
        "false_positive_reason": None,
        # No fields beyond FINDING_RESULT_SCHEMA's properties —
        # cc_dispatch enforces the strict unknown-field floor and
        # rejects responses carrying keys outside the declared schema.
        "tool": "test",
        "rule_id": "test/rule",
    }


def _mock_subprocess_ok(results_by_call):
    """Create a run_untrusted_networked mock that returns the right result
    for each finding.

    ``results_by_call`` may be either:

    * a dict ``{finding_id: result_json}`` — preferred for parallel
      dispatch, matched against the prompt the test passes via
      ``input=`` kwarg;
    * a list — legacy positional behaviour, returned in call order.

    Parallel orchestration dispatches findings in non-deterministic
    order; positional matching returns the WRONG result for the
    wrong finding_id, the orchestrator then retries to correct, and
    the retry mock returns clamped-to-last results which compounds
    the mismatch. Dict-keyed matching is order-independent.
    """
    if isinstance(results_by_call, dict):
        def mock_run_by_marker(cmd, **kwargs):
            # Each dict key is a substring (e.g. file path) the
            # caller picked because it appears in the prompt for
            # exactly one finding. The build_analysis_prompt_bundle
            # builder embeds rule_id / file_path / line info in the
            # prompt, but NOT the synthetic ``finding_id`` the test
            # uses for its own bookkeeping — match on something the
            # prompt actually carries.
            result = MagicMock()
            result.returncode = 0
            prompt = kwargs.get("input", "") or ""
            chosen = None
            for marker, payload in results_by_call.items():
                if marker in prompt:
                    chosen = payload
                    break
            if chosen is None:
                # No marker matched — return the first entry so the
                # orchestrator's retry logic still sees something
                # parseable rather than crashing on empty stdout.
                chosen = next(iter(results_by_call.values()))
            result.stdout = chosen
            result.stderr = ""
            return result

        return mock_run_by_marker

    call_count = [0]

    def mock_run(cmd, **kwargs):
        result = MagicMock()
        result.returncode = 0
        result.stdout = results_by_call[min(call_count[0], len(results_by_call) - 1)]
        result.stderr = ""
        call_count[0] += 1
        return result

    return mock_run


@pytest.fixture(autouse=True)
def _clear_prep_caches():
    """Prepare source and flow context into private, fixture-owned caches."""
    from contextlib import ExitStack
    from importlib import import_module

    from core.testing.module_state import isolated_module_state
    with ExitStack() as scope:
        inject_mod = import_module("packages.llm_analysis.source_intel_inject")
        scope.enter_context(isolated_module_state(
            inject_mod, {"_SI_RESULT_CACHE": {}, "_SI_FLAGS_CACHE": {}},
            lock=inject_mod._SI_LOCK,
        ))
        scope.enter_context(isolated_module_state(
            inject_mod, {"_SIG_MEMO": {}}, lock=inject_mod._SIG_MEMO_LOCK,
        ))
        flow_mod = import_module("packages.llm_analysis.flow_context_inject")
        scope.enter_context(isolated_module_state(
            flow_mod, {"_FC_CACHE": {}}, lock=flow_mod._FC_LOCK,
        ))
        yield


class TestOrchestrate:
    """Test the main orchestrate() function routing."""

    @pytest.mark.parametrize("generation_role", ["exploit", "code", "analysis", None])
    def test_generation_model_role_reaches_client(self, tmp_path, generation_role):
        """Real resolution and dispatch route both generators independently of analysis."""
        from core.llm.config import LLMConfig, ModelConfig
        from core.security.envelope_probe import ProbeResult

        analysis = ModelConfig(provider="anthropic", model_name="analysis-test",
                               role="analysis" if generation_role else None)
        code = ModelConfig(provider="ollama", model_name="code-test", role="code")
        exploit = ModelConfig(provider="ollama", model_name="exploit-test", role="exploit")
        specialists = ([code, exploit] if generation_role == "exploit" else
                       [code] if generation_role == "code" else [])
        # A competing fallback makes the primary-only cases non-vacuous:
        # generation must not select a secondary model just because it exists.
        specialists.append(ModelConfig(provider="ollama", model_name="fallback-test",
                                       role="fallback" if generation_role else None))
        expected = exploit if generation_role == "exploit" else (
            code if generation_role == "code" else analysis)
        config = LLMConfig(primary_model=analysis, fallback_models=specialists,
                           max_cost_per_scan=0)
        report_path = tmp_path / "report.json"
        report_path.write_text(json.dumps(_make_prep_report()))
        # Keep generation out of the analysis response so neither generation
        # task can be skipped because the fixture already supplied its output.
        analysis_result = _make_cc_result("finding-001")
        analysis_result["exploit_code"] = None
        analysis_result["patch_code"] = None
        probe = ProbeResult(compatible=True, valid_json=True, correct_verdict=True,
                            nonce_leaked=False, raw_response="{}")

        def response(model, **payload):
            return SimpleNamespace(cost=0, tokens_used=0, duration=0,
                                   model=model.model_name, resolved_model=None, **payload)

        with patch("core.llm.client.LLMClient") as client_cls, \
             patch("core.security.envelope_probe.probe_envelope_compatibility",
                   return_value=probe), \
             patch("packages.llm_analysis.prefilter.make_prefilter_fn", return_value=None), \
             patch("packages.llm_analysis.tasks.PatchTask._gate_patch", return_value=None):
            client = client_cls.return_value
            client.config = config
            client.short_circuits = 0
            client.scorecard = None
            client.get_fired_models.return_value = []
            client.generate_structured.return_value = response(analysis, result=analysis_result)
            client.generate.return_value = response(expected, content="# generated fixture")
            result = orchestrate(
                prep_report_path=report_path, repo_path=tmp_path,
                out_dir=tmp_path / "orch", llm_config=config, max_parallel=1,
                dataflow_validation_enabled=False, deep_validate_disabled=True,
            )

        assert result is not None
        assert client.generate_structured.call_count == 1
        assert client.generate_structured.call_args.kwargs["model_config"] is analysis
        assert client.generate.call_count == 2
        assert all(call.kwargs["model_config"] is expected for call in client.generate.call_args_list)
        finding = result["results"][0]
        assert finding["exploit_code"] == "# generated fixture"
        assert finding["patch_code"] == "# generated fixture"

    def test_full_report_passthrough(self, tmp_path):
        """mode:'full' returns None (Phase 3 already did analysis)."""
        report = _make_prep_report(mode="full")
        report_path = tmp_path / "report.json"
        report_path.write_text(json.dumps(report))

        result = orchestrate(
            prep_report_path=report_path,
            repo_path=tmp_path,
            out_dir=tmp_path / "orch",
        )
        assert result is None

    def test_inside_cc_still_dispatches(self, tmp_path):
        """Inside CC (CLAUDECODE=1), dispatches subprocesses like outside CC."""
        report = _make_prep_report()
        report_path = tmp_path / "report.json"
        report_path.write_text(json.dumps(report))

        cc_result = json.dumps(_make_cc_result("finding-001"))

        with patch.dict(os.environ, {"CLAUDECODE": "1"}), \
             patch("core.llm.cc_adapter.resolve_claude_cli", return_value="/usr/bin/claude"), \
             patch("core.sandbox.run_untrusted_networked",
                   side_effect=_mock_subprocess_ok([cc_result])):
            result = orchestrate(
                prep_report_path=report_path,
                repo_path=tmp_path,
                out_dir=tmp_path / "orch",
            )

        assert result is not None
        assert result["mode"] == "orchestrated"

    def test_no_claude_binary(self, tmp_path):
        """No claude on PATH -> returns None with warning."""
        report = _make_prep_report()
        report_path = tmp_path / "report.json"
        report_path.write_text(json.dumps(report))

        with patch.dict(os.environ, _own_folders_only(), clear=True), \
             patch("core.llm.cc_adapter.resolve_claude_cli", return_value=None):
            result = orchestrate(
                prep_report_path=report_path,
                repo_path=tmp_path,
                out_dir=tmp_path / "orch",
            )
        assert result is None

    def test_corrupt_report(self, tmp_path):
        """Corrupt JSON in Phase 3 report -> returns None."""
        report_path = tmp_path / "report.json"
        report_path.write_text("not json {{{")

        result = orchestrate(
            prep_report_path=report_path,
            repo_path=tmp_path,
            out_dir=tmp_path / "orch",
        )
        assert result is None

    def test_missing_report(self, tmp_path):
        """Missing Phase 3 report file -> returns None."""
        result = orchestrate(
            prep_report_path=tmp_path / "nonexistent.json",
            repo_path=tmp_path,
            out_dir=tmp_path / "orch",
        )
        assert result is None

    def test_an_empty_answer_is_not_counted_as_analysed(self, tmp_path, capsys):
        report_path = tmp_path / "report.json"
        report_path.write_text(json.dumps(_make_prep_report(findings=[
            _make_finding("f-001", "py/sql-injection", "db.py", 42),
            _make_finding("f-002", "js/xss", "template.js", 18)])))
        good = {key: value for key, value in _make_cc_result("f-001").items()
                if key not in {"exploit_code", "patch_code", "tool", "rule_id"}}
        answers = {"db.py": json.dumps(good), "template.js": json.dumps({"finding_id": "f-002"})}

        with patch.dict(os.environ, {"RAPTOR_DIR": os.environ["RAPTOR_DIR"]}, clear=True), \
             patch("core.llm.cc_adapter.resolve_claude_cli", return_value="/usr/bin/claude"), \
             patch("core.sandbox.run_untrusted_networked", side_effect=_mock_subprocess_ok(answers)):
            result = orchestrate(prep_report_path=report_path, repo_path=tmp_path, out_dir=tmp_path / "orch")

        assert "error" not in result["results"][1]
        assert result["orchestration"]["findings_analysed"] == 1
        assert result["orchestration"]["findings_failed"] == 0
        assert "1 analysed, 1 without a usable answer" in capsys.readouterr().out

    def test_dispatches_per_finding(self, tmp_path):
        """Dispatches one CC agent per finding and merges results."""
        findings = [
            _make_finding("f-001", "py/sql-injection", "db.py", 42),
            _make_finding("f-002", "js/xss", "template.js", 18),
        ]
        report = _make_prep_report(findings=findings)
        report_path = tmp_path / "report.json"
        report_path.write_text(json.dumps(report))

        # Dict-keyed mock so parallel dispatch returns the right
        # result for each finding regardless of completion order.
        # Keys must be substrings the analysis prompt embeds — the
        # builder uses rule_id / file_path / line, NOT the synthetic
        # finding_id this test assigns. ``db.py`` / ``template.js``
        # are distinctive enough to identify each finding's prompt.
        #
        # Payloads must conform to the analysis schema the dispatch
        # passes to invoke_cc_simple — cc_dispatch's strict floor
        # rejects responses carrying keys outside it (finding_id is
        # transport-injected and exempted). _make_cc_result carries
        # extra merge-level fields, so strip them here.
        def _schema_conformant(d):
            drop = {"exploit_code", "patch_code", "tool", "rule_id"}
            return {k: v for k, v in d.items() if k not in drop}

        cc_results = {
            "db.py": json.dumps(
                _schema_conformant(_make_cc_result("f-001", exploitable=True))
            ),
            "template.js": json.dumps(
                _schema_conformant(
                    _make_cc_result("f-002", exploitable=False, score=0.1)
                )
            ),
        }

        with patch.dict(os.environ, _own_folders_only(), clear=True), \
             patch("core.llm.cc_adapter.resolve_claude_cli", return_value="/usr/bin/claude"), \
             patch("core.sandbox.run_untrusted_networked",
                   side_effect=_mock_subprocess_ok(cc_results)):
            result = orchestrate(
                prep_report_path=report_path,
                repo_path=tmp_path,
                out_dir=tmp_path / "orch",
            )

        assert result is not None
        assert result["mode"] == "orchestrated"
        assert result["orchestration"]["findings_analysed"] == 2
        assert result["orchestration"]["findings_failed"] == 0
        assert result["exploitable"] == 1

        # Verify merged report was written
        out_file = tmp_path / "orch" / "orchestrated_report.json"
        assert out_file.exists()

    def test_sloppy_response_normalised_through_pipeline(self, tmp_path):
        """Sloppy LLM output is normalised by response validation in cc_dispatch."""
        findings = [_make_finding("f-001", "py/sql-injection", "db.py", 42)]
        report = _make_prep_report(findings=findings)
        report_path = tmp_path / "report.json"
        report_path.write_text(json.dumps(report))

        sloppy = {
            "finding_id": "f-001",
            "is_true_positive": "yes",          # string, not bool
            "is_exploitable": "True",            # string, not bool
            "exploitability_score": "0.85",      # string, not float
            "severity_assessment": "HIGH",       # uppercase
            "confidence": "Medium",              # title case
            "ruling": "Validated",               # title case
            "vuln_type": "sqli",                 # alias
            "reasoning": "Input reaches query unsanitised.",
            "attack_scenario": "Inject SQL via name parameter.",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cwe_id": "CWE-89",
        }
        cc_results = [json.dumps(sloppy)]

        with patch.dict(os.environ, _own_folders_only(), clear=True), \
             patch("core.llm.cc_adapter.resolve_claude_cli", return_value="/usr/bin/claude"), \
             patch("core.sandbox.run_untrusted_networked",
                   side_effect=_mock_subprocess_ok(cc_results)):
            result = orchestrate(
                prep_report_path=report_path,
                repo_path=tmp_path,
                out_dir=tmp_path / "orch",
            )

        assert result is not None
        finding = result["results"][0]

        # Bool coercion: string "True"/"yes" → True
        assert finding["is_true_positive"] is True
        assert finding["is_exploitable"] is True
        assert finding["exploitable"] is True

        # Numeric coercion: string "0.85" → 0.85
        assert finding["exploitability_score"] == 0.85

        # Domain normalisation: uppercase/titlecase → lowercase
        # severity_assessment is overwritten by score_finding() from CVSS vector
        # (9.8 = critical), so we check confidence and ruling instead
        assert finding["confidence"] == "medium"
        assert finding["ruling"] == "validated"

        # Vuln type alias normalisation: "sqli" → "sql_injection"
        assert finding["vuln_type"] == "sql_injection"

    def test_empty_findings(self, tmp_path):
        """No findings in report -> returns None."""
        report = _make_prep_report(findings=[])
        report_path = tmp_path / "report.json"
        report_path.write_text(json.dumps(report))

        with patch.dict(os.environ, _own_folders_only(), clear=True), \
             patch("core.llm.cc_adapter.resolve_claude_cli", return_value="/usr/bin/claude"):
            result = orchestrate(
                prep_report_path=report_path,
                repo_path=tmp_path,
                out_dir=tmp_path / "orch",
            )
        assert result is None

    def test_auth_failure_aborts_remaining(self, tmp_path):
        """Auth failure on first completed finding aborts remaining dispatch."""
        findings = [
            _make_finding("f-001", "py/sql-injection", "db.py", 42),
            _make_finding("f-002", "js/xss", "template.js", 18),
            _make_finding("f-003", "py/path-injection", "io.py", 10),
        ]
        report = _make_prep_report(findings=findings)
        report_path = tmp_path / "report.json"
        report_path.write_text(json.dumps(report))

        def mock_run(cmd, **kwargs):
            result = MagicMock()
            result.returncode = 1
            result.stdout = ""
            result.stderr = "Error 401 Unauthorized"
            return result

        with patch.dict(os.environ, _own_folders_only(), clear=True), \
             patch("core.llm.cc_adapter.resolve_claude_cli", return_value="/usr/bin/claude"), \
             patch("core.sandbox.run_untrusted_networked", side_effect=mock_run):
            result = orchestrate(
                prep_report_path=report_path,
                repo_path=tmp_path,
                out_dir=tmp_path / "orch",
            )

        # Should still produce a report, but with all findings failed/aborted
        assert result is not None
        assert result["orchestration"]["findings_analysed"] == 0
        assert result["orchestration"]["findings_failed"] > 0


class TestMergeResults:
    """Test merging CC results back into prep report."""

    def test_preserves_prep_data(self):
        """CC results are merged but prep data (code, dataflow) is preserved."""
        finding = _make_finding("f-001", "py/sql-injection", "db.py", 42)
        finding["code"] = "original code"
        finding["has_dataflow"] = True

        report = _make_prep_report(findings=[finding])
        cc_results = [_make_cc_result("f-001")]

        merged = _merge_results(report, cc_results)

        result = merged["results"][0]
        assert result["code"] == "original code"
        assert result["has_dataflow"] is True
        assert result["exploitable"] is True
        assert result["reasoning"] == "Test reasoning"

    def test_does_not_mutate_original(self):
        """Merging does not mutate the original prep report.

        Pre-fix the snapshot was a shallow `report["results"][0].copy()`
        and the assertion was `"analysis" not in report["results"][0]
        OR report["results"][0] == original_finding`. The OR weakened
        the test to "either the merge didn't add `analysis`, OR the
        finding is still equal" — which a buggy merge that mutated
        nested dicts but added the analysis key would satisfy if the
        nested mutation happened to keep the dict equal under shallow
        comparison.

        Use `copy.deepcopy` for the "before" snapshot of the WHOLE
        report and compare the whole thing post-merge. Catches any
        mutation at any depth.
        """
        import copy
        finding = _make_finding("f-001", "py/sql-injection", "db.py", 42)
        report = _make_prep_report(findings=[finding])
        snapshot = copy.deepcopy(report)

        cc_results = [_make_cc_result("f-001")]
        _merge_results(report, cc_results)

        # Original report must be unchanged at every depth.
        assert report == snapshot, (
            f"_merge_results mutated input report; "
            f"diff: {report} != {snapshot}"
        )

    def test_failed_finding_preserved(self):
        """Findings with CC errors keep prep data and get cc_error field."""
        report = _make_prep_report()
        cc_results = [{"finding_id": "finding-001", "error": "timeout"}]

        merged = _merge_results(report, cc_results)
        result = merged["results"][0]
        assert "cc_error" in result

    def test_failed_finding_includes_debug_path(self):
        """Failed findings with debug files include the path."""
        report = _make_prep_report()
        cc_results = [{"finding_id": "finding-001", "error": "parse error",
                       "cc_debug_file": "debug/cc_finding-001.txt"}]

        merged = _merge_results(report, cc_results)
        result = merged["results"][0]
        assert result["cc_debug_file"] == "debug/cc_finding-001.txt"

    def test_mode_set_to_orchestrated(self):
        """Merged report has mode 'orchestrated'."""
        report = _make_prep_report()
        cc_results = [_make_cc_result("finding-001")]

        merged = _merge_results(report, cc_results)
        assert merged["mode"] == "orchestrated"

    def test_no_exploits_flag_drops_exploit_code(self):
        """With no_exploits=True, exploit_code is not merged even if agent returned it."""
        finding = _make_finding("f-001", "py/sql-injection", "db.py", 42)
        report = _make_prep_report(findings=[finding])
        cc_results = [_make_cc_result("f-001", exploitable=True)]

        merged = _merge_results(report, cc_results, no_exploits=True)
        result = merged["results"][0]
        assert result["exploitable"] is True
        assert result.get("has_exploit") is not True
        assert "exploit_code" not in result
        assert merged["exploits_generated"] == 0

    def test_counters_updated(self):
        """Exploit/patch counters reflect CC results."""
        findings = [
            _make_finding("f-001", "py/sql-injection", "db.py", 42),
            _make_finding("f-002", "js/xss", "template.js", 18),
        ]
        report = _make_prep_report(findings=findings)
        cc_results = [
            _make_cc_result("f-001", exploitable=True),
            _make_cc_result("f-002", exploitable=False, score=0.1),
        ]

        merged = _merge_results(report, cc_results)
        assert merged["analyzed"] == 2
        assert merged["exploitable"] == 1
        assert merged["exploits_generated"] == 1  # Only f-001 has exploit_code
        assert merged["patches_generated"] == 1   # Only exploitable f-001 gets patch


class TestFindingResultSchema:
    """Test the output schema constant."""

    def test_schema_is_valid_json_schema(self):
        """FINDING_RESULT_SCHEMA is a valid JSON Schema object."""
        assert FINDING_RESULT_SCHEMA["type"] == "object"
        assert "properties" in FINDING_RESULT_SCHEMA
        assert "required" in FINDING_RESULT_SCHEMA
        assert "finding_id" in FINDING_RESULT_SCHEMA["required"]
        assert "reasoning" in FINDING_RESULT_SCHEMA["required"]

    def test_schema_serializable(self):
        """Schema can be serialized to JSON (for --json-schema flag)."""
        serialized = json.dumps(FINDING_RESULT_SCHEMA)
        parsed = json.loads(serialized)
        assert parsed == FINDING_RESULT_SCHEMA

    def test_score_has_range(self):
        """exploitability_score has min/max constraints."""
        score_schema = FINDING_RESULT_SCHEMA["properties"]["exploitability_score"]
        assert score_schema["minimum"] == 0
        assert score_schema["maximum"] == 1


class TestBuildSchema:
    """Test dynamic schema construction."""

    def test_default_includes_all_fields(self):
        """Default schema includes exploit_code and patch_code."""
        schema = build_schema()
        assert "exploit_code" in schema["properties"]
        assert "patch_code" in schema["properties"]

    def test_no_exploits_removes_exploit_code(self):
        """--no-exploits removes exploit_code from schema."""
        schema = build_schema(no_exploits=True)
        assert "exploit_code" not in schema["properties"]
        assert "patch_code" in schema["properties"]

    def test_no_patches_removes_patch_code(self):
        """--no-patches removes patch_code from schema."""
        schema = build_schema(no_patches=True)
        assert "exploit_code" in schema["properties"]
        assert "patch_code" not in schema["properties"]

    def test_both_flags_removes_both(self):
        """Both flags remove both fields."""
        schema = build_schema(no_exploits=True, no_patches=True)
        assert "exploit_code" not in schema["properties"]
        assert "patch_code" not in schema["properties"]

    def test_does_not_mutate_base_schema(self):
        """Building a schema doesn't mutate FINDING_RESULT_SCHEMA."""
        build_schema(no_exploits=True, no_patches=True)
        assert "exploit_code" in FINDING_RESULT_SCHEMA["properties"]
        assert "patch_code" in FINDING_RESULT_SCHEMA["properties"]

    def test_ruling_field_is_enum_constrained(self):
        """Regression: ``ruling`` field carries an ``enum`` constraint
        matching the documented AGENTIC_RULING_VALUES (plus None).
        Pre-fix the field accepted any string — Haiku organically
        emitted ``not_called`` on a multi-model run because
        the C1 prompt surfaces ``Verdict: NOT_CALLED``. Structured-
        output providers (Gemini / Anthropic tool-use) honour the
        enum, so this forces the LLM to map to canonical vocabulary
        rather than invent near-synonyms."""
        from core.schema_constants import AGENTIC_RULING_VALUES
        ruling = FINDING_RESULT_SCHEMA["properties"]["ruling"]
        assert "enum" in ruling, (
            "ruling field must carry an enum constraint — pre-fix "
            "this was missing, allowing arbitrary strings"
        )
        # The 6 documented values + None for "LLM declined to rule".
        assert set(ruling["enum"]) == set(AGENTIC_RULING_VALUES) | {None}, (
            f"ruling enum must match AGENTIC_RULING_VALUES; "
            f"got {ruling['enum']!r}"
        )


# ── Structural Grouping ─────────────────────────────────────────────

class TestStructuralGrouping:
    def test_same_file_groups(self):
        results = [
            {"finding_id": "f-001", "file_path": "db.py", "rule_id": "sqli"},
            {"finding_id": "f-002", "file_path": "db.py", "rule_id": "xss"},
        ]
        groups = _structural_grouping(results)
        file_groups = [g for g in groups if g["criterion"] == "file_path"]
        assert len(file_groups) == 1
        assert set(file_groups[0]["finding_ids"]) == {"f-001", "f-002"}

    def test_same_rule_groups(self):
        results = [
            {"finding_id": "f-001", "file_path": "a.py", "rule_id": "sqli"},
            {"finding_id": "f-002", "file_path": "b.py", "rule_id": "sqli"},
            {"finding_id": "f-003", "file_path": "c.py", "rule_id": "xss"},
            {"finding_id": "f-004", "file_path": "d.py", "rule_id": "path_traversal"},
        ]
        groups = _structural_grouping(results)
        rule_groups = [g for g in groups if g["criterion"] == "rule_id"]
        assert len(rule_groups) == 1
        assert set(rule_groups[0]["finding_ids"]) == {"f-001", "f-002"}

    def test_no_transitive_closure(self):
        """A-B share file, B-C share rule. A and C should NOT be in same group."""
        results = [
            {"finding_id": "f-001", "file_path": "db.py", "rule_id": "sqli"},
            {"finding_id": "f-002", "file_path": "db.py", "rule_id": "xss"},
            {"finding_id": "f-003", "file_path": "api.py", "rule_id": "xss"},
        ]
        groups = _structural_grouping(results)
        # f-001 and f-003 should NOT be in the same group
        for g in groups:
            ids = set(g["finding_ids"])
            assert not ({"f-001", "f-003"} <= ids and "f-002" not in ids)

    def test_overlapping_groups(self):
        """A finding can appear in multiple groups."""
        results = [
            {"finding_id": "f-001", "file_path": "db.py", "rule_id": "sqli"},
            {"finding_id": "f-002", "file_path": "db.py", "rule_id": "xss"},
            {"finding_id": "f-003", "file_path": "api.py", "rule_id": "sqli"},
            {"finding_id": "f-004", "file_path": "util.py", "rule_id": "path_traversal"},
        ]
        groups = _structural_grouping(results)
        # f-001 should appear in both a file group (db.py) and a rule group (sqli)
        f001_groups = [g for g in groups if "f-001" in g["finding_ids"]]
        assert len(f001_groups) >= 2

    def test_independent_findings_no_group(self):
        results = [
            {"finding_id": "f-001", "file_path": "a.py", "rule_id": "sqli"},
            {"finding_id": "f-002", "file_path": "b.py", "rule_id": "xss"},
        ]
        groups = _structural_grouping(results)
        assert len(groups) == 0

    def test_smt_shared_witness_groups_findings_with_same_model(self):
        """Two findings whose Tier 4 SMT witness has the same
        variable=value model end up in the same `smt_shared_witness`
        group. Z3 has effectively said the same concrete attacker
        input triggers both — single attack vector, operator should
        test them together."""
        results = [
            {"finding_id": "f-001", "file_path": "a.c", "rule_id": "r1",
             "smt_witness": {
                 "model": {"count": 268435456, "total": 0},
                 "anon_var_map": {},
             }},
            {"finding_id": "f-002", "file_path": "b.c", "rule_id": "r2",
             "smt_witness": {
                 "model": {"count": 268435456, "total": 0},
                 "anon_var_map": {},
             }},
        ]
        groups = _structural_grouping(results)
        witness_groups = [g for g in groups if g["criterion"] == "smt_shared_witness"]
        assert len(witness_groups) == 1
        assert set(witness_groups[0]["finding_ids"]) == {"f-001", "f-002"}
        # criterion_value must be human-readable (not just `tuple(...)`)
        assert "count=268435456" in witness_groups[0]["criterion_value"]

    def test_smt_shared_witness_skips_pure_anon_models(self):
        """Two findings with the SAME `_anon_N` model but NO
        anon_var_map decoder are NOT grouped — pure-opaque
        witnesses are Z3 picking the smallest BV that satisfies the
        condition (not a meaningful shared attacker input). Pre-
        check that the spurious grouping doesn't fire."""
        results = [
            {"finding_id": "f-001", "file_path": "a.c", "rule_id": "r1",
             "smt_witness": {
                 "model": {"_anon_0": 32},
                 "anon_var_map": {},  # NO decoding
             }},
            {"finding_id": "f-002", "file_path": "b.c", "rule_id": "r2",
             "smt_witness": {
                 "model": {"_anon_0": 32},
                 "anon_var_map": {},
             }},
        ]
        groups = _structural_grouping(results)
        assert not any(g["criterion"] == "smt_shared_witness" for g in groups), (
            "Pure-opaque _anon_N witness should not produce a shared-witness "
            "group — the value is Z3's choice, not a real attacker input"
        )

    def test_smt_shared_witness_groups_decoded_anon_models(self):
        """When the SAME `_anon_N` value DOES have a decoder
        (anon_var_map), the witness describes a real attacker-
        visible quantity (e.g. strlen(argv[1])=32). Group them."""
        results = [
            {"finding_id": "f-001", "file_path": "a.c", "rule_id": "r1",
             "smt_witness": {
                 "model": {"_anon_0": 32},
                 "anon_var_map": {"_anon_0": "strlen(argv[1])"},
             }},
            {"finding_id": "f-002", "file_path": "b.c", "rule_id": "r2",
             "smt_witness": {
                 "model": {"_anon_0": 32},
                 "anon_var_map": {"_anon_0": "strlen(argv[1])"},
             }},
        ]
        groups = _structural_grouping(results)
        witness_groups = [g for g in groups if g["criterion"] == "smt_shared_witness"]
        assert len(witness_groups) == 1
        assert set(witness_groups[0]["finding_ids"]) == {"f-001", "f-002"}

    def test_smt_no_witness_no_group(self):
        """No smt_witness field, or empty model, contributes no
        grouping signal."""
        results = [
            {"finding_id": "f-001", "file_path": "a.c"},
            {"finding_id": "f-002", "file_path": "b.c",
             "smt_witness": {"model": {}}},
            {"finding_id": "f-003", "file_path": "c.c",
             "smt_witness": {}},
        ]
        groups = _structural_grouping(results)
        assert not any(g["criterion"] == "smt_shared_witness" for g in groups)

    def test_shared_dataflow_source(self):
        results = [
            {"finding_id": "f-001", "file_path": "a.py", "rule_id": "sqli",
             "dataflow": {"source": {"file": "routes.py", "line": 15}}},
            {"finding_id": "f-002", "file_path": "b.py", "rule_id": "xss",
             "dataflow": {"source": {"file": "routes.py", "line": 15}}},
        ]
        groups = _structural_grouping(results)
        source_groups = [g for g in groups if g["criterion"] == "dataflow_source"]
        assert len(source_groups) == 1



# ── CostTracker ──────────────────────────────────────────────────────

class TestCostTracker:
    @pytest.mark.parametrize("ceiling,serialized", [(float("inf"), None), (10.0, 10.0), (0.0, 0.0)])
    def test_cost_summary_is_strict_json_and_preserves_enforcement(self, ceiling, serialized):
        tracker = CostTracker(max_cost=ceiling)
        tracker.add_cost("fixture-model", 0.25, tokens=100)
        summary = json.loads(json.dumps(tracker.get_summary(), allow_nan=False))
        assert summary["max_cost"] == serialized
        assert summary["total_cost"] == 0.25
        assert summary["total_tokens"] == 100
        assert tracker._max_cost == ceiling

    def test_basic_tracking(self):
        ct = CostTracker(max_cost=10.0)
        ct.add_cost("opus", 3.0)
        ct.add_cost("opus", 2.0)
        assert ct.total_cost == 5.0

    def test_per_model_breakdown(self):
        ct = CostTracker(max_cost=10.0)
        ct.add_cost("opus", 3.0)
        ct.add_cost("gemini", 2.0)
        summary = ct.get_summary()
        assert summary["cost_by_model"]["opus"] == 3.0
        assert summary["cost_by_model"]["gemini"] == 2.0

    # ------------------------------------------------------------------
    # Pre-fix these tests called CostTracker.should_skip_consensus /
    # should_skip_exploits / should_single_model — three predicates the
    # orchestrator marks deprecated (each emits DeprecationWarning;
    # only these legacy tests still hit them). Migrate to the
    # supported API `should_skip_phase(n_calls, model_name,
    # cutoff_ratio, phase_name)` and source the cutoffs from the
    # Task classes' `budget_cutoff` class-vars so the test matches
    # the actual orchestrator path. `n_calls=0` makes the projection
    # equal the current total (estimate == 0), which preserves the
    # cost-vs-cutoff threshold check the old tests exercised.
    # ------------------------------------------------------------------

    def test_skip_consensus_at_consensus_cutoff(self):
        ct = CostTracker(max_cost=10.0)
        cutoff = ConsensusTask.budget_cutoff  # 0.70
        ct.add_cost("opus", cutoff * 10.0 - 0.1)  # just under (e.g. 6.9)
        assert ct.should_skip_phase(0, "unknown-model", cutoff, "consensus") is False
        ct.add_cost("opus", 0.2)  # cross the threshold
        assert ct.should_skip_phase(0, "unknown-model", cutoff, "consensus") is True

    def test_skip_exploits_at_exploit_cutoff(self):
        ct = CostTracker(max_cost=10.0)
        cutoff = ExploitTask.budget_cutoff  # 0.85
        ct.add_cost("opus", cutoff * 10.0 - 0.1)  # just under (e.g. 8.4)
        assert ct.should_skip_phase(0, "unknown-model", cutoff, "exploits") is False
        ct.add_cost("opus", 0.2)
        assert ct.should_skip_phase(0, "unknown-model", cutoff, "exploits") is True

    def test_single_model_at_aggregation_cutoff(self):
        ct = CostTracker(max_cost=10.0)
        cutoff = AggregationTask.budget_cutoff  # 0.95
        ct.add_cost("opus", cutoff * 10.0 - 0.1)  # just under (e.g. 9.4)
        assert ct.should_skip_phase(0, "unknown-model", cutoff, "aggregation") is False
        ct.add_cost("opus", 0.2)
        assert ct.should_skip_phase(0, "unknown-model", cutoff, "aggregation") is True

    def test_no_budget_never_skips(self):
        ct = CostTracker(max_cost=0)
        ct.add_cost("opus", 100.0)
        # max_cost <= 0 → should_skip_phase early-returns False,
        # regardless of how much has been spent. Pin this for every
        # task-class cutoff that production orchestrator uses.
        assert ct.should_skip_phase(0, "opus", ConsensusTask.budget_cutoff, "consensus") is False
        assert ct.should_skip_phase(0, "opus", ExploitTask.budget_cutoff, "exploits") is False
        assert ct.should_skip_phase(0, "opus", AggregationTask.budget_cutoff, "aggregation") is False

    def test_estimate_cost(self):
        ct = CostTracker(max_cost=10.0)
        est = ct.estimate_cost(50, n_consensus_models=1, model_name="unknown-model")
        # Falls back to default $0.03/call: 100 calls * 0.03 = 3.0
        assert est == 3.0



# ── CostTracker Phase Skip ──────────────────────────────────────────

class TestCostTrackerPhaseSkip:
    def test_should_skip_phase_when_over_budget(self):
        ct = CostTracker(max_cost=10.0)
        ct.add_cost("opus", 8.0)  # 80% spent
        # Consensus cutoff is 70%, estimate for 50 calls ≈ $1.50
        assert ct.should_skip_phase(50, "opus", CUTOFF_SKIP_CONSENSUS, "consensus") is True

    def test_should_not_skip_phase_when_within_budget(self):
        ct = CostTracker(max_cost=10.0)
        ct.add_cost("opus", 2.0)  # 20% spent
        assert ct.should_skip_phase(10, "opus", CUTOFF_SKIP_CONSENSUS, "consensus") is False

    def test_no_budget_never_skips_phase(self):
        ct = CostTracker(max_cost=0)
        ct.add_cost("opus", 100.0)
        assert ct.should_skip_phase(1000, "opus", CUTOFF_SKIP_CONSENSUS, "consensus") is False


class TestMergePrepProtection:
    def test_prep_data_not_overwritten_by_dispatch(self):
        """Dispatch result keys that match prep data should not overwrite."""
        finding = _make_finding("f-001", "py/sql-injection", "db.py", 42)
        finding["code"] = "original prep code"
        report = _make_prep_report(findings=[finding])

        # Simulate a dispatch result that tries to overwrite prep fields
        cc_result = _make_cc_result("f-001", exploitable=True)
        cc_result["code"] = "INJECTED CODE"
        cc_result["file_path"] = "/etc/shadow"

        merged = _merge_results(report, [cc_result])
        result = merged["results"][0]

        # Prep data should be preserved
        assert result["code"] == "original prep code"
        assert result["file_path"] == "db.py"
        # Analysis data should still come through
        assert result["is_exploitable"] is True


class TestSelfConsistency:
    def test_flags_false_positive_contradiction(self):
        results = {
            "f-001": {
                "is_true_positive": True,
                "is_exploitable": True,
                "reasoning": "This is a false positive because the input is sanitised.",
            }
        }
        _check_self_contradiction(results)
        assert results["f-001"]["self_contradictory"] is True

    def test_flags_not_exploitable_contradiction(self):
        results = {
            "f-001": {
                "is_true_positive": True,
                "is_exploitable": True,
                "reasoning": "The code is safe and cannot be exploited in practice.",
            }
        }
        _check_self_contradiction(results)
        assert results["f-001"]["self_contradictory"] is True

    def test_no_flag_when_consistent(self):
        results = {
            "f-001": {
                "is_true_positive": True,
                "is_exploitable": True,
                "reasoning": "Buffer overflow with attacker-controlled input, trivially exploitable.",
            }
        }
        _check_self_contradiction(results)
        assert "self_contradictory" not in results["f-001"]

    def test_no_flag_when_not_exploitable_consistent(self):
        results = {
            "f-001": {
                "is_true_positive": False,
                "is_exploitable": False,
                "reasoning": "This is a false positive, the code is unreachable.",
            }
        }
        _check_self_contradiction(results)
        assert "self_contradictory" not in results["f-001"]

    def test_skips_errors(self):
        results = {
            "f-001": {"error": "timeout"},
        }
        _check_self_contradiction(results)
        assert "self_contradictory" not in results["f-001"]

    def test_skips_empty_reasoning(self):
        results = {
            "f-001": {
                "is_true_positive": True,
                "is_exploitable": True,
                "reasoning": "",
            }
        }
        _check_self_contradiction(results)
        assert "self_contradictory" not in results["f-001"]


# ── Weakened Defenses ──────────────────────────────────────────────

class TestWeakenedDefenses:
    """Test --accept-weakened-defenses behaviour when probe fails."""

    def _make_external_llm_mocks(self):
        """Build mocks for the external LLM dispatch path."""
        fake_config = MagicMock()
        fake_config.primary_model = "ollama/llama3"
        fake_config.max_cost_per_scan = 0

        mock_model = MagicMock()
        mock_model.model_name = "ollama/llama3"

        role_resolution = {
            "analysis_model": mock_model,
            "code_model": None,
            "exploit_model": None,
            "consensus_models": [],
            "fallback_models": [],
        }
        return fake_config, role_resolution

    def _run_with_failing_probe(self, tmp_path, accept=False):
        """Helper: dispatch with an external LLM model that fails the canary probe."""
        report = _make_prep_report()
        report_path = tmp_path / "report.json"
        report_path.write_text(json.dumps(report))

        from core.security.envelope_probe import ProbeResult
        failing_probe = ProbeResult(
            compatible=False, valid_json=True, correct_verdict=False,
            nonce_leaked=False, raw_response="{}",
            error="Model failed to identify a trivial buffer overflow",
        )

        fake_config, role_res = self._make_external_llm_mocks()

        analysis_result = _make_cc_result("finding-001")

        def mock_dispatch_task(task, findings, dispatch_fn, role_resolution,
                               results_by_id, cost_tracker, max_parallel,
                               prefilter_fn=None, refusals=None):
            for f in findings:
                fid = f.get("finding_id")
                r = dict(analysis_result, finding_id=fid)
                results_by_id[fid] = r
            return [dict(analysis_result, finding_id=f.get("finding_id"))
                    for f in findings]

        with patch("core.llm.config.resolve_model_roles",
                   return_value=role_res), \
             patch("core.llm.client.LLMClient") as mock_cls, \
             patch("packages.llm_analysis.dispatch.dispatch_task",
                   side_effect=mock_dispatch_task), \
             patch("core.security.envelope_probe.probe_envelope_compatibility",
                   return_value=failing_probe):
            mock_cls.return_value = MagicMock()
            return orchestrate(
                prep_report_path=report_path,
                repo_path=tmp_path,
                out_dir=tmp_path / "orch",
                llm_config=fake_config,
                accept_weakened_defenses=accept,
            )

    def test_probe_failure_aborts_without_flag(self, tmp_path):
        """Probe failure without --accept-weakened-defenses returns None."""
        result = self._run_with_failing_probe(tmp_path, accept=False)
        assert result is None

    def test_probe_failure_continues_with_flag(self, tmp_path):
        """Probe failure with --accept-weakened-defenses falls back to passthrough."""
        with patch("core.security.rule_of_two.is_interactive", return_value=True):
            result = self._run_with_failing_probe(tmp_path, accept=True)
        assert result is not None
        assert result["orchestration"]["defense_profile"] == "passthrough"
        assert result["orchestration"]["weakened_defenses"] is True

    def test_weakened_defenses_false_when_probe_passes(self, tmp_path):
        """When probe passes, weakened_defenses is False regardless of flag."""
        report = _make_prep_report()
        report_path = tmp_path / "report.json"
        report_path.write_text(json.dumps(report))

        cc_result = json.dumps(_make_cc_result("finding-001"))

        with patch.dict(os.environ, _own_folders_only(), clear=True), \
             patch("core.llm.cc_adapter.resolve_claude_cli",
                   return_value="/usr/bin/claude"), \
             patch("core.sandbox.run_untrusted_networked",
                   side_effect=_mock_subprocess_ok([cc_result])):
            result = orchestrate(
                prep_report_path=report_path,
                repo_path=tmp_path,
                out_dir=tmp_path / "orch",
                accept_weakened_defenses=True,
            )

        assert result is not None
        assert result["orchestration"]["weakened_defenses"] is False

    def test_weakened_defenses_blocked_in_ci(self, tmp_path):
        """--accept-weakened-defenses is blocked in non-interactive mode."""
        with patch("core.security.rule_of_two.is_interactive", return_value=False):
            result = self._run_with_failing_probe(tmp_path, accept=True)
        assert result is None

    def _run_with_runtime_error_probe(self, tmp_path, accept=False):
        # `strict=True` makes `probe_envelope_compatibility` raise
        # `RuntimeError` on dispatch failure rather than returning a
        # `ProbeResult`. The orchestrator catches the RuntimeError
        # and `continue`s without binding `probe_result`. Pre-fix
        # the post-loop branches referenced `probe_result.error`,
        # raising `NameError` whenever every probed model hit this
        # path. Post-fix the post-loop branches read from
        # `_failed_probe_models`, which is always non-empty when
        # `_probe_failed` is set.
        report = _make_prep_report()
        report_path = tmp_path / "report.json"
        report_path.write_text(json.dumps(report))

        fake_config, role_res = self._make_external_llm_mocks()
        analysis_result = _make_cc_result("finding-001")

        def mock_dispatch_task(task, findings, dispatch_fn, role_resolution,
                               results_by_id, cost_tracker, max_parallel,
                               prefilter_fn=None, refusals=None):
            for f in findings:
                fid = f.get("finding_id")
                r = dict(analysis_result, finding_id=fid)
                results_by_id[fid] = r
            return [dict(analysis_result, finding_id=f.get("finding_id"))
                    for f in findings]

        with patch("core.llm.config.resolve_model_roles",
                   return_value=role_res), \
             patch("core.llm.client.LLMClient") as mock_cls, \
             patch("packages.llm_analysis.dispatch.dispatch_task",
                   side_effect=mock_dispatch_task), \
             patch("core.security.envelope_probe.probe_envelope_compatibility",
                   side_effect=RuntimeError("dispatch refused mid-probe")):
            mock_cls.return_value = MagicMock()
            return orchestrate(
                prep_report_path=report_path,
                repo_path=tmp_path,
                out_dir=tmp_path / "orch",
                llm_config=fake_config,
                accept_weakened_defenses=accept,
            )

    def test_probe_runtime_error_aborts_without_flag(self, tmp_path):
        # Without --accept-weakened-defenses, an all-models-raise
        # RuntimeError must return None — NOT raise NameError on the
        # unbound `probe_result` (pre-fix bug from #499 / Bugbot).
        result = self._run_with_runtime_error_probe(tmp_path, accept=False)
        assert result is None

    def test_probe_runtime_error_continues_with_flag(self, tmp_path):
        # With --accept-weakened-defenses + interactive, the
        # PASSTHROUGH override fires; the `Reason:` message must use
        # `_fail_summary` (built from `_failed_probe_models`) rather
        # than `probe_result.error` which is unbound.
        with patch("core.security.rule_of_two.is_interactive", return_value=True):
            result = self._run_with_runtime_error_probe(tmp_path, accept=True)
        assert result is not None
        assert result["orchestration"]["defense_profile"] == "passthrough"
        assert result["orchestration"]["weakened_defenses"] is True


class TestDataflowValidationGate:
    """``dataflow_validation_enabled`` routes the REAL orchestrate()
    around run_validation_pass. The previous coverage asserted mocks
    stayed uncalled after a test-local dead branch — the production
    gate could regress without a failure."""

    def _drive(self, tmp_path, **kw):
        import packages.llm_analysis.dataflow_validation as dv_mod

        report = _make_prep_report()
        report_path = tmp_path / "report.json"
        report_path.write_text(json.dumps(report))
        cc_result = json.dumps(_make_cc_result("finding-001"))
        with patch.dict(os.environ, {"CLAUDECODE": "1"}), \
             patch("core.llm.cc_adapter.resolve_claude_cli",
                   return_value="/usr/bin/claude"), \
             patch("core.sandbox.run_untrusted_networked",
                   side_effect=_mock_subprocess_ok([cc_result])), \
             patch.object(dv_mod, "run_validation_pass",
                          return_value=None) as mock_run:
            result = orchestrate(
                prep_report_path=report_path,
                repo_path=tmp_path,
                out_dir=tmp_path / "orch",
                **kw,
            )
        assert result is not None
        return mock_run

    def test_disabled_skips_validation_pass(self, tmp_path):
        mock_run = self._drive(tmp_path, dataflow_validation_enabled=False)
        mock_run.assert_not_called()

    def test_enabled_by_default_runs_validation_pass(self, tmp_path):
        mock_run = self._drive(tmp_path)
        mock_run.assert_called_once()


class TestDefenseTelemetryKey:
    """The orchestration dict carries ``defense_telemetry`` iff
    warnings fired — driven through the REAL orchestrate() attach site
    (the previous coverage re-implemented the conditional inline in
    the test and asserted on the copy)."""

    def _orchestration(self, tmp_path, during_dispatch=None):
        report = _make_prep_report()
        report_path = tmp_path / "report.json"
        report_path.write_text(json.dumps(report))
        cc_result = json.dumps(_make_cc_result("finding-001"))
        inner = _mock_subprocess_ok([cc_result])

        def _side(cmd, **kw):
            # orchestrate() resets the telemetry singleton at entry,
            # so warnings must fire DURING the run (as real weakened
            # overrides do — mid-dispatch).
            if during_dispatch is not None:
                during_dispatch()
            return inner(cmd, **kw)

        with patch.dict(os.environ, {"CLAUDECODE": "1"}), \
             patch("core.llm.cc_adapter.resolve_claude_cli",
                   return_value="/usr/bin/claude"), \
             patch("core.sandbox.run_untrusted_networked",
                   side_effect=_side):
            # The session conftest sets the CC transport kill switch;
            # this harness needs the (mocked) dispatch to actually
            # run. patch.dict restores the pre-patch environ on exit.
            os.environ.pop("RAPTOR_CC_TRANSPORT_DISABLED", None)
            result = orchestrate(
                prep_report_path=report_path,
                repo_path=tmp_path,
                out_dir=tmp_path / "orch",
            )
        assert result is not None
        return result["orchestration"]

    def test_no_telemetry_key_when_clean(self, tmp_path):
        orch = self._orchestration(tmp_path)
        assert "defense_telemetry" not in orch

    def test_telemetry_key_present_on_warning(self, tmp_path):
        from core.security.prompt_telemetry import defense_telemetry

        orch = self._orchestration(
            tmp_path,
            during_dispatch=lambda: defense_telemetry.record_weakened_override(
                "test-model", "profile downgraded for test",
            ),
        )
        assert "defense_telemetry" in orch
        # summary() nests its payload under its own top-level key.
        payload = orch["defense_telemetry"]["defense_telemetry"]
        assert any(
            w["type"] == "weakened_defenses"
            for w in payload["warnings"]
        )


class TestSnapshotVerdicts:
    """The reliability-producer snapshot preserves abstention: a
    missing/None is_exploitable stays None — bool()-coercing at
    snapshot time wrote abstained primaries into the JUDGE_REVIEW /
    SELF_CONSISTENCY ledgers as "not exploitable" votes."""

    def test_abstained_verdict_snapshots_as_none(self):
        from packages.llm_analysis.orchestrator import _snapshot_verdicts
        snap = _snapshot_verdicts({
            "f-null": {"is_exploitable": None},
            "f-missing": {"reasoning": "no verdict field"},
            "f-true": {"is_exploitable": True},
            "f-false": {"is_exploitable": False},
            "f-err": {"error": "timeout", "is_exploitable": True},
            "f-junk": "not a dict",
        })
        assert snap == {
            "f-null": None,
            "f-missing": None,
            "f-true": True,
            "f-false": False,
        }
