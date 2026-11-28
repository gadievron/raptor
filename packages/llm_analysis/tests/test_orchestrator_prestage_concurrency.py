"""Pre-dispatch stages run concurrently where independent.

Two seams:

* the pre-seed trio (source-intel, flow-context, Ghidra context) is
  independent best-effort work with disjoint caches — the three calls
  must overlap instead of stacking their waits;
* the per-model canary probes are independent LLM calls — they must
  overlap, while telemetry still records every model's own result
  (fold in original model order).
"""

from __future__ import annotations

import json
import threading
from contextlib import ExitStack
from importlib import import_module
from pathlib import Path
from unittest.mock import patch

import pytest

from packages.llm_analysis.orchestrator import orchestrate


@pytest.fixture(autouse=True)
def _isolated_defense_telemetry(monkeypatch):
    from core.testing.telemetry import pin_defense_telemetry

    yield pin_defense_telemetry(monkeypatch)


@pytest.fixture(autouse=True)
def _clear_prep_caches():
    """Prepare source and flow context into private, fixture-owned caches."""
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


def _write_prep_report(tmp_path: Path) -> Path:
    report = {
        "mode": "prep_only",
        "processed": 1,
        "analyzed": 0,
        "exploitable": 0,
        "results": [{
            "finding_id": "finding-001",
            "rule_id": "py/sql-injection",
            "file_path": "db.py",
            "start_line": 42,
            "end_line": 45,
            "level": "error",
            "message": "Potential py/sql-injection",
            "code": "# code here",
            "surrounding_context": "# context here",
        }],
    }
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report))
    return path


class TestPreseedTrioConcurrency:
    def test_preseeds_overlap(self, tmp_path):
        """All three pre-seeds are in flight simultaneously: each blocks
        on a 3-party barrier that only releases when all have started —
        a serial walk would deadlock (barrier timeout breaks it)."""
        report_path = _write_prep_report(tmp_path)
        barrier = threading.Barrier(3, timeout=10)
        entered: list[str] = []
        lock = threading.Lock()

        def _lane(name):
            def _fn(*args, **kwargs):
                with lock:
                    entered.append(name)
                barrier.wait()
            return _fn

        with patch(
            "packages.llm_analysis.source_intel_inject.prepare_source_intel",
            side_effect=_lane("si"),
        ), patch(
            "packages.llm_analysis.flow_context_inject.prepare_flow_context",
            side_effect=_lane("fc"),
        ), patch(
            "packages.ghidra.context_inject.prepare_ghidra_context",
            side_effect=_lane("gh"),
        ), patch(
            "core.llm.cc_adapter.resolve_claude_cli", return_value=None,
        ):
            # No external LLM + no claude CLI → orchestrate returns None
            # right after the pre-dispatch stages; the pre-seeds have
            # already run by then.
            result = orchestrate(
                prep_report_path=report_path,
                repo_path=tmp_path,
                out_dir=tmp_path / "orch",
            )

        assert result is None
        assert sorted(entered) == ["fc", "gh", "si"]
        assert not barrier.broken

    def test_preseed_failure_is_contained(self, tmp_path):
        """A raising pre-seed stays best-effort — the other lanes run
        and orchestration continues (legacy per-call try/except shape)."""
        report_path = _write_prep_report(tmp_path)
        ran: list[str] = []

        def _boom(*args, **kwargs):
            raise RuntimeError("pre-seed exploded")

        with patch(
            "packages.llm_analysis.source_intel_inject.prepare_source_intel",
            side_effect=_boom,
        ), patch(
            "packages.llm_analysis.flow_context_inject.prepare_flow_context",
            side_effect=lambda *a, **kw: ran.append("fc"),
        ), patch(
            "packages.ghidra.context_inject.prepare_ghidra_context",
            side_effect=lambda *a, **kw: ran.append("gh"),
        ), patch(
            "core.llm.cc_adapter.resolve_claude_cli", return_value=None,
        ):
            result = orchestrate(
                prep_report_path=report_path,
                repo_path=tmp_path,
                out_dir=tmp_path / "orch",
            )

        assert result is None  # no-dispatch exit, not a pre-seed crash
        assert sorted(ran) == ["fc", "gh"]


class TestCanaryProbeConcurrency:
    def _two_model_config(self):
        from core.llm.config import LLMConfig, ModelConfig
        m1 = ModelConfig(
            provider="anthropic", model_name="model-a", role="analysis",
        )
        m2 = ModelConfig(
            provider="anthropic", model_name="model-b", role="analysis",
        )
        return LLMConfig(
            primary_model=m1, fallback_models=[m2], max_cost_per_scan=0,
        )

    def test_probes_overlap_and_each_model_gets_telemetry(
        self, tmp_path, _isolated_defense_telemetry,
    ):
        """Both model probes are in flight simultaneously (2-party
        barrier), and BOTH models get their own telemetry record even
        though both fail — the per-model record contract survives the
        concurrent fan-out."""
        report_path = _write_prep_report(tmp_path)
        config = self._two_model_config()
        barrier = threading.Barrier(2, timeout=10)

        def _fake_probe(model, profile, dispatch_fn, strict=True):
            from core.security.envelope_probe import ProbeResult
            barrier.wait()  # serial probing would deadlock here
            return ProbeResult(
                compatible=False, valid_json=False, correct_verdict=False,
                nonce_leaked=False, raw_response="",
                error=f"probe failed for {model.model_name}",
            )

        with patch("core.llm.client.LLMClient"), patch(
            "core.security.envelope_probe.probe_envelope_compatibility",
            side_effect=_fake_probe,
        ):
            result = orchestrate(
                prep_report_path=report_path,
                repo_path=tmp_path,
                out_dir=tmp_path / "orch",
                llm_config=config,
                max_parallel=2,
            )

        # Probe failure without --accept-weakened-defenses aborts.
        assert result is None
        assert not barrier.broken
        collector = _isolated_defense_telemetry
        assert collector.probe_passed("model-a") is False
        assert collector.probe_passed("model-b") is False
