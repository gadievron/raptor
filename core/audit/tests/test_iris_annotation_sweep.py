"""Refined-spec persist replays existing annotations through IRIS
promotion: a note written before the spec existed still raises its
tier once the orchestrator persists it. Hermetic — refine loop and
joern stubbed; the store and annotation tree are real."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

import core.audit.iris_specs as iris_specs
import core.audit.orchestrator as orch
import core.iris.refine as iris_refine
from core.annotations import Annotation, write_annotation
from core.audit.cost_tracker import PhaseCostLedger
from core.audit.orchestrator import OrchestratorConfig, _iris_refine_and_bypass
from core.evidence import EvidenceTier
from core.iris.specs import TaintSpec
from core.iris.store import load_specs


@pytest.fixture
def iris_env(monkeypatch):
    """Stub the externals of _iris_refine_and_bypass; the refine loop
    returns one real heuristic sink spec."""
    monkeypatch.setattr(
        iris_specs, "identify_candidates",
        lambda gaps, taint_chain_callees=None: [SimpleNamespace()],
    )

    def fake_refine(candidates, **kw):
        return (
            [TaintSpec(function="exec_cmd", file="src/cmd.py", role="sink",
                       evidence_tier=EvidenceTier.HEURISTIC)],
            [], [], [],
        )

    monkeypatch.setattr(iris_refine, "refine_loop", fake_refine)
    monkeypatch.setattr(orch, "_load_call_graphs_cached", lambda *a: None)
    monkeypatch.setattr(orch, "_run_llm_client", lambda config: None)
    monkeypatch.setattr(orch, "_clear_phase_abort", lambda *a, **kw: None)
    monkeypatch.setattr(
        orch, "_make_iris_joern_tool_runner",
        lambda server, config=None: (lambda specs: []),
    )


def _run(config):
    result = SimpleNamespace(cost_tracker=PhaseCostLedger())
    return _iris_refine_and_bypass(
        config, [], None, object(), {}, [], result=result,
    )


def test_persisted_spec_picks_up_pre_existing_annotation(
    iris_env, tmp_path,
):
    target = tmp_path / "repo"
    (target / "src").mkdir(parents=True)
    # Present in the target tree so the persist's staleness eviction
    # keeps the spec.
    (target / "src" / "cmd.py").write_text("def exec_cmd(): ...\n")
    run_dir = tmp_path / "project" / "run_001"
    run_dir.mkdir(parents=True)
    # The annotation predates the spec: written to the project-level
    # base before any store exists.
    write_annotation(run_dir.parent / "annotations", Annotation(
        file="src/cmd.py", function="exec_cmd", body="dangerous sink",
        metadata={"status": "sink", "source": "agent"},
    ))

    config = OrchestratorConfig(target_path=target, out_dir=run_dir)
    _run(config)

    specs = load_specs(run_dir)
    assert [s.function for s in specs] == ["exec_cmd"]
    # Persisted at heuristic, then the sweep replayed the agent note:
    # hint tier, machine attribution.
    assert specs[0].evidence_tier == EvidenceTier.HEADER_BACKED
    assert specs[0].source == "annotation_asserted"


def test_no_annotations_leaves_persisted_tier_alone(iris_env, tmp_path):
    target = tmp_path / "repo"
    (target / "src").mkdir(parents=True)
    # Present in the target tree so the persist's staleness eviction
    # keeps the spec.
    (target / "src" / "cmd.py").write_text("def exec_cmd(): ...\n")
    run_dir = tmp_path / "project" / "run_001"
    run_dir.mkdir(parents=True)

    config = OrchestratorConfig(target_path=target, out_dir=run_dir)
    _run(config)

    specs = load_specs(run_dir)
    assert [s.function for s in specs] == ["exec_cmd"]
    assert specs[0].evidence_tier == EvidenceTier.HEURISTIC
