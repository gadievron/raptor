"""The post-judge tail overlaps its independent stages.

Aggregation, exploit generation, patch generation, and group analysis
all consume judge-finalized verdicts and never read each other's
output, so the orchestrator runs them on threads behind one shared
LLM-call gate. These tests pin:

* the stage runner's contract — overlap, siblings complete despite a
  failure, first failure (in submission order) propagates after the
  join, single stage runs inline;
* the gate's ceiling — total in-flight dispatch calls across stages
  never exceed the bound, with no new tunable;
* the disjoint-key write pattern — concurrent stages inserting
  different keys into the same per-finding dicts converge on one
  deterministic final state;
* progress-line integrity — interleaved stages emit whole,
  stage-labelled lines (no mid-line tearing);
* the orchestrate wiring — payload snapshot before the spawn, gated
  dispatch on every tail stage, verdict mutation and merge after the
  join.
"""

from __future__ import annotations

import inspect
import threading
import time

import pytest

import packages.llm_analysis.orchestrator as orchestrator_mod
from packages.llm_analysis.dispatch import (
    DispatchResult,
    DispatchTask,
    dispatch_task,
)
from packages.llm_analysis.orchestrator import (
    CostTracker,
    _gate_dispatch_fn,
    _run_concurrent_stages,
)


@pytest.fixture(autouse=True)
def _isolated_defense_telemetry(monkeypatch):
    from core.testing.telemetry import pin_defense_telemetry

    pin_defense_telemetry(monkeypatch)


class TestRunConcurrentStages:
    def test_stages_overlap(self):
        """All stages are in flight simultaneously: each blocks on a
        3-party barrier that only releases when all have started — a
        serial walk would deadlock (barrier timeout breaks it)."""
        barrier = threading.Barrier(3, timeout=10)

        def _stage():
            barrier.wait()

        _run_concurrent_stages([
            ("a", _stage), ("b", _stage), ("c", _stage),
        ])
        assert not barrier.broken

    def test_empty_stage_list_is_noop(self):
        _run_concurrent_stages([])

    def test_single_stage_runs_inline(self):
        """One stage runs on the calling thread: identical exception
        semantics, no thread overhead."""
        seen: list[threading.Thread] = []
        _run_concurrent_stages([
            ("only", lambda: seen.append(threading.current_thread())),
        ])
        assert seen == [threading.current_thread()]

    def test_first_failure_in_submission_order_propagates(self):
        """When several stages fail, the join re-raises the FIRST
        failing stage in submission order — stable regardless of
        which thread finished first."""
        ran: list[str] = []

        def _ok():
            ran.append("ok")

        def _fail_b():
            raise ValueError("stage b failed")

        def _fail_c():
            raise RuntimeError("stage c failed")

        with pytest.raises(ValueError, match="stage b failed"):
            _run_concurrent_stages([
                ("a", _ok), ("b", _fail_b), ("c", _fail_c),
            ])
        assert ran == ["ok"]

    def test_siblings_complete_despite_failure(self):
        """A raising stage never tears down its siblings — their
        in-flight (paid-for) work runs to completion before the
        failure propagates."""
        finished = threading.Event()

        def _fail_fast():
            raise RuntimeError("early failure")

        def _slow_ok():
            time.sleep(0.05)
            finished.set()

        with pytest.raises(RuntimeError, match="early failure"):
            _run_concurrent_stages([
                ("fast-fail", _fail_fast), ("slow-ok", _slow_ok),
            ])
        assert finished.is_set()


class TestGateDispatchFn:
    def test_gate_caps_total_inflight_calls_across_stages(self):
        """Four overlapped stages hammering the gated dispatch stay
        within the shared bound: total in-flight calls never exceed
        the gate's value even though each stage could run more."""
        bound = 2
        gate = threading.BoundedSemaphore(bound)
        lock = threading.Lock()
        inflight = 0
        max_inflight = 0
        calls = 0

        def _dispatch(*args, **kwargs):
            nonlocal inflight, max_inflight, calls
            with lock:
                inflight += 1
                calls += 1
                max_inflight = max(max_inflight, inflight)
            time.sleep(0.005)
            with lock:
                inflight -= 1
            return "ok"

        gated = _gate_dispatch_fn(_dispatch, gate)

        def _stage():
            for _ in range(3):
                assert gated("prompt", None, None, 0.2, None) == "ok"

        _run_concurrent_stages([
            ("s1", _stage), ("s2", _stage), ("s3", _stage), ("s4", _stage),
        ])
        assert calls == 12
        assert max_inflight <= bound

    def test_gated_fn_passes_through_args_and_result(self):
        gate = threading.BoundedSemaphore(1)
        seen = {}

        def _dispatch(prompt, schema, system_prompt, temperature, model):
            seen.update(prompt=prompt, temperature=temperature, model=model)
            return DispatchResult(result={"content": "x"})

        gated = _gate_dispatch_fn(_dispatch, gate)
        result = gated("p", None, "sys", 0.3, "m")
        assert seen == {"prompt": "p", "temperature": 0.3, "model": "m"}
        assert result.result == {"content": "x"}


class TestDisjointKeyWrites:
    @staticmethod
    def _one_round() -> None:
        results_by_id = {
            f"f-{i}": {"is_exploitable": True, "reasoning": "r"}
            for i in range(50)
        }
        reads: list[bool] = []

        def _writer(key: str) -> None:
            for record in results_by_id.values():
                record[key] = f"{key}-content"

        def _reader() -> None:
            for i in range(50):
                r = results_by_id.get(f"f-{i}", {})
                reads.append(r.get("is_exploitable") is True)

        _run_concurrent_stages([
            ("exploit", lambda: _writer("exploit_code")),
            ("patch", lambda: _writer("patch_code")),
            ("group", _reader),
        ])
        assert all(reads) and len(reads) == 50
        for record in results_by_id.values():
            assert record["exploit_code"] == "exploit_code-content"
            assert record["patch_code"] == "patch_code-content"
            assert record["is_exploitable"] is True

    def test_concurrent_disjoint_key_inserts_are_deterministic(self):
        """The exploit and patch stages insert DISJOINT keys into the
        same per-finding dicts while the group stage reads other keys
        — the final state must be identical regardless of interleave."""
        for _ in range(20):
            self._one_round()


class _EchoTask(DispatchTask):
    """Minimal task: CC-path model resolution, trivial prompt."""

    def __init__(self, name: str) -> None:
        self.name = name

    def build_prompt(self, item):
        return "prompt"


class TestProgressLineIntegrity:
    def test_interleaved_stages_emit_whole_labelled_lines(self, capsys):
        """Two dispatch stages draining concurrently must emit whole
        progress lines, each labelled with its stage name — torn lines
        (print()'s two-write race) or unlabelled counters would make
        the interleaved stream unreadable."""
        items = [
            {"finding_id": f"f-{i}", "file_path": f"src/x{i}.py",
             "start_line": i + 1}
            for i in range(12)
        ]

        def _dispatch(prompt, schema, system_prompt, temperature, model):
            time.sleep(0.002)
            return DispatchResult(result={"content": "ok"})

        def _stage(task_name: str):
            dispatch_task(
                task=_EchoTask(task_name),
                items=list(items),
                dispatch_fn=_dispatch,
                role_resolution={},
                prior_results={},
                cost_tracker=CostTracker(0),
                max_parallel=4,
            )

        _run_concurrent_stages([
            ("alpha", lambda: _stage("alpha")),
            ("beta", lambda: _stage("beta")),
        ])

        out = capsys.readouterr().out
        lines = out.split("\n")
        # Every emitted line is whole: blank, a stage header, or a
        # single-bracket per-item line. A torn line would glue two
        # emissions together (two brackets) or start mid-text.
        for line in lines:
            assert line == "" or line.startswith("  "), repr(line)
            assert line.count("[") <= 1, repr(line)
        alpha_lines = [ln for ln in lines if "[alpha " in ln]
        beta_lines = [ln for ln in lines if "[beta " in ln]
        assert len(alpha_lines) == 12
        assert len(beta_lines) == 12


class TestOrchestrateWiring:
    """Source pins on the tail block — the properties that make the
    overlap sound live in statement ORDER, which no runtime unit can
    cheaply observe."""

    @pytest.fixture(scope="class")
    def src(self):
        return inspect.getsource(orchestrator_mod.orchestrate)

    def test_payload_snapshot_before_stage_spawn(self, src):
        snapshot = src.index(
            "_build_aggregation_payload(results_by_id, correlation)"
        )
        spawn = src.index("_run_concurrent_stages(_tail_stages)")
        assert snapshot < spawn

    def test_verdict_mutation_and_merge_after_join(self, src):
        join = src.index("_run_concurrent_stages(_tail_stages)")
        reconcile = src.index("reconcile_dataflow_validation(results_by_id)")
        merge = src.index("_merge_results(report, per_finding_results")
        assert join < reconcile < merge

    def test_all_four_stages_registered_and_gated(self, src):
        for pin in (
            '("aggregate", _stage_aggregate)',
            '("exploit", _stage_exploit)',
            '("patch", _stage_patch)',
            '("group_analysis", _stage_group)',
        ):
            assert pin in src
        # Every tail stage dispatches through the shared gate: one
        # wrapper construction plus four call-site uses.
        assert "_gate_dispatch_fn(dispatch_fn, _tail_gate)" in src
        assert src.count("_gated_dispatch,") == 4

    def test_gate_bound_is_the_existing_ceiling(self, src):
        # The gate reuses max_parallel — no hardcoded worker count.
        assert "threading.BoundedSemaphore(max(1, max_parallel))" in src
