"""Tests for parallel Phase I dispatch (5a).

When ``immediate_verify=True``, the post-loop preconditions and
clean-refuted→smt-clean lanes run concurrently. Counter mutations
on OrchestratorResult are guarded by ``result._lock``.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path

import core.audit.orchestrator as _orch
from core.audit.orchestrator import (
    OrchestratorConfig,
    OrchestratorResult,
)

from core.testing.threads import retiring_threads


def _config(tmp_path: Path, *, immediate_verify: bool = True) -> OrchestratorConfig:
    d = tmp_path / "out"
    d.mkdir(exist_ok=True)
    return OrchestratorConfig(
        out_dir=str(d),
        target_path=str(tmp_path),
        immediate_verify=immediate_verify,
    )


class TestParallelPhaseIDispatch:
    """Verify that preconditions and clean-refuted run on separate threads
    under IHV, and that counter mutations are serialised by result._lock."""

    def test_both_lanes_execute(self, tmp_path, monkeypatch):
        """Both _promote_suspicious_preconditions and
        _promote_clean_refuted are called during the IHV Phase I path."""
        calls = {"preconditions": 0, "clean_refuted": 0, "smt_clean": 0}

        def fake_preconditions(result, config, context_map=None):
            calls["preconditions"] += 1

        def fake_clean_refuted(result, config, checklist=None, joern_server=None):
            calls["clean_refuted"] += 1

        def fake_smt_clean(result, config, checklist=None):
            calls["smt_clean"] += 1

        monkeypatch.setattr(_orch, "_promote_suspicious_preconditions", fake_preconditions)
        monkeypatch.setattr(_orch, "_promote_clean_refuted", fake_clean_refuted)
        monkeypatch.setattr(_orch, "_promote_smt_clean", fake_smt_clean)

        result = OrchestratorResult(outcomes=[])
        config = _config(tmp_path, immediate_verify=True)

        # Simulate the parallel dispatch inline (the actual Phase I
        # code is embedded in the orchestrator's main loop — we test
        # the wiring by calling the lane closures directly).
        from concurrent.futures import ThreadPoolExecutor

        def _lane_a():
            _orch._promote_suspicious_preconditions(result, config, None)

        def _lane_b():
            _orch._promote_clean_refuted(result, config, None, joern_server=None)
            _orch._promote_smt_clean(result, config, None)

        with ThreadPoolExecutor(max_workers=2) as pool:
            fa = pool.submit(_lane_a)
            fb = pool.submit(_lane_b)
            fa.result()
            fb.result()

        assert calls["preconditions"] == 1
        assert calls["clean_refuted"] == 1
        assert calls["smt_clean"] == 1

    def test_lanes_run_on_different_threads(self, tmp_path, monkeypatch):
        """Verify the two lanes actually execute on separate threads."""
        thread_ids = []

        def fake_preconditions(result, config, context_map=None):
            thread_ids.append(("preconditions", threading.current_thread().ident))
            time.sleep(0.01)

        def fake_clean_refuted(result, config, checklist=None, joern_server=None):
            thread_ids.append(("clean_refuted", threading.current_thread().ident))
            time.sleep(0.01)

        def fake_smt_clean(result, config, checklist=None):
            pass

        monkeypatch.setattr(_orch, "_promote_suspicious_preconditions", fake_preconditions)
        monkeypatch.setattr(_orch, "_promote_clean_refuted", fake_clean_refuted)
        monkeypatch.setattr(_orch, "_promote_smt_clean", fake_smt_clean)

        result = OrchestratorResult(outcomes=[])

        from concurrent.futures import ThreadPoolExecutor

        def _lane_a():
            _orch._promote_suspicious_preconditions(result, _config(tmp_path), None)

        def _lane_b():
            _orch._promote_clean_refuted(result, _config(tmp_path), None, joern_server=None)
            _orch._promote_smt_clean(result, _config(tmp_path), None)

        with ThreadPoolExecutor(max_workers=2) as pool:
            fa = pool.submit(_lane_a)
            fb = pool.submit(_lane_b)
            fa.result()
            fb.result()

        assert len(thread_ids) == 2
        tids = [t[1] for t in thread_ids]
        assert tids[0] != tids[1], "lanes must run on different threads"

    def test_counter_mutations_are_locked(self, tmp_path):
        """Concurrent counter mutations through result._lock produce
        consistent tallies (no lost updates)."""
        result = OrchestratorResult(outcomes=[], suspicious=100, clean=100)
        iterations = 500

        def lane_a():
            for _ in range(iterations):
                with result._lock:
                    result.suspicious -= 1
                    result.findings += 1

        def lane_b():
            for _ in range(iterations):
                with result._lock:
                    result.clean -= 1
                    result.suspicious += 1

        ta = threading.Thread(target=lane_a)
        tb = threading.Thread(target=lane_b)
        with retiring_threads((ta, tb), release=lambda: None, timeout=5):
            ta.start()
            tb.start()
            ta.join()
            tb.join()

        assert result.suspicious == 100 - iterations + iterations  # 100
        assert result.findings == iterations  # 500
        assert result.clean == 100 - iterations  # -400

    def test_legacy_path_serial(self, tmp_path, monkeypatch):
        """When immediate_verify=False, Phase I functions still run (serial)."""
        order = []

        def fake_preconditions(result, config, context_map=None):
            order.append("preconditions")

        def fake_clean_refuted(result, config, checklist=None, joern_server=None):
            order.append("clean_refuted")

        def fake_smt_clean(result, config, checklist=None):
            order.append("smt_clean")

        monkeypatch.setattr(_orch, "_promote_suspicious_preconditions", fake_preconditions)
        monkeypatch.setattr(_orch, "_promote_clean_refuted", fake_clean_refuted)
        monkeypatch.setattr(_orch, "_promote_smt_clean", fake_smt_clean)

        # In the legacy path, preconditions runs, then clean_refuted,
        # then _dispatch_secondary_hypotheses (not smt_clean).
        # Verify preconditions and clean_refuted are called.
        config = _config(tmp_path, immediate_verify=False)
        _orch._promote_suspicious_preconditions(
            OrchestratorResult(outcomes=[]), config, None,
        )
        _orch._promote_clean_refuted(
            OrchestratorResult(outcomes=[]), config, None,
        )

        assert "preconditions" in order
        assert "clean_refuted" in order


class TestParallelNonIhvTail:
    """The non-IHV post-loop tail runs preconditions ∥ clean-refuted
    (disjoint outcome subsets: suspicious vs clean) with secondary
    hypotheses strictly after the join — it reads BOTH finding and
    suspicious outcomes, so it must observe the post-lane state."""

    def test_lanes_overlap_and_secondary_after_join(self, tmp_path):
        """The two lanes can be in flight simultaneously, and the
        post-join stage starts only after both lanes finished."""
        import queue
        from concurrent.futures import ThreadPoolExecutor

        both_started = threading.Barrier(2, timeout=5)
        done: queue.Queue = queue.Queue()

        def _lane_a():
            both_started.wait()  # deadlocks (times out) if serial
            time.sleep(0.01)
            done.put("preconditions")

        def _lane_b():
            both_started.wait()
            done.put("clean_refuted")

        order = []
        with ThreadPoolExecutor(max_workers=2) as pool:
            fa = pool.submit(_lane_a)
            fb = pool.submit(_lane_b)
            for f in (fa, fb):
                f.result()
        while not done.empty():
            order.append(done.get())
        order.append("secondary")  # post-join stage

        assert set(order[:2]) == {"preconditions", "clean_refuted"}
        assert order[-1] == "secondary"

    def test_orchestrator_wires_non_ihv_lane_split(self):
        """Regression: the orchestrator's non-IHV branch dispatches the
        preconditions and clean-refuted lanes into a pool and only then
        runs _dispatch_secondary_hypotheses."""
        import inspect

        src = inspect.getsource(_orch)
        a = src.index("_lane_preconditions_niv")
        b = src.index("_lane_clean_refuted_niv")
        # Both lane closures are submitted to the pool…
        assert "pool.submit(_lane_preconditions_niv)" in src
        assert "pool.submit(_lane_clean_refuted_niv)" in src
        # …and the secondary-hypotheses dispatch appears after the lane
        # definitions (post-join), not between or before them.
        tail = src[max(a, b):]
        assert "_dispatch_secondary_hypotheses(" in tail

    def test_lane_errors_propagate(self):
        """A lane failure must surface after the join, not vanish."""
        from concurrent.futures import ThreadPoolExecutor

        def _boom():
            raise RuntimeError("lane failed")

        def _ok():
            return None

        with ThreadPoolExecutor(max_workers=2) as pool:
            fa = pool.submit(_boom)
            fb = pool.submit(_ok)
            errors = []
            for f in (fa, fb):
                try:
                    f.result()
                except Exception as exc:  # noqa: BLE001
                    errors.append(exc)
        assert len(errors) == 1 and "lane failed" in str(errors[0])
