"""Tests for the raptor_agentic.py scan-phase overlap machinery.

Covers:
  1. ``_BackgroundPhase`` — result delivery, verbatim exception
     re-raise at the collection point, join idempotence, non-daemon
     worker threads (abort paths and interpreter exit both reap lane
     subprocesses instead of orphaning them).
  2. ``_join_scan_lanes`` — the deliberate-abort discipline: every
     lane is joined, unfinished lanes announce the wait on stderr.
  3. Source-level ordering contracts: the SCA and OpenAnt lanes start
     BEFORE scanner collection, their results are consumed at the
     original phase positions, OpenAnt SARIF-dedup stays after the
     scan outputs exist, and every deliberate abort out of the
     collection region joins the lanes first.
  4. Interrupt reaping: an interrupt inside one join still joins the
     remaining lanes; live lanes are registered for the
     ``_cli_entry`` Ctrl-C reap and pruned after a completed join; a
     second interrupt abandons the wait loudly without raising.
"""

from __future__ import annotations

import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import patch

import pytest

_RAPTOR_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture(autouse=True)
def _user_state_in_tmp(tmp_path: Path) -> Iterator[None]:
    """User registries stay out of the real home: the root-conftest
    layer doing this is stripped from release extracts (conftest.py
    is export-ignore), so the pin must travel in-file."""
    from core.testing.state_isolation import pin_user_state_dirs
    with pytest.MonkeyPatch.context() as mp:
        pin_user_state_dirs(mp, tmp_path)
        yield


def _import_agentic():
    with patch.object(sys, "path", list(sys.path)):
        if str(_RAPTOR_ROOT) not in sys.path:
            sys.path.insert(0, str(_RAPTOR_ROOT))
        import raptor_agentic
        return raptor_agentic


# ---------------------------------------------------------------------------
# _BackgroundPhase
# ---------------------------------------------------------------------------


class TestBackgroundPhase:

    def test_result_delivers_callable_return(self):
        agentic = _import_agentic()
        phase = agentic._BackgroundPhase("t-result", lambda: ("a", 2))
        assert phase.result() == ("a", 2)

    def test_exception_reraised_verbatim_at_collection(self):
        agentic = _import_agentic()
        boom = RuntimeError("lane exploded")

        def _fail():
            raise boom

        phase = agentic._BackgroundPhase("t-fail", _fail)
        with pytest.raises(RuntimeError) as exc_info:
            phase.result()
        # The SAME exception object — collection-point try/excepts
        # must classify exactly what the serial call would have raised.
        assert exc_info.value is boom

    def test_join_and_result_are_idempotent(self):
        agentic = _import_agentic()
        calls: list[int] = []

        def _once() -> int:
            calls.append(1)
            return 7

        phase = agentic._BackgroundPhase("t-idem", _once)
        phase.join()
        phase.join()
        assert phase.result() == 7
        assert phase.result() == 7
        assert calls == [1]
        assert phase.done()

    def test_deferred_lane_runs_at_collection_on_calling_thread(self):
        # overlap=False (a traced build will mutate the target tree
        # while the scanners run): the callable must not run at
        # construction or join — only at result(), synchronously on
        # the collecting thread, i.e. the shipped serial ordering.
        agentic = _import_agentic()
        ran_on: list[threading.Thread] = []

        def _probe() -> int:
            ran_on.append(threading.current_thread())
            return 11

        phase = agentic._BackgroundPhase("t-defer", _probe, overlap=False)
        phase.join()
        assert ran_on == []
        assert phase.done()  # nothing to reap on an abort path
        assert phase.result() == 11
        assert ran_on == [threading.current_thread()]

    def test_deferred_lane_reraises_verbatim(self):
        agentic = _import_agentic()
        boom = RuntimeError("deferred lane exploded")

        def _fail():
            raise boom

        phase = agentic._BackgroundPhase("t-defer-fail", _fail,
                                         overlap=False)
        with pytest.raises(RuntimeError) as exc_info:
            phase.result()
        assert exc_info.value is boom

    def test_worker_thread_is_named_and_non_daemon(self):
        agentic = _import_agentic()
        seen: dict[str, object] = {}

        def _probe() -> None:
            cur = threading.current_thread()
            seen["name"] = cur.name
            seen["daemon"] = cur.daemon

        phase = agentic._BackgroundPhase("t-probe", _probe)
        phase.join()
        assert seen["name"] == "phase-t-probe"
        # Non-daemon: interpreter exit joins the lane, so lane
        # subprocesses are reaped on every exit path, never orphaned.
        assert seen["daemon"] is False


# ---------------------------------------------------------------------------
# _join_scan_lanes
# ---------------------------------------------------------------------------


class TestJoinScanLanes:

    def test_joins_all_and_announces_unfinished(self, capsys):
        agentic = _import_agentic()
        release = threading.Event()

        def _slow() -> None:
            release.wait(timeout=10)
            time.sleep(0.05)

        slow = agentic._BackgroundPhase("slow-lane", _slow)
        fast = agentic._BackgroundPhase("fast-lane", lambda: None)
        fast.join()
        release.set()
        agentic._join_scan_lanes([slow, fast])
        assert slow.done() and fast.done()
        err = capsys.readouterr().err
        assert "slow-lane" in err
        assert "before aborting" in err
        assert "fast-lane" not in err

    def test_does_not_consume_results_or_raise(self):
        agentic = _import_agentic()

        def _fail() -> None:
            raise RuntimeError("lane failure must not mask the abort")

        phase = agentic._BackgroundPhase("failing-lane", _fail)
        # The abort wins: join only, never re-raise lane errors here.
        agentic._join_scan_lanes([phase])
        assert phase.done()

    def test_deferred_lane_never_runs_on_abort(self, capsys):
        # A deferred lane holds no thread and no subprocesses: the
        # abort discipline must neither announce a wait for it nor
        # trigger its work.
        agentic = _import_agentic()
        ran: list[int] = []

        def _work() -> None:
            ran.append(1)

        phase = agentic._BackgroundPhase("deferred-lane", _work,
                                         overlap=False)
        agentic._join_scan_lanes([phase])
        assert ran == []
        assert "deferred-lane" not in capsys.readouterr().err


# ---------------------------------------------------------------------------
# Interrupt reaping
# ---------------------------------------------------------------------------


class _StubLane:
    """Duck-typed lane for the join/reap discipline tests: raising
    KeyboardInterrupt from ``join`` models Ctrl-C landing inside the
    wait for that lane."""

    def __init__(self, name: str, exc: BaseException | None = None) -> None:
        self.name = name
        self._exc = exc
        self.joined = False

    def done(self) -> bool:
        return True

    def join(self) -> None:
        if self._exc is not None:
            raise self._exc
        self.joined = True


class TestInterruptReap:

    def test_interrupted_join_still_joins_remaining_lanes(self):
        # Ctrl-C inside the FIRST lane's join must not abandon the
        # lanes after it: the tail joins complete, then the interrupt
        # propagates.
        agentic = _import_agentic()
        ki = _StubLane("ki-lane", exc=KeyboardInterrupt())
        rest = [_StubLane("a"), _StubLane("b")]
        with pytest.raises(KeyboardInterrupt):
            agentic._join_scan_lanes([ki, *rest])
        assert all(lane.joined for lane in rest)

    def test_background_phase_registers_and_prunes_on_join(self):
        agentic = _import_agentic()
        phase = agentic._BackgroundPhase("t-registry", lambda: 11)
        assert phase in agentic._ACTIVE_SCAN_LANES
        assert phase.result() == 11
        assert phase not in agentic._ACTIVE_SCAN_LANES
        # Idempotent: a second join must not raise on the pruned entry.
        phase.join()

    def test_reap_joins_registered_lanes(self, monkeypatch):
        agentic = _import_agentic()
        left_over = _StubLane("left-over")
        monkeypatch.setattr(agentic, "_ACTIVE_SCAN_LANES", [left_over])
        agentic._reap_scan_lanes_on_abort()
        assert left_over.joined

    def test_interrupt_during_reap_is_loud_and_truthful(
            self, monkeypatch, capsys):
        # A Ctrl-C during the reap wait is swallowed (the exit code
        # upstream is unchanged) with a loud notice; lanes after the
        # interrupted one are still join-attempted, and the notice
        # must describe that actual behaviour — the joins COMPLETE
        # (only the interrupted one is cut short), they are not
        # abandoned wholesale.
        agentic = _import_agentic()
        ki = _StubLane("ki-lane", exc=KeyboardInterrupt())
        tail = _StubLane("tail")
        monkeypatch.setattr(agentic, "_ACTIVE_SCAN_LANES", [ki, tail])
        agentic._reap_scan_lanes_on_abort()
        assert tail.joined
        err = capsys.readouterr().err
        assert "interrupt during the scan-lane reap" in err
        assert "remaining lanes" in err
        # The old message claimed the whole wait was abandoned — false:
        # the finally-recursion joins every remaining lane first.
        assert "abandoning the wait" not in err

    def test_reap_is_noop_without_lanes(self, monkeypatch, capsys):
        agentic = _import_agentic()
        monkeypatch.setattr(agentic, "_ACTIVE_SCAN_LANES", [])
        agentic._reap_scan_lanes_on_abort()
        assert capsys.readouterr().err == ""

    def test_failed_thread_start_never_registers_the_lane(
            self, monkeypatch):
        # Thread.start() can raise (thread-creation failure). A lane
        # registered BEFORE the failed start stayed in the registry,
        # and the abort reaper's join() on the never-started thread
        # raised RuntimeError inside the cleanup path. The lane must
        # only register after a successful start, so the reaper never
        # sees an unstartable lane.
        agentic = _import_agentic()
        before = list(agentic._ACTIVE_SCAN_LANES)

        def _boom(self) -> None:
            raise RuntimeError("can't start new thread")

        monkeypatch.setattr(threading.Thread, "start", _boom)
        with pytest.raises(RuntimeError, match="can't start new thread"):
            agentic._BackgroundPhase("t-nostart", lambda: None)
        monkeypatch.undo()
        assert agentic._ACTIVE_SCAN_LANES == before
        # The reaper must stay callable after the failed construction.
        agentic._reap_scan_lanes_on_abort()

    def test_overlap_spawn_preinstalls_proxy_sigterm_hook(
            self, monkeypatch):
        # signal.signal is main-thread-only: if a lane's worker is the
        # process's FIRST get_proxy() caller, the proxy's TERM cleanup
        # hook is silently skipped and a TERM'd run strands unix-lane
        # sockets. The overlap spawn (still on the main thread) must
        # pre-install the hook before the worker starts.
        import signal

        from core.sandbox import proxy as proxy_mod

        agentic = _import_agentic()
        prev = signal.getsignal(signal.SIGTERM)
        monkeypatch.setattr(proxy_mod, "_sigterm_hook_installed", False)
        monkeypatch.setattr(proxy_mod, "_instance", None)
        try:
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            phase = agentic._BackgroundPhase("t-sigterm", lambda: None)
            # Installed by spawn time, not by the worker's first
            # get_proxy(): the lane body never touched the proxy.
            assert proxy_mod._sigterm_hook_installed is True
            assert proxy_mod._instance is None
            phase.result()
        finally:
            signal.signal(signal.SIGTERM, prev)


# ---------------------------------------------------------------------------
# Source-level ordering contracts
# ---------------------------------------------------------------------------


class TestOverlapOrderingContracts:

    @classmethod
    def setup_class(cls):
        cls.source = (_RAPTOR_ROOT / "raptor_agentic.py").read_text(
            encoding="utf-8")

    def test_sca_lane_starts_before_scanner_collection(self):
        start = self.source.index('_BackgroundPhase("sca"')
        collect = self.source.index("# ---- Collect Semgrep results ----")
        assert start < collect

    def test_sca_collection_stays_at_phase_1b(self):
        consume = self.source.index("_sca_bg.result()")
        codeql_collect = self.source.index(
            "# ---- Collect CodeQL results ----")
        assert consume > codeql_collect

    def test_openant_lane_starts_before_scanner_collection(self):
        start = self.source.index('_BackgroundPhase("openant"')
        collect = self.source.index("# ---- Collect Semgrep results ----")
        assert start < collect

    def test_openant_collection_precedes_banner(self):
        # A not-configured RuntimeError must keep its pre-banner
        # surface: collection re-raises before the banner prints.
        consume = self.source.index("_openant_bg.result()")
        banner = self.source.index('print("OPENANT SEMANTIC SCAN")')
        assert consume < banner

    def test_openant_dedup_waits_for_scan_outputs(self):
        # Only the SARIF-dedup step consumes scanner output — it must
        # sit after both scanner collections.
        dedup = self.source.rindex("deduplicate_with_sarif(")
        codeql_collect = self.source.index(
            "# ---- Collect CodeQL results ----")
        assert dedup > codeql_collect

    def test_openant_scan_has_no_early_dedup(self):
        # The lane body (before scanner collection) must not touch
        # dedup or the scanners' SARIF lists.
        lane_begin = self.source.index('_BackgroundPhase("openant"')
        collect = self.source.index("# ---- Collect Semgrep results ----")
        lane_region = self.source[
            self.source.index("def _openant_lane"):lane_begin]
        assert "deduplicate_with_sarif" not in lane_region
        assert "all_sarif_files" not in lane_region
        assert lane_begin < collect

    def test_traced_build_defers_every_lane(self):
        # Determinism gate: a traced/commanded CodeQL extraction
        # executes the repo's build, mutating the tree the lanes read.
        # The gate flag must consult both build triggers, the SCA and
        # OpenAnt lanes must honor it, and the Joern overlap must
        # refuse under it (its serial phase re-decides from scratch).
        gate = self.source.index("_overlap_scan_lanes = not (run_codeql")
        gate_expr = self.source[gate:gate + 160]
        assert "args.traced_build" in gate_expr
        assert "args.build_command" in gate_expr
        for lane in ('"sca"', '"openant"'):
            start = self.source.index(f"_BackgroundPhase({lane}")
            call = self.source[start:start + 160]
            assert "overlap=_overlap_scan_lanes" in call
        joern_gate = self.source.index("if _overlap_scan_lanes:")
        assert joern_gate < self.source.index("joern_concurrency_gate(",
                                              joern_gate)

    def test_every_collection_abort_joins_the_lanes(self):
        # The five deliberate aborts out of the scanner-collection
        # region (semgrep timeout / sandbox error / failure, codeql
        # sandbox error, codeql-only failure) must join the lanes so
        # no lane subprocess is orphaned by the abort.
        collect = self.source.index("# ---- Collect Semgrep results ----")
        phase_1a = self.source.index("# PHASE 1a: JOERN CPG SCAN")
        region = self.source[collect:phase_1a]
        assert region.count("_join_scan_lanes(_scan_lanes)") >= 5

    def test_reachability_lane_starts_before_scanner_collection(self):
        # The pre-pass has no scanner consumer: it must ride a lane
        # started beside the scanner children, not block their launch.
        start = self.source.index('"reachability-prepass", '
                                  "_reachability_prepass_lane")
        collect = self.source.index("# ---- Collect Semgrep results ----")
        assert start < collect

    def test_reachability_collection_before_first_checklist_writer(self):
        # Latest safe collection point: after both scanner collections,
        # BEFORE the cross-file taint phase — the next checklist writer
        # — so the shipped writer ordering (prepass marks first) holds.
        consume = self.source.index("_reachability_bg.result()")
        codeql_collect = self.source.index(
            "# ---- Collect CodeQL results ----")
        taint_phase = self.source.index(
            "# PHASE 1c: CROSS-FILE TAINT")
        assert codeql_collect < consume < taint_phase

    def test_reachability_overlap_honors_gates(self):
        # The lane defers (shipped serial behavior) under the traced-
        # build determinism gate, when the joern-scan lane already runs
        # a JVM, and when the tuning-driven JVM concurrency gate
        # refuses — never an unconditional overlap.
        decision = self.source.index(
            "_prepass_overlap = _overlap_scan_lanes")
        block = self.source[decision:decision + 1800]
        assert "_joern_bg is not None" in block
        assert "joern_concurrency_gate" in block
        start = self.source.index('"reachability-prepass", '
                                  "_reachability_prepass_lane")
        call = self.source[start:start + 160]
        assert "overlap=_prepass_overlap" in call

    def test_taint_lane_starts_before_scanner_collection(self):
        start = self.source.index('_BackgroundPhase("taint-crossfile"')
        collect = self.source.index("# ---- Collect Semgrep results ----")
        assert start < collect

    def test_taint_collection_stays_at_phase_1c(self):
        # Banner, summary print and failure classification keep their
        # PHASE 1c surface; the prepass is collected first (its marks
        # are the taint engine's checklist input).
        consume = self.source.index("_taint_bg.result()")
        prepass_consume = self.source.index("_reachability_bg.result()")
        codeql_collect = self.source.index(
            "# ---- Collect CodeQL results ----")
        assert codeql_collect < prepass_consume < consume

    def test_taint_overlap_requires_prepass_overlap(self):
        # The engine reads the checklist the prepass enriches: the
        # taint lane may only overlap when the prepass lane does, and
        # its body must wait for the prepass worker before running.
        assert ("_taint_overlap = _overlap_scan_lanes and "
                "_prepass_overlap") in self.source
        start = self.source.index('_BackgroundPhase("taint-crossfile"')
        call = self.source[start:start + 160]
        assert "overlap=_taint_overlap" in call
        lane_def = self.source.index("def _taint_lane")
        lane_body = self.source[lane_def:start]
        wait = lane_body.index("_reachability_bg.wait_completed()")
        run = lane_body.index("run_crossfile_taint(")
        assert wait < run

    def test_deep_sca_lane_starts_before_scanner_collection(self):
        start = self.source.index('_BackgroundPhase("sca-deep"')
        collect = self.source.index("# ---- Collect Semgrep results ----")
        assert start < collect

    def test_deep_sca_collection_and_ordering(self):
        # Collection keeps its deep-SCA PHASE 1b surface (after the
        # mechanical SCA collection, before PHASE 2), and the lane body
        # waits for the mechanical SCA worker (shared disk cache; the
        # shipped ordering never ran the two concurrently) before
        # running the pipeline.
        consume = self.source.index("_sca_deep_bg.result()")
        mech_consume = self.source.index("_sca_bg.result()")
        phase_2 = self.source.index("# PHASE 2: EXPLOITABILITY")
        assert mech_consume < consume < phase_2
        lane_def = self.source.index("def _sca_deep_lane")
        start = self.source.index('_BackgroundPhase("sca-deep"')
        lane_body = self.source[lane_def:start]
        wait = lane_body.index("_sca_bg.wait_completed()")
        run = lane_body.index("run_sca(")
        assert wait < run
        # Overlapped lanes silence the in-process TTY progress display
        # (concurrent cursor updates garble the scanner stream);
        # deferred lanes keep it.
        assert "enable_progress=not _overlapped" in lane_body
        call = self.source[start:start + 160]
        assert "overlap=_overlap_scan_lanes" in call

    def test_understand_lane_starts_before_scanner_collection(self):
        # Without --threat-model the map has no scanner consumer: the
        # pre-pass rides a lane beside the scanner children under the
        # shared determinism gate, never blocking their launch.
        start = self.source.index(
            '"understand-prepass", _understand_prepass_lane')
        collect = self.source.index("# ---- Collect Semgrep results ----")
        assert start < collect
        call = self.source[start:start + 160]
        assert "overlap=_overlap_scan_lanes" in call

    def test_understand_serial_only_with_threat_model(self):
        # --threat-model consumes the context map BEFORE the scanners
        # launch (candidate SARIF joins all_sarif_files); only that
        # path keeps the pre-scan serial execution. The lane path is
        # guarded by the same flag's negation.
        assert ("_understand_serial = bool(args.understand and "
                "args.threat_model)") in self.source
        serial_guard = self.source.index("if _understand_serial:")
        serial_run = self.source.index(
            "prepass_result = run_understand_prepass(")
        sarif_join = self.source.index(
            'threat_candidate_sarif = threat_model_phase.get(')
        assert serial_guard < serial_run < sarif_join
        assert ("if args.understand and not _understand_serial:"
                in self.source)

    def test_understand_collection_before_reachability(self):
        # Collection order is load-bearing on the all-deferred path:
        # a deferred understand lane must run inline BEFORE the
        # deferred reachability lane so the map's priority upgrades
        # land before the dead-code demotion reads them.
        understand_consume = self.source.index("_understand_bg.result()")
        reach_consume = self.source.index("_reachability_bg.result()")
        codeql_collect = self.source.index(
            "# ---- Collect CodeQL results ----")
        assert codeql_collect < understand_consume < reach_consume

    def test_reachability_lane_waits_for_understand(self):
        # Overlapped path of the same ordering: the reachability lane
        # body waits for the understand worker before any work — and
        # before booting its Joern server, so the JVM never idles for
        # the whole map run.
        lane_def = self.source.index("def _reachability_prepass_lane")
        lane_end = self.source.index("all_sarif_files = []", lane_def)
        lane_body = self.source[lane_def:lane_end]
        wait = lane_body.index("_understand_bg.wait_completed()")
        boot = lane_body.index("joern_srv = _try_cached_joern(")
        run = lane_body.index("return run_reachability_prepass(")
        assert wait < boot < run

    def test_understand_lane_body_is_print_free(self):
        lane_def = self.source.index("def _understand_prepass_lane")
        lane_end = self.source.index("_understand_bg = _BackgroundPhase(",
                                     lane_def)
        lane_body = self.source[lane_def:lane_end]
        assert "print(" not in lane_body
        assert "run_understand_prepass(" in lane_body

    def test_wait_completed_safe_from_other_lane_thread(self):
        # Lane-on-lane ordering: a lane may wait for another lane's
        # worker from its own thread without touching the main-thread
        # _ACTIVE_SCAN_LANES registry.
        agentic = _import_agentic()
        order: list[str] = []
        release = threading.Event()

        def _first() -> None:
            release.wait(timeout=10)
            order.append("first")

        first = agentic._BackgroundPhase("t-first", _first)

        def _second() -> None:
            first.wait_completed()
            order.append("second")

        second = agentic._BackgroundPhase("t-second", _second)
        release.set()
        second.join()
        assert order == ["first", "second"]
        # wait_completed must NOT have pruned the registry entry — that
        # is join()'s main-thread job.
        assert first in agentic._ACTIVE_SCAN_LANES
        first.join()
        assert first not in agentic._ACTIVE_SCAN_LANES

    def test_reachability_serial_execution_removed(self):
        # The old pre-scan execution (assignment form) must be gone;
        # the only run_reachability_prepass call is the lane body's.
        assert ("reachability_prepass_result = run_reachability_prepass"
                not in self.source)
        lane_def = self.source.index("def _reachability_prepass_lane")
        lane_end = self.source.index("all_sarif_files = []", lane_def)
        lane_body = self.source[lane_def:lane_end]
        assert "return run_reachability_prepass(" in lane_body
        # Lane bodies are print-free by the _BackgroundPhase contract.
        assert "print(" not in lane_body

    def test_prepass_lane_leaves_run_scoped_lease_open(self):
        # The lane must NOT stop the client it bound — the open lease
        # keeps the broker worker (JVM + imported graph) warm for the
        # later joern-scan phase and for same-graph child processes
        # (the broker shares workers across leases by graph digest).
        lane_def = self.source.index("def _reachability_prepass_lane")
        lane_end = self.source.index("all_sarif_files = []", lane_def)
        lane_body = self.source[lane_def:lane_end]
        assert "joern_srv = _try_cached_joern(" in lane_body
        assert ".stop()" not in lane_body
        assert "finally" not in lane_body

    def test_prepass_bind_goes_through_run_scoped_holder(self):
        # The prepass binds the cached CPG on the RUN-SCOPED client —
        # no per-phase client construction or unconditional rebind left
        # in the path.
        fn = self.source.index("def _try_cached_joern")
        end = self.source.index("def _reachability_prepass_lane", fn)
        body = self.source[fn:end]
        assert "_run_joern.acquire(cpg)" in body
        assert "GraphClient" not in body
        assert "bind_graph" not in body

    def test_joern_scan_call_sites_share_run_scoped_client(self):
        # Both run_joern_scan_phase call sites (the overlap lane and
        # the PHASE 1a serial path) ride the run-scoped client so a
        # prepass-warmed worker is reused instead of re-admitted.
        assert self.source.count("joern_server=_run_joern.client()") == 2

    def test_serial_joern_scan_waits_for_prepass_lane(self):
        # The serial path rebinds the SHARED client: it must wait for
        # an overlapped prepass first, or the rebind would cut the
        # prepass queries mid-flight. (Deferred prepass: no-op wait.)
        phase_1a = self.source.index("# PHASE 1a: JOERN CPG SCAN")
        wait = self.source.index(
            "_reachability_bg.wait_completed()", phase_1a)
        serial_run = self.source.index(
            "joern_outcome = run_joern_scan_phase(", phase_1a)
        assert wait < serial_run

    def test_cli_entry_interrupt_reaps_before_backstop(self):
        # The Ctrl-C arm of _cli_entry must reap still-live scan lanes
        # BEFORE closing the lifecycle marker: the collection-region
        # joins only cover aborts raised there, not an interrupt that
        # unwound past them.
        entry = self.source[self.source.index("def _cli_entry"):]
        reap = entry.index("_reap_scan_lanes_on_abort()")
        backstop = entry.index('_backstop_lifecycle("cancelled", "")')
        assert reap < backstop

    def test_cli_entry_every_failure_arm_reaps_before_backstop(self):
        # Not just Ctrl-C: a bare sys.exit(N), a SandboxSetupError or
        # any other BaseException unwinding past the collection region
        # must also join live lanes before the run is stamped failed —
        # otherwise the closed marker describes a run dir that lane
        # threads are still writing into.
        entry = self.source[self.source.index("def _cli_entry"):]
        for backstop_marker in (
            '_backstop_lifecycle(\n            "failed", "sandbox',
            '_backstop_lifecycle("cancelled", "")',
            '_backstop_lifecycle("failed", f"exited with code',
            '_backstop_lifecycle("failed", _safe_exc_detail(e))',
        ):
            backstop = entry.index(backstop_marker)
            arm = entry[:backstop]
            reap = arm.rindex("_reap_scan_lanes_on_abort()")
            # The nearest reap above the backstop belongs to the same
            # arm: no other backstop call sits between them.
            assert "_backstop_lifecycle" not in arm[reap:]

# ---------------------------------------------------------------------------
# _RunJoernServer — the run-scoped Joern client holder
# ---------------------------------------------------------------------------


class _StubJoernClient:
    def __init__(self) -> None:
        self.ensured: list[object] = []
        self.stopped = 0
        self.ensure_result: object = True

    def ensure_graph(self, cpg: object) -> bool:
        self.ensured.append(cpg)
        if isinstance(self.ensure_result, Exception):
            raise self.ensure_result
        return bool(self.ensure_result)

    def stop(self) -> None:
        self.stopped += 1


class TestRunScopedJoernServer:
    """One broker lease per run: boot-once, memoized failure, teardown."""

    def _holder(self, monkeypatch, factory):
        agentic = _import_agentic()
        from packages.joern import client as joern_client
        monkeypatch.setattr(joern_client.GraphClient, "from_tunables",
                            classmethod(lambda cls: factory()))
        return agentic._RunJoernServer()

    def test_client_boots_once_and_registers_teardown(self, monkeypatch):
        import atexit
        registered: list[object] = []
        monkeypatch.setattr(atexit, "register", registered.append)
        boots: list[_StubJoernClient] = []

        def factory() -> _StubJoernClient:
            stub = _StubJoernClient()
            boots.append(stub)
            return stub

        holder = self._holder(monkeypatch, factory)
        first = holder.client()
        second = holder.client()
        assert first is second
        assert len(boots) == 1
        # Teardown rides atexit so an abort path that skips the normal
        # epilogue still releases the lease.
        assert registered == [holder.stop]

    def test_boot_failure_is_memoized(self, monkeypatch):
        boots: list[int] = []

        def factory() -> _StubJoernClient:
            boots.append(1)
            raise RuntimeError("no broker")

        holder = self._holder(monkeypatch, factory)
        assert holder.client() is None
        assert holder.client() is None
        # A failed boot is not retried per phase — joern is best-effort
        # and the failure mode (no broker) does not self-heal mid-run.
        assert len(boots) == 1

    def test_acquire_binds_through_ensure_graph(self, monkeypatch):
        stub = _StubJoernClient()
        holder = self._holder(monkeypatch, lambda: stub)
        cpg = object()
        assert holder.acquire(cpg) is stub
        assert stub.ensured == [cpg]

    @pytest.mark.parametrize("failure", [False, RuntimeError("bind failed")])
    def test_acquire_failure_returns_none(self, monkeypatch, failure):
        stub = _StubJoernClient()
        stub.ensure_result = failure
        holder = self._holder(monkeypatch, lambda: stub)
        # Best-effort contract: a failed/raising bind reads as "no
        # server", never as an exception into the caller.
        assert holder.acquire(object()) is None

    def test_stop_releases_and_allows_fresh_boot(self, monkeypatch):
        boots: list[_StubJoernClient] = []

        def factory() -> _StubJoernClient:
            stub = _StubJoernClient()
            boots.append(stub)
            return stub

        holder = self._holder(monkeypatch, factory)
        first = holder.client()
        holder.stop()
        assert first is not None
        assert first.stopped == 1
        second = holder.client()
        assert second is not first
        assert len(boots) == 2

    def test_stop_resets_failure_memo(self, monkeypatch):
        outcomes: list[object] = [RuntimeError("transient"),
                                  _StubJoernClient()]

        def factory() -> _StubJoernClient:
            outcome = outcomes.pop(0)
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

        holder = self._holder(monkeypatch, factory)
        assert holder.client() is None
        holder.stop()
        assert holder.client() is not None

    def test_stop_without_boot_is_a_noop(self, monkeypatch):
        boots: list[int] = []

        def factory() -> _StubJoernClient:
            boots.append(1)
            return _StubJoernClient()

        holder = self._holder(monkeypatch, factory)
        holder.stop()
        assert boots == []
