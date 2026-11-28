"""Tests for fuzzing telemetry."""

import io
import json
import os
import tempfile
import time
import unittest
from pathlib import Path

from packages.fuzzing.telemetry import (
    CampaignStats,
    FuzzingTelemetry,
    StatusLineReporter,
    _fmt_count,
)


class TestFmtCount(unittest.TestCase):
    def test_small_numbers(self):
        self.assertEqual(_fmt_count(0), "0")
        self.assertEqual(_fmt_count(999), "999")

    def test_thousands(self):
        self.assertEqual(_fmt_count(1000), "1.0k")
        self.assertEqual(_fmt_count(12345), "12.3k")

    def test_millions(self):
        self.assertEqual(_fmt_count(1_500_000), "1.5M")
        self.assertEqual(_fmt_count(999_999_999), "1000.0M")


class TestStatusLineReporter(unittest.TestCase):
    def test_format_line_includes_key_metrics(self):
        s = CampaignStats(
            fuzzer="afl++",
            duration_s=120,
            total_executions=12345,
            executions_per_second=500,
            paths_found=42,
            crashes=2,
            corpus_size=18,
            coverage_percent=15.3,
        )
        line = StatusLineReporter._format_line(s)
        self.assertIn("[afl++", line)
        self.assertIn("120s", line)
        self.assertIn("execs=12.3k", line)
        self.assertIn("500/s", line)
        self.assertIn("paths=42", line)
        self.assertIn("crash=2", line)

    def test_render_writes_to_stream(self):
        buf = io.StringIO()
        reporter = StatusLineReporter(stream=buf, refresh_interval_seconds=0)
        s = CampaignStats(fuzzer="afl++", duration_s=10)
        reporter.render(s, force=True)
        self.assertIn("afl++", buf.getvalue())

    def test_finish_emits_terminal_newline_for_non_tty(self):
        buf = io.StringIO()
        reporter = StatusLineReporter(stream=buf, refresh_interval_seconds=0)
        s = CampaignStats(fuzzer="afl++", duration_s=10)
        reporter.finish(s)
        self.assertTrue(buf.getvalue().endswith("\n"))


class TestFuzzingTelemetry(unittest.TestCase):
    def test_lifecycle_writes_jsonl_and_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            tel = FuzzingTelemetry(out_dir=out_dir, fuzzer="afl++", target="/bin/test")
            tel.start()
            tel.update_stats(total_executions=100, paths_found=5, executions_per_second=200)
            tel.record_crash("./crash-001", signal="SIGSEGV")
            tel.stop()

            self.assertTrue((out_dir / "fuzz-events.jsonl").exists())
            self.assertTrue((out_dir / "fuzz-summary.json").exists())

            events = [
                json.loads(line)
                for line in (out_dir / "fuzz-events.jsonl").read_text().splitlines()
                if line.strip()
            ]
            kinds = [e["kind"] for e in events]
            self.assertIn("campaign_start", kinds)
            self.assertIn("crash", kinds)
            self.assertIn("campaign_end", kinds)

            summary = json.loads((out_dir / "fuzz-summary.json").read_text())
            self.assertEqual(summary["fuzzer"], "afl++")
            self.assertEqual(summary["crashes"], 1)

    def test_exec_stat_progression_persisted_but_throttled(self):
        # The JSONL trail contract covers the executions progression;
        # per-stderr-line callers (libFuzzer) must not flood it — one
        # exec_stat per disk interval.
        with tempfile.TemporaryDirectory() as tmp:
            tel = FuzzingTelemetry(out_dir=Path(tmp))
            tel.start()
            for n in range(1, 6):
                tel.update_stats(total_executions=n * 100)
            # Simulate the interval elapsing.
            tel._last_exec_stat_disk = 0.0
            tel.update_stats(total_executions=999)
            tel.stop()

            events = [
                json.loads(line)
                for line in (Path(tmp) / "fuzz-events.jsonl").read_text().splitlines()
                if line.strip()
            ]
            exec_stats = [e for e in events if e["kind"] == "exec_stat"]
            # First call persisted, next four throttled, post-interval
            # call persisted again.
            self.assertEqual(len(exec_stats), 2)
            self.assertEqual(exec_stats[0]["total_executions"], 100)
            self.assertEqual(exec_stats[1]["total_executions"], 999)

    def test_first_path_event_emitted_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            tel = FuzzingTelemetry(out_dir=Path(tmp))
            tel.start()
            tel.update_stats(paths_found=0)
            tel.update_stats(paths_found=1)
            tel.update_stats(paths_found=2)
            tel.update_stats(paths_found=5)
            tel.stop()

            events = [
                json.loads(line)
                for line in (Path(tmp) / "fuzz-events.jsonl").read_text().splitlines()
                if line.strip()
            ]
            first_path_events = [e for e in events if e["kind"] == "first_path"]
            self.assertEqual(len(first_path_events), 1, "first_path should emit exactly once")

    def test_record_payload_counts_and_truncates(self):
        with tempfile.TemporaryDirectory() as tmp:
            tel = FuzzingTelemetry(out_dir=Path(tmp))
            tel.start()
            tel.record_payload(b"\xde\xad\xbe\xef" * 100, source="fuzzer")
            tel.record_payload("AAAA" * 200, source="llm", rationale="boundary check")
            tel.stop()

            self.assertEqual(tel.stats.payloads_generated, 2)
            self.assertLessEqual(len(tel.stats.last_payload_excerpt), 256)

            events = [
                json.loads(line)
                for line in (Path(tmp) / "fuzz-events.jsonl").read_text().splitlines()
                if line.strip()
            ]
            payload_events = [e for e in events if e["kind"] == "payload_generated"]
            # Only LLM-sourced payloads create individual events
            self.assertEqual(len(payload_events), 1)
            self.assertEqual(payload_events[0]["source"], "llm")

    def test_thread_safe_snapshot(self):
        import threading
        from core.testing.threads import retiring_threads
        with tempfile.TemporaryDirectory() as tmp:
            tel = FuzzingTelemetry(out_dir=Path(tmp))
            tel.start()

            try:
                stop = threading.Event()

                def updater():
                    while not stop.is_set():
                        tel.update_stats(total_executions=tel.stats.total_executions + 1)
                        time.sleep(0.001)

                t = threading.Thread(target=updater, daemon=True)
                with retiring_threads((t,), release=stop.set, timeout=2):
                    t.start()
                    for _ in range(50):
                        snapshot = tel.snapshot()
                        self.assertIsInstance(snapshot["total_executions"], int)
                    stop.set()
                    t.join(timeout=2)
            finally:
                tel.stop()

    def test_on_event_callback_invoked(self):
        captured = []

        with tempfile.TemporaryDirectory() as tmp:
            tel = FuzzingTelemetry(
                out_dir=Path(tmp),
                on_event=lambda ev: captured.append(ev.kind),
            )
            tel.start()
            tel.record_crash("./x")
            tel.stop()

        self.assertIn("campaign_start", captured)
        self.assertIn("crash", captured)
        self.assertIn("campaign_end", captured)


class TestDispatchLockDiscipline(unittest.TestCase):
    """Event dispatch (JSONL write + on_event callback) and status-line
    renders must run OUTSIDE the non-reentrant state lock: a re-entrant
    callback self-deadlocked and a blocked stderr pipe stalled every
    fuzzer thread. Probed structurally (can the state lock be taken at
    callback/write time?) instead of a hang-prone deadlock repro."""

    def test_on_event_callback_runs_without_state_lock(self):
        results = []

        with tempfile.TemporaryDirectory() as tmp:
            tel = FuzzingTelemetry(out_dir=Path(tmp))

            def probe(ev):
                acquired = tel._lock.acquire(blocking=False)
                results.append((ev.kind, acquired))
                if acquired:
                    tel._lock.release()

            tel.on_event = probe
            tel.start()
            tel.record_payload(b"x", source="llm")
            tel.update_stats(total_executions=1, paths_found=1)
            tel.record_crash("./crash-001", signal="SIGSEGV")
            tel.record_timeout("./t")
            tel.record_oom("./o")
            tel.record_error("boom")
            tel.stop()

        # Collected and asserted afterwards: dispatch swallows callback
        # exceptions, so an assert inside the probe would vanish.
        self.assertTrue(results)
        held_during = [kind for kind, acquired in results if not acquired]
        self.assertEqual(
            held_during, [],
            f"state lock held while dispatching: {held_during}",
        )

    def test_reentrant_callback_does_not_deadlock(self):
        # Guarded re-entrancy: only re-enter when the probe proved the
        # lock is free, so a regression fails the probe assert above
        # instead of hanging pytest on a real deadlock.
        completed = []

        with tempfile.TemporaryDirectory() as tmp:
            tel = FuzzingTelemetry(out_dir=Path(tmp))

            def probe(ev):
                if ev.kind != "crash":
                    return
                acquired = tel._lock.acquire(blocking=False)
                if acquired:
                    tel._lock.release()
                    tel.on_event = None  # no recursion past one level
                    tel.record_error("nested from callback")
                    completed.append(True)

            tel.on_event = probe
            tel.start()
            tel.record_crash("./crash-001", signal="SIGSEGV")
            tel.stop()

        self.assertEqual(completed, [True])

    def test_status_line_render_runs_without_state_lock(self):
        results = []

        with tempfile.TemporaryDirectory() as tmp:
            tel = FuzzingTelemetry(out_dir=Path(tmp))
            class _ProbeStream(io.StringIO):
                def write(self, text):
                    results.append(tel._lock.acquire(blocking=False))
                    if results[-1]:
                        tel._lock.release()
                    return super().write(text)

            tel._reporter = StatusLineReporter(
                stream=_ProbeStream(), refresh_interval_seconds=0,
            )
            tel.start()
            tel.update_stats(total_executions=100)
            tel.stop()

        self.assertTrue(results)
        self.assertTrue(
            all(results),
            "state lock held during a status-line stream write",
        )

    def test_render_skipped_while_render_lock_contended(self):
        # A wedged render must wedge at most itself: concurrent
        # updaters skip the best-effort repaint instead of queueing.
        buf = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            tel = FuzzingTelemetry(out_dir=Path(tmp))
            tel._reporter = StatusLineReporter(
                stream=buf, refresh_interval_seconds=0,
            )
            tel.start()
            buf.truncate(0)
            buf.seek(0)
            self.assertTrue(tel._render_lock.acquire(blocking=False))
            try:
                tel.update_stats(total_executions=1)  # must not block
            finally:
                tel._render_lock.release()
            self.assertEqual(buf.getvalue(), "")
            # Stats themselves still updated — only the repaint skipped.
            self.assertEqual(tel.stats.total_executions, 1)
            tel.stop()


class TestEventTrailHardening(unittest.TestCase):
    """The events trail lives in a reused output dir a previous
    campaign's hostile child had write on — planted symlinks/FIFOs at
    the predictable name must refuse the open, never be followed or
    block campaign start."""

    @unittest.skipUnless(hasattr(os, "mkfifo"), "mkfifo unavailable")
    def test_start_refuses_planted_readerless_fifo_without_blocking(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            os.mkfifo(out_dir / "fuzz-events.jsonl")
            tel = FuzzingTelemetry(out_dir=out_dir)
            with self.assertRaises(OSError):
                tel.start()

    def test_start_refuses_planted_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            victim = out_dir / "victim"
            (out_dir / "fuzz-events.jsonl").symlink_to(victim)
            tel = FuzzingTelemetry(out_dir=out_dir)
            with self.assertRaises(OSError):
                tel.start()
            self.assertFalse(victim.exists())


if __name__ == "__main__":
    unittest.main()
