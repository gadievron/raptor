"""Real-time fuzzing telemetry.

Streams events from a fuzzing campaign so the operator can see what's
happening as it happens: payloads generated, executions run, paths
discovered, crashes found, coverage progression, plateau detection.

Two consumers:
  - Live terminal output (a status line that refreshes in place,
    plus per-event log lines for significant events).
  - Persistent JSONL on disk for the UI / post-mortem analysis.

Designed to be cheap. Recording an event is a dict append plus a single
file write; the periodic status line is rate-limited.
"""

from __future__ import annotations

import json
import logging
import sys
import threading
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, TextIO, TYPE_CHECKING

from core.atomic_fs import open_hardened_append

if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)

# Minimum seconds between exec_stat events persisted to the JSONL
# trail. AFL updates arrive once a minute (unthrottled in practice);
# libFuzzer updates arrive per stderr line — the throttle bounds a
# long campaign's trail to a few lines per minute either way.
_EXEC_STAT_DISK_INTERVAL_S = 10.0


# ---------------------------------------------------------------------------
# Event types -- the schema for what a fuzzer can emit
# ---------------------------------------------------------------------------

@dataclass
class FuzzEvent:
    """A single telemetry event."""

    kind: str                  # campaign_start | exec_stat | crash | timeout | oom |
                               # path_new | coverage_update | corpus_grow |
                               # payload_generated | plateau | campaign_end
    timestamp: float           # epoch seconds
    payload: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "ts": self.timestamp, **self.payload}


@dataclass
class CampaignStats:
    """Cumulative campaign stats. Updated whenever the fuzzer reports."""

    fuzzer: str = ""
    target: str = ""
    started: float = 0.0
    last_update: float = 0.0
    duration_s: float = 0.0

    total_executions: int = 0
    executions_per_second: int = 0
    paths_found: int = 0
    coverage_features: int = 0
    coverage_percent: float = 0.0
    corpus_size: int = 0

    crashes: int = 0
    timeouts: int = 0
    oom_events: int = 0

    # LLM payload generation stats
    payloads_generated: int = 0
    payloads_failed: int = 0
    last_payload_excerpt: str = ""

    # Plateau detection
    plateau_seconds: int = 0
    last_path_at: float = 0.0

    def update_from(self, **kwargs) -> None:
        for k, v in kwargs.items():
            if hasattr(self, k):
                setattr(self, k, v)
        self.last_update = time.time()
        self.duration_s = self.last_update - self.started if self.started else 0.0

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


# ---------------------------------------------------------------------------
# Reporter: writes a status line to a stream periodically
# ---------------------------------------------------------------------------


class StatusLineReporter:
    """Render a single-line status update to a TTY, refreshed in place.

    Fall back to a one-line-per-update mode when not attached to a TTY
    (CI logs, pipes) so the output stays sensible.
    """

    def __init__(
        self,
        stream: TextIO | None = None,
        refresh_interval_seconds: float = 2.0,
    ) -> None:
        self.stream = stream or sys.stderr
        self.refresh_interval = refresh_interval_seconds
        self.is_tty = bool(getattr(self.stream, "isatty", lambda: False)())
        self._last_render = 0.0

    def render(self, stats: CampaignStats, *, force: bool = False) -> None:
        now = time.time()
        if not force and now - self._last_render < self.refresh_interval:
            return
        self._last_render = now

        line = self._format_line(stats)
        if self.is_tty:
            # \r returns to start of line; \x1b[K clears to end of line.
            # Together they let us repaint without scrolling.
            self.stream.write(f"\r\x1b[K{line}")
        else:
            self.stream.write(line + "\n")
        self.stream.flush()

    def finish(self, stats: CampaignStats) -> None:
        """Print the final state and end the status line cleanly."""
        line = self._format_line(stats)
        if self.is_tty:
            self.stream.write(f"\r\x1b[K{line}\n")
        else:
            self.stream.write(line + "\n")
        self.stream.flush()

    @staticmethod
    def _format_line(s: CampaignStats) -> str:
        parts = [
            f"[{s.fuzzer or '?':<9}]",
            f"{int(s.duration_s):>5}s",
            f"execs={_fmt_count(s.total_executions)}",
            f"{_fmt_count(s.executions_per_second)}/s",
            f"paths={s.paths_found}",
            f"cov={s.coverage_percent:.1f}%" if s.coverage_percent else f"feats={s.coverage_features}",
            f"corp={s.corpus_size}",
            f"crash={s.crashes}",
        ]
        if s.timeouts:
            parts.append(f"to={s.timeouts}")
        if s.oom_events:
            parts.append(f"oom={s.oom_events}")
        if s.payloads_generated:
            parts.append(f"llm={s.payloads_generated}")
        if s.plateau_seconds > 60:
            parts.append(f"plateau={s.plateau_seconds}s")
        return " ".join(parts)


def _fmt_count(n: int) -> str:
    """Compact human count: 12345 -> '12.3k', 1234567 -> '1.2M'."""
    if n < 1000:
        return str(n)
    if n < 1_000_000:
        return f"{n / 1000:.1f}k"
    if n < 1_000_000_000:
        return f"{n / 1_000_000:.1f}M"
    return f"{n / 1_000_000_000:.1f}G"


# ---------------------------------------------------------------------------
# Telemetry: the central event sink
# ---------------------------------------------------------------------------


class FuzzingTelemetry:
    """Thread-safe event recorder + status reporter.

    Usage:
        tel = FuzzingTelemetry(out_dir=run_dir, fuzzer='afl', target='/path/to/bin')
        tel.start()                                        # opens jsonl, prints campaign_start
        tel.record_payload("...", source="llm")            # before each payload test
        tel.update_stats(total_executions=12345, ...)      # called by the runner loop
        tel.record_crash("/path/to/crash-001", "SIGSEGV")  # on crash
        tel.stop()                                         # close out, print summary
    """

    def __init__(
        self,
        out_dir: Path,
        fuzzer: str = "",
        target: str = "",
        refresh_interval_seconds: float = 2.0,
        plateau_threshold_seconds: int = 300,
        on_event: Callable[[FuzzEvent], None] | None = None,
    ) -> None:
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.events_path = self.out_dir / "fuzz-events.jsonl"
        self.summary_path = self.out_dir / "fuzz-summary.json"

        self._lock = threading.Lock()
        # Serialises status-line renders only. Separate from _lock
        # (which guards stats/event state) so a blocked stderr pipe
        # can wedge at most the one thread already rendering — never
        # every fuzzer thread queued on the state lock. Render
        # attempts that lose the non-blocking acquire are simply
        # skipped: the status line is rate-limited best-effort output.
        self._render_lock = threading.Lock()
        self._events_fp: TextIO | None = None
        self._reporter = StatusLineReporter(
            refresh_interval_seconds=refresh_interval_seconds
        )

        self.stats = CampaignStats(fuzzer=fuzzer, target=target)
        self.plateau_threshold = plateau_threshold_seconds
        self.on_event = on_event
        self._significant_event_kinds = {
            "campaign_start", "campaign_end",
            "crash", "timeout", "oom",
            "plateau", "first_path", "fuzzer_error",
        }
        self._announced_first_path = False
        self._plateau_announced = False
        # Wall-clock (time.time()) timestamp of the last exec_stat
        # event persisted to the JSONL trail (0.0 = none yet, so the
        # first one always lands). A backwards clock jump only delays
        # one persistence by the interval.
        self._last_exec_stat_disk = 0.0

    def __del__(self) -> None:
        if self._events_fp:
            try:
                self._events_fp.close()
            except Exception:  # noqa: BLE001, S110 — broad by design: __del__ may run during interpreter teardown, where object state and module globals are unreliable; a raise here only spams stderr
                pass

    def start(self) -> None:
        with self._lock:
            self.stats.started = time.time()
            self.stats.last_path_at = self.stats.started
            event = FuzzEvent(
                kind="campaign_start",
                timestamp=self.stats.started,
                payload={"fuzzer": self.stats.fuzzer, "target": self.stats.target},
            )
            # Hardened append open: campaigns reuse output dirs, and
            # a previous campaign's (attacker-built) target had write
            # there — a planted symlink at the predictable trail name
            # would be followed by a bare "a" open, and a planted
            # reader-less FIFO would block campaign start forever.
            self._events_fp = open(
                str(self.events_path), "a", buffering=1, encoding="utf-8",
                closefd=True,
                opener=lambda path, _flags: open_hardened_append(path),
            )
        # Emit OUTSIDE the lock: _dispatch writes to the (possibly
        # blocking) trail and invokes the arbitrary on_event callback —
        # neither may run while holding the non-reentrant state lock.
        # Startup still OWNS the just-opened writer until it returns:
        # a cancellation escaping the callback or the startup log
        # (BaseException — _dispatch swallows only Exception) retires
        # the writer instead of leaking it.
        try:
            self._dispatch([(event, True)])
            logger.info(
                "Fuzzing campaign started: fuzzer=%s target=%s",
                self.stats.fuzzer, self.stats.target,
            )
        except BaseException:
            with self._lock:
                stream, self._events_fp = self._events_fp, None
            if stream is not None:
                try:
                    stream.close()
                except BaseException:
                    pass  # Retain startup failure after consuming the event writer.
            raise

    def stop(self) -> None:
        with self._lock:
            self.stats.duration_s = time.time() - self.stats.started
            end_event = FuzzEvent(
                kind="campaign_end",
                timestamp=time.time(),
                payload=self.stats.to_dict(),
            )
            summary = self.stats.to_dict()
            final_stats = self._stats_snapshot()
        # Trail write + callback + stderr render + summary write all
        # happen OUTSIDE the lock (see _dispatch docstring); the event
        # fp is consumed under the lock afterwards so late writers see
        # None (and a racing in-flight write fails closed as ValueError
        # inside _dispatch) rather than a dangling closed handle.
        failed = False
        try:
            self._dispatch([(end_event, True)])
            self._reporter.finish(final_stats)
        except BaseException:
            failed = True
            raise
        finally:
            with self._lock:
                stream, self._events_fp = self._events_fp, None
            if stream is not None:
                try:
                    stream.close()
                except BaseException:
                    if not failed:
                        raise
        from core.json import save_json
        save_json(self.summary_path, summary)
        logger.info(
            "Fuzzing campaign complete: %.1fs, "
            "%s execs, "
            "%s crashes, "
            "%s paths",
            summary["duration_s"],
            summary["total_executions"],
            summary["crashes"],
            summary["paths_found"],
        )

    def record_payload(
        self,
        payload: bytes | str,
        *,
        source: str = "fuzzer",
        rationale: str = "",
    ) -> None:
        """Record that a payload was just generated/tested.

        For high-volume fuzzers this is called millions of times. We do
        not write each payload to disk, just count them and keep an
        excerpt of the most recent for live display.
        """
        pending: list[tuple[FuzzEvent, bool]] = []
        with self._lock:
            self.stats.payloads_generated += 1
            if isinstance(payload, bytes):
                excerpt = payload[:64].hex()
            else:
                excerpt = str(payload)[:128]
            self.stats.last_payload_excerpt = excerpt
            # Only emit a per-payload event if explicitly LLM-generated
            # (high signal, low volume); skip for fuzzer-generated payloads
            # to avoid drowning the JSONL.
            if source == "llm":
                pending.append((FuzzEvent(
                    kind="payload_generated",
                    timestamp=time.time(),
                    payload={"source": source, "excerpt": excerpt, "rationale": rationale[:200]},
                ), True))
        self._dispatch(pending)

    def update_stats(self, **kwargs) -> None:
        """Update the cumulative stats. Triggers status line refresh."""
        pending: list[tuple[FuzzEvent, bool]] = []
        with self._lock:
            old_paths = self.stats.paths_found
            self.stats.update_from(**kwargs)

            # First path -- significant event
            if old_paths == 0 and self.stats.paths_found > 0 and not self._announced_first_path:
                self._announced_first_path = True
                pending.append((FuzzEvent(
                    kind="first_path",
                    timestamp=time.time(),
                    payload={"after_seconds": self.stats.duration_s},
                ), True))

            # New paths reset plateau timer
            if self.stats.paths_found > old_paths:
                self.stats.last_path_at = time.time()
                self._plateau_announced = False

            # Plateau detection
            since_last = time.time() - self.stats.last_path_at
            self.stats.plateau_seconds = int(since_last)
            if since_last > self.plateau_threshold and not self._plateau_announced:
                self._plateau_announced = True
                pending.append((FuzzEvent(
                    kind="plateau",
                    timestamp=time.time(),
                    payload={"seconds": int(since_last)},
                ), True))

            # Lightweight stat event. Persist a bounded progression to
            # the JSONL trail: the module contract promises the
            # executions/coverage progression on disk for post-mortem
            # analysis, but libFuzzer callers invoke update_stats per
            # stderr line — throttle disk writes to one exec_stat per
            # interval instead of all-or-nothing.
            now = time.time()
            persist = (
                now - self._last_exec_stat_disk
                >= _EXEC_STAT_DISK_INTERVAL_S
            )
            if persist:
                self._last_exec_stat_disk = now
            pending.append((FuzzEvent(
                kind="exec_stat",
                timestamp=now,
                payload={
                    "total_executions": self.stats.total_executions,
                    "executions_per_second": self.stats.executions_per_second,
                    "paths_found": self.stats.paths_found,
                    "corpus_size": self.stats.corpus_size,
                },
            ), persist))

            render_stats = self._stats_snapshot()

        self._dispatch(pending)
        # Render outside the state lock, serialised by its own
        # non-blocking lock: a wedged stderr pipe stalls at most the
        # thread already inside render; concurrent updaters skip the
        # (rate-limited, best-effort) repaint instead of queueing.
        if self._render_lock.acquire(blocking=False):
            try:
                self._reporter.render(render_stats)
            finally:
                self._render_lock.release()

    def record_crash(self, crash_path: str, signal: str = "") -> None:
        with self._lock:
            self.stats.crashes += 1
            event = FuzzEvent(
                kind="crash",
                timestamp=time.time(),
                payload={"path": str(crash_path), "signal": signal},
            )
        self._dispatch([(event, True)])
        logger.warning("CRASH FOUND: %s (%s)", crash_path, signal)

    def record_timeout(self, input_path: str = "") -> None:
        with self._lock:
            self.stats.timeouts += 1
            event = FuzzEvent(
                kind="timeout",
                timestamp=time.time(),
                payload={"path": str(input_path)},
            )
        self._dispatch([(event, True)])

    def record_oom(self, input_path: str = "") -> None:
        with self._lock:
            self.stats.oom_events += 1
            event = FuzzEvent(
                kind="oom",
                timestamp=time.time(),
                payload={"path": str(input_path)},
            )
        self._dispatch([(event, True)])

    def record_error(self, message: str) -> None:
        event = FuzzEvent(
            kind="fuzzer_error",
            timestamp=time.time(),
            payload={"message": message[:500]},
        )
        self._dispatch([(event, True)])
        logger.error("Fuzzer error: %s", message)

    def _stats_snapshot(self) -> CampaignStats:
        """Copy of the current stats. Caller holds the lock; the copy
        lets renders/finishes read a consistent view after release."""
        return replace(self.stats)

    def _dispatch(self, events: list[tuple[FuzzEvent, bool]]) -> None:
        """Write queued ``(event, force_disk)`` pairs to the JSONL
        trail and invoke the optional callback.

        Runs WITHOUT the state lock, deliberately: the trail write can
        block (full pipe, slow disk) and ``on_event`` is arbitrary
        caller code that may re-enter ``record_*``/``update_stats`` —
        under the old emit-under-lock shape a re-entrant callback
        self-deadlocked on the non-reentrant lock and a blocked write
        stalled every fuzzer thread. Events from concurrent callers may
        interleave on disk out of mutation order; each carries its own
        timestamp, so the trail stays attributable. A stop() racing a
        late event closes the fp: the write then fails with ValueError,
        which is caught and logged below (the trail is best-effort by
        contract).
        """
        for event, force_disk in events:
            is_significant = event.kind in self._significant_event_kinds
            fp = self._events_fp
            if (is_significant or force_disk) and fp:
                try:
                    fp.write(
                        json.dumps(event.to_dict(), default=str) + "\n"
                    )
                except (OSError, ValueError) as e:
                    # OSError: disk/pipe failure; ValueError: closed file
                    # or circular reference in the event payload.
                    logger.debug("Telemetry write failed: %s", e)
            if self.on_event:
                try:
                    self.on_event(event)
                except Exception:
                    logger.debug("telemetry on_event callback failed", exc_info=True)

    def snapshot(self) -> dict[str, Any]:
        """Return the current stats snapshot (for the UI)."""
        with self._lock:
            return self.stats.to_dict()
