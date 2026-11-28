"""
RAPTOR Progress Counter - Matrix/Hacker Style
For operations that take >15 seconds.
"""

import locale
import sys
import threading
import time
from datetime import datetime
from types import TracebackType
from typing import Literal

from core.security.log_sanitisation import sanitise_for_terminal


def _scrub(text: object, *, max_len: int = 256) -> str:
    """Escape + bound caller-supplied text at the module chokepoint.

    Progress output is TTY-only by construction, and callers pass
    target-derived strings (dependency names, advisory ids, finding
    ids) — a hostile name carrying ESC/OSC must not drive the
    operator's terminal. Applied to the FIELD values only; the
    module's own framing (spinners, bars, \r\033[K redraws) stays
    raw.
    """
    return sanitise_for_terminal(str(text), max_len=max_len)


# Thread-local "last stage that ran" — readable by out-of-band
# exception handlers via :func:`last_stage_name`. See the
# ``HackerProgressBar`` docstring for the design rationale.
_stage_local = threading.local()


def last_stage_name() -> str | None:
    """The most-recent stage name that any active or recent
    ``HackerProgressBar`` started, or ``None`` if no bar has
    started a stage in this process.

    Used by top-level exception handlers to attribute failures
    to the pipeline phase that was active when the error occurred:
    "raptor-sca: error during osv" beats the un-attributed
    "raptor-sca: unrecoverable error".

    The value persists past ``done()`` / ``end()`` so handlers can
    still show context for failures that occurred between stages
    (e.g. while writing an artefact between two ``stage()`` calls).
    """
    return getattr(_stage_local, "name", None)


def _stderr_supports_unicode() -> bool:
    r"""Probe whether stderr can encode the unicode block characters
    used by the spinner / status decorations.

    Returns False under POSIX/C locale, on legacy 7-bit terminals,
    and on platforms where stderr lacks an `encoding` attribute.
    Pre-fix every write to stderr risked
    `UnicodeEncodeError: 'ascii' codec can't encode character '\u2588'`
    when the operator's locale was `C` (common in containers and
    minimal CI runners), aborting the entire `with HackerProgress`
    block partway through. Detect once at import.
    """
    enc = getattr(sys.stderr, "encoding", None)
    if not enc:
        return False
    try:
        "▌▀▐▄✓✗".encode(enc)
    except (UnicodeEncodeError, LookupError):
        return False
    # Also check the locale's stated encoding — some terminals
    # advertise utf-8 on the file object but the wrapping pipe
    # is C/POSIX and downgrades.
    try:
        loc = locale.getpreferredencoding(False)
        if loc and loc.lower() in {"ascii", "ansi_x3.4-1968", "us-ascii"}:
            return False
    except locale.Error:
        return False
    return True


_UNICODE_OK = _stderr_supports_unicode()


class HackerProgress:
    """Matrix-style progress counter for long operations."""

    # Spinner glyphs picked at import time based on stderr encoding.
    # ASCII fallback uses 4 rotating chars so the visual cadence
    # still reads as an animation under POSIX locales.
    SPINNERS = ['▌', '▀', '▐', '▄'] if _UNICODE_OK else ['|', '/', '-', '\\']
    _CHECK = '✓' if _UNICODE_OK else '[OK]'
    _CROSS = '✗' if _UNICODE_OK else '[FAIL]'

    def __init__(self, total: int | None = None, operation: str = "Processing",
                 disabled: bool = False) -> None:
        self.total = total
        self.operation = _scrub(operation, max_len=120)
        self.disabled = disabled
        self.current = 0
        # Monotonic anchor: elapsed/ETA are DELTAS, and a wall-clock
        # (time.time) anchor made them jump or go negative across an
        # NTP step. Wall timestamps shown to the operator come from
        # datetime.now() at render time, never from this anchor.
        self.start_time = time.monotonic()
        # Initialise `last_update` to `start_time`, NOT 0. Pre-fix
        # `last_update=0` made `now - 0` always exceed the 1s
        # throttle, so the FIRST `update()` call emitted
        # immediately. For tight loops where the caller fires
        # `update()` inside the first second of work, the
        # initial emit displayed `current=0` (or whatever
        # half-progressed value happened to be set) BEFORE any
        # meaningful work had completed. The display then went
        # silent for 1s waiting for the throttle to expire,
        # producing a visible flicker (instant '0/N' flash, then
        # blank, then real data at 1s).
        # Anchoring `last_update` to `start_time` suppresses the
        # first-second emits so the display only appears when
        # there's real progress to show.
        self.last_update = self.start_time
        self.spinner_idx = 0
        # Same gate HackerProgressBar applies: the \r\033[K redraws
        # are TTY furniture — in CI logs / pipes each tick landed as
        # a fresh ANSI-littered line. Non-TTY keeps the start/finish
        # lines (plain, no ANSI) and skips per-tick redraws.
        self._tty = getattr(sys.stderr, "isatty", lambda: False)()

    def _format_time(self, seconds: float) -> str:
        """Format seconds as Xm Ys or Xs."""
        if seconds < 60:
            return f"{int(seconds)}s"
        mins = int(seconds // 60)
        secs = int(seconds % 60)
        return f"{mins}m {secs}s"

    def _calculate_eta(self) -> str:
        """Calculate estimated time remaining."""
        if not self.total or self.current == 0:
            return "calculating..."

        elapsed = time.monotonic() - self.start_time
        rate = elapsed / self.current
        remaining = (self.total - self.current) * rate
        # Clamp to >=0. When the caller-driven loop overruns the
        # initially-declared total (work expanded mid-run, total
        # was an underestimate), `current > total` makes
        # `remaining` negative, and `_format_time(-30)` emits
        # `-30s` which then renders as `ETA: -30s`. Operators
        # interpret that as a bug (or a clock skew). Showing
        # `0s` for an overrun is the honest reading: we already
        # passed the projected total.
        if remaining < 0:
            remaining = 0
        return self._format_time(remaining)

    def update(self, current: int | None = None, message: str = "") -> None:
        """Update progress display."""
        if self.disabled:
            return
        now = time.monotonic()

        if not self._tty:
            # Redraw-only surface; counters still advance below for
            # finish()'s final line, but no per-tick output lands in
            # non-TTY logs.
            if current is not None:
                self.current = current
            else:
                self.current += 1
            return

        # Update self.current ALWAYS — only the I/O is throttled. Otherwise
        # rapid `update(current=idx)` calls in a tight loop silently drop
        # values, leaving the displayed counter and ETA arithmetic stale.
        if current is not None:
            self.current = current
        else:
            self.current += 1

        # Only update display every 1 second.
        if now - self.last_update < 1.0:
            return

        self.last_update = now

        # Rotate spinner
        spinner = self.SPINNERS[self.spinner_idx % len(self.SPINNERS)]
        self.spinner_idx += 1

        # Build status line
        timestamp = datetime.now().strftime("%H:%M:%S")
        elapsed = self._format_time(now - self.start_time)

        if self.total:
            progress = f"{self.current}/{self.total}"
            eta = self._calculate_eta()
            status = f"[{timestamp}] {spinner} {self.operation} {progress} | Elapsed: {elapsed} | ETA: {eta}"
        else:
            status = f"[{timestamp}] {spinner} {self.operation} | Elapsed: {elapsed}"

        if message:
            status += f" | {_scrub(message)}"

        # Overwrite previous line. `\033[K` clears from the cursor
        # to end-of-line AFTER the carriage return — without it,
        # if the previous status line was longer than the current
        # one (e.g. earlier message was a long fid like
        # `vuln_12345_long_finding_id`, current is just `vuln_1`),
        # residual chars from the old line stay visible past the
        # end of the new one. Operators see a corrupted-looking
        # status: `vuln_1nding_id`. The clear-EOL escape removes
        # the leftover tail. No-op on terminals that don't support
        # ANSI (printed as a literal sequence at worst, which is
        # already what HackerProgress assumes for the spinner).
        sys.stderr.write(f"\r\033[K{status}")
        sys.stderr.flush()

    def finish(self, message: str = "Complete") -> None:
        """Finish progress and move to new line.

        Emits a final state line BEFORE the checkmark so the
        last counter value is visible even when the throttle
        (``now - last_update < 1.0`` in ``update()``) suppressed
        the previous emit. Pre-fix: a tight loop that called
        ``update(current=N)`` for the last increment and then
        ``finish()`` <1s later would skip the final ``N/N``
        render entirely and leave the operator looking at a
        stale earlier value before the checkmark — e.g.
        ``9/10 ✓ Complete``.
        """
        elapsed_seconds = time.monotonic() - self.start_time
        elapsed = self._format_time(elapsed_seconds)
        # Force-flush the final counter line unconditionally
        # (bypassing the 1s throttle in ``update``).
        clear = "\r\033[K" if self._tty else ""
        message = _scrub(message)
        if self.total:
            progress = f"{self.current}/{self.total}"
            sys.stderr.write(
                f"{clear}{self._CHECK} {message} {progress} ({elapsed})\n"
            )
        else:
            sys.stderr.write(
                f"{clear}{self._CHECK} {message} ({elapsed})\n"
            )
        sys.stderr.flush()

    def __enter__(self):
        """Context manager entry."""
        if not self.disabled:
            sys.stderr.write(f">>> {self.operation.upper()} SEQUENCE ACTIVE <<<\n")
            sys.stderr.flush()
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc_val: BaseException | None, exc_tb: TracebackType | None) -> Literal[False]:
        """Context manager exit."""
        if self.disabled:
            return False
        if exc_type is None:
            self.finish()
        else:
            # Include the exception's repr so the operator sees
            # WHICH exception aborted the operation. Pre-fix the
            # message was just "{operation} failed" — when a
            # 30-minute scan died you saw "Analyzing vulnerabilities
            # failed" with no clue whether it was a timeout, a 401,
            # or a KeyboardInterrupt. The traceback lands further
            # up in stderr but is easy to miss when the progress
            # output is the last visible thing.
            try:
                try:
                    exc_repr = repr(exc_val) if exc_val is not None else exc_type.__name__
                except Exception:
                    exc_repr = "<unrepresentable exception>"
                clear = "\r\033[K" if self._tty else ""
                # Exceptions aborting a scan routinely quote
                # target-derived bytes (paths, parse errors quoting
                # content, subprocess stderr) — scrub like every
                # other lane in this module.
                sys.stderr.write(
                    f"{clear}{self._CROSS} {self.operation} failed: "
                    f"{_scrub(exc_repr)}\n"
                )
                sys.stderr.flush()
            except BaseException:
                pass  # Diagnostics must not replace the active body error.
        return False


class HackerProgressBar:
    """Multi-stage progress display for SCA-shaped pipelines.

    Each stage gets a single self-rewriting line (cleared + reprinted
    on each tick) showing the active stage name, an optional progress
    bar, and a counter. When the stage completes, the line is
    rewritten one final time to the stage's summary form and a
    newline locks it in scrollback. The next ``stage()`` call begins
    a fresh self-rewriting line below.

    Finding-flash callouts (``flash()``) interleave: the active line
    is cleared, the flash line is printed and locked, then the
    active line is re-rendered below. The flash sticks in scrollback;
    the active line continues advancing.

    TTY-only by default (``disabled`` auto-set when stderr isn't a
    TTY). Non-TTY path emits one start-line and one done-line per
    stage with no redraws — friendly to pipes / CI logs / file
    redirects.

    Single-stage pipelines should use ``HackerProgress`` (above) —
    that's the simpler operations >15s case. ``HackerProgressBar``
    is for pipelines with N discrete phases the operator wants
    to see resolve one by one.

    Side-channel last-stage tracking
    -------------------------------
    On every ``stage()`` call the bar updates the thread-local
    ``_stage_local.name`` so out-of-band exception handlers can
    surface "which phase was running when this died" without
    threading the bar through every call site. The CLI's outer
    ``except`` reads it via :func:`last_stage_name` to print
    "raptor-sca: unrecoverable error during osv (...)" instead
    of the opaque pre-fix "unrecoverable error during run".

    The variable persists past ``done()`` / ``end()`` so the
    handler still has context if the failure occurred between
    stages (e.g. during an artefact write that isn't itself a
    stage).
    """

    _BLOCK_FULL = "▓" if _UNICODE_OK else "#"
    _BLOCK_EMPTY = "░" if _UNICODE_OK else "."
    _STAGE_GLYPH = "·"
    _DONE_GLYPH = "✓" if _UNICODE_OK else "[OK]"
    _FLASH_GLYPH = "↳" if _UNICODE_OK else "->"

    def __init__(self, *, target: str | None = None,
                 disabled: bool | None = None,
                 stream=None,
                 bar_width: int = 12) -> None:
        self._stream = stream if stream is not None else sys.stderr
        # Three modes:
        #   "redraw"  — TTY: rewriting stage lines + flashes + ANSI
        #   "oneline" — non-TTY: one finalised line per stage, no
        #               ANSI, no flashes (CI logs / pipes / file
        #               redirect)
        #   "silent"  — operator opted out via disabled=True
        if disabled is True:
            self._mode = "silent"
        elif disabled is False:
            self._mode = "redraw"
        else:
            is_tty = getattr(self._stream, "isatty",
                              lambda: False)()
            self._mode = "redraw" if is_tty else "oneline"
        # Back-compat: existing code paths read self._disabled to
        # mean "anything but the rich redraw form" — both ``silent``
        # and ``oneline`` skip ANSI / per-tick redraws / flashes.
        # The fine-grained ``self._mode`` discriminates between
        # them where it matters.
        self._disabled = self._mode != "redraw"
        self._target = str(target) if target is not None else None
        self._bar_width = bar_width
        # Per-stage state
        self._stage: str | None = None
        self._stage_total: int | None = None
        self._stage_done: int = 0
        self._stage_start: float = 0.0
        self._stage_detail: str = ""
        # Throttling — max ~10 Hz. -inf (not 0.0) so the first tick
        # always renders regardless of the monotonic clock's origin.
        self._last_redraw: float = float("-inf")
        # Set when an active line is currently drawn and must be
        # cleared before any new write to this stream.
        self._line_active: bool = False
        # Monotonic for the same reason as HackerProgress.start_time:
        # the footer elapsed is a delta and must survive NTP steps.
        self._t0 = time.monotonic()
        # Header is emitted at construction so callers don't have to
        # use ``with`` to get it — the SCA pipeline wires this in
        # without re-indenting its 460-line body. The context-
        # manager protocol still works for callers that want
        # exception-safe finalisation. Suppressed in silent mode
        # (operator opt-out) but emitted in oneline mode (CI logs
        # benefit from the target prelude).
        if self._mode != "silent" and self._target:
            # The target is caller-supplied (typically an operator
            # path, but the module contract is fields-escaped) —
            # scrub like every other field this bar writes.
            self._stream.write(f"sca > {_scrub(self._target, max_len=256)}\n")
            self._stream.flush()

    def __enter__(self):
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc_val: BaseException | None, exc_tb: TracebackType | None) -> Literal[False]:
        # Finalise any in-flight stage so the operator sees its
        # detail rather than the bar.
        if self._stage is not None:
            try:
                self._finalise_stage(detail="interrupted"
                                      if exc_type else self._stage_detail)
            except BaseException:
                if exc_type is None:
                    raise
        return False

    def stage(self, name: str, total: int | None = None) -> None:
        """Begin a new stage. Finalises any prior in-flight stage."""
        if self._stage is not None:
            self._finalise_stage(detail=self._stage_detail)
        name = _scrub(name, max_len=64)
        self._stage = name
        self._stage_total = total
        self._stage_done = 0
        self._stage_start = time.monotonic()
        self._stage_detail = ""
        self._last_redraw = float("-inf")
        # Update thread-local side-channel for out-of-band exception
        # handlers (see ``last_stage_name``).
        _stage_local.name = name
        self._render()

    def tick(self, done: int | None = None,
             detail: str = "") -> None:
        """Advance progress within the current stage. Throttled."""
        if self._stage is None:
            return
        if done is not None:
            self._stage_done = done
        else:
            self._stage_done += 1
        if detail:
            self._stage_detail = _scrub(detail)
        if self._disabled:
            return
        now = time.monotonic()
        if now - self._last_redraw < 0.1:
            return
        self._last_redraw = now
        self._render()

    def flash(self, severity: str, message: str) -> None:
        """Emit a callout above the active stage line."""
        if self._disabled:
            return
        # Clear the active line, write the flash, leave a newline,
        # then re-render the active stage line below.
        self._clear_active_line()
        sev = _scrub(severity.upper()[:5], max_len=8)
        self._stream.write(
            f"      {self._FLASH_GLYPH} {sev:5s} {_scrub(message)}\n"
        )
        self._stream.flush()
        self._render()

    def done(self, summary: str = "") -> None:
        """Finalise the current stage with a summary detail."""
        if self._stage is None:
            return
        self._finalise_stage(detail=summary or self._stage_detail)

    def end(self, summary: str = "") -> None:
        """End all progress; print final summary footer."""
        if self._stage is not None:
            self._finalise_stage(detail=self._stage_detail)
        if self._mode == "silent":
            return
        elapsed = time.monotonic() - self._t0
        mins = int(elapsed // 60)
        # Truncate, never round: rounding 119.7s produced "1m 60s".
        secs = int(elapsed - mins * 60)
        elapsed_str = (f"{mins}m {secs}s" if mins
                       else f"{elapsed:.1f}s")
        self._stream.write(
            f"  {self._DONE_GLYPH} done · {elapsed_str}"
            + (f" · {summary}" if summary else "")
            + "\n"
        )
        self._stream.flush()

    # ----- internals -----

    def _finalise_stage(self, *, detail: str) -> None:
        # done()/end() summaries arrive here unscrubbed; tick details
        # are already escaped (idempotent on escaped text).
        detail = _scrub(detail) if detail else detail
        if self._mode == "silent":
            self._stage = None
            return
        if self._mode == "oneline":
            # Non-TTY: emit a single line with the final detail.
            self._stream.write(
                f"  {self._STAGE_GLYPH} {self._stage:<12s} "
                f"{detail or '...'}\n"
            )
            self._stream.flush()
        else:
            self._clear_active_line()
            line = self._format_line(final=True, detail=detail)
            self._stream.write(line + "\n")
            self._stream.flush()
        self._stage = None

    def _render(self) -> None:
        if self._disabled or self._stage is None:
            return
        self._clear_active_line()
        self._stream.write(self._format_line(final=False))
        self._stream.flush()
        self._line_active = True

    def _format_line(self, *, final: bool,
                     detail: str | None = None) -> str:
        name = self._stage or ""
        if final:
            text = detail or "..."
            return f"  {self._STAGE_GLYPH} {name:<12s} {text}"
        if self._stage_total:
            ratio = max(0.0, min(1.0, self._stage_done / self._stage_total))
            filled = int(ratio * self._bar_width)
            bar = (self._BLOCK_FULL * filled
                   + self._BLOCK_EMPTY * (self._bar_width - filled))
            return (
                f"  {self._STAGE_GLYPH} {name:<12s} "
                f"[{bar}] {self._stage_done}/{self._stage_total} "
                f"({ratio*100:.0f}%)"
                + (f" · {self._stage_detail}"
                    if self._stage_detail else "")
            )
        # Indeterminate stage — just dots + detail.
        return (
            f"  {self._STAGE_GLYPH} {name:<12s} ..."
            + (f" {self._stage_detail}" if self._stage_detail else "")
        )

    def _clear_active_line(self) -> None:
        if self._line_active:
            self._stream.write("\r\033[K")
            self._line_active = False


# Example usage:
if __name__ == "__main__":
    # Test the progress counter
    with HackerProgress(total=10, operation="Analyzing vulnerabilities") as progress:
        for i in range(1, 11):
            time.sleep(2)  # Simulate work
            progress.update(current=i, message=f"vuln_{i}")

    print("\nProgress counter test complete!")
