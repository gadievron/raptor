"""Elapsed/ETA readouts are monotonic deltas, immune to wall-clock steps.

A wall-clock (``time.time``) anchor made every duration in the progress
surfaces jump or go negative when NTP stepped the host clock mid-run:
``finish()`` printed a negative elapsed, the redraw throttle froze the
display. Durations must be computed from ``time.monotonic`` deltas;
``time.time`` may only feed genuinely wall-clock output (none of these
surfaces persist one — the rendered timestamp uses ``datetime.now()``).
"""

import io
import time

from core import progress


def _elapsed_field(line: str) -> str:
    """Extract the ``(...)`` elapsed field from a finish() line."""
    return line.rsplit("(", 1)[1].split(")")[0]


def test_finish_elapsed_survives_wall_clock_step_back(
    monkeypatch, capsys,
) -> None:
    counter = progress.HackerProgress(total=5, operation="op")
    counter.current = 5
    # Simulate an NTP step: the wall clock lands at the epoch. A
    # wall-clock-anchored elapsed goes hugely negative; a monotonic
    # one is unaffected.
    monkeypatch.setattr(time, "time", lambda: 0.0)
    counter.finish("Complete")
    err = capsys.readouterr().err
    assert err, "finish() must emit its final line"
    elapsed = _elapsed_field(err.strip())
    assert not elapsed.startswith("-"), (
        f"elapsed went negative across a wall-clock step: {err!r}"
    )


def test_bar_footer_survives_wall_clock_step_back(monkeypatch) -> None:
    stream = io.StringIO()
    bar = progress.HackerProgressBar(disabled=False, stream=stream)
    monkeypatch.setattr(time, "time", lambda: 0.0)
    bar.end()
    footer = stream.getvalue()
    assert "done" in footer
    assert "-" not in footer, (
        f"footer elapsed went negative across a wall-clock step: {footer!r}"
    )


def test_first_tick_after_stage_always_renders() -> None:
    # The redraw throttle's sentinel must not depend on the monotonic
    # clock's origin: the first tick of a stage renders unconditionally.
    stream = io.StringIO()
    bar = progress.HackerProgressBar(disabled=False, stream=stream)
    bar.stage("scan", total=4)
    before = stream.getvalue()
    bar.tick(done=1)
    assert stream.getvalue() != before, "first tick was throttled away"
