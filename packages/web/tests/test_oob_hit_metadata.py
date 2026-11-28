"""OOB hit metadata invariants that need no live listener socket.

Covers the expectation-tier timestamp contract (wall-clock
``received_at``, monotonic clock only for expiry) and the warn-once
discipline on the wildcard-callback advice.
"""

import threading
import time

from packages.web import oob as oob_mod
from packages.web.oob import OobContext, OobListener


class _StubHandler:
    """The handler-shaped record _record() reads: path, command,
    client_address, headers. No socket, no thread, nothing to kill."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.command = "GET"
        self.client_address = ("192.0.2.10", 55555)
        self.headers = {"User-Agent": "stub-agent"}


class _RecordingLogger:
    def __init__(self) -> None:
        self.warnings: list[tuple] = []

    def warning(self, *args: object, **kwargs: object) -> None:
        self.warnings.append(args)

    def info(self, *args: object, **kwargs: object) -> None:
        pass


def test_expectation_hit_received_at_is_wall_clock():
    """Token-tier hits store time.time(); the expectation tier stored
    time.monotonic() (seconds since an arbitrary origin — decades off
    epoch in reports). Both tiers must carry comparable wall-clock
    timestamps; monotonic stays confined to the expiry comparison."""
    listener = OobListener(bind_host="127.0.0.1", callback_host="127.0.0.1")
    expectation = listener.expect(
        OobContext(url="http://target.test/", param="X-Forwarded-Host"),
        path_marker="/reset",
        window_s=300.0,
    )

    listener._record(_StubHandler("/reset?token=abc"))

    assert len(expectation.hits) == 1
    received_at = expectation.hits[0].received_at
    # Wall clock: within a minute of now, and sanity-far past epoch
    # (a monotonic value is host uptime — nowhere near either bound).
    assert abs(received_at - time.time()) < 60
    assert received_at > 1_000_000_000


def test_expectation_expiry_still_uses_monotonic_deadline():
    listener = OobListener(bind_host="127.0.0.1", callback_host="127.0.0.1")
    expectation = listener.expect(
        OobContext(url="http://target.test/", param="Host"),
        path_marker="",
        window_s=300.0,
    )
    expectation.expires_at = time.monotonic() - 1  # already expired

    listener._record(_StubHandler("/anything"))

    assert expectation.hits == []


def test_wildcard_callback_warning_fires_once(monkeypatch):
    recorder = _RecordingLogger()
    monkeypatch.setattr(oob_mod, "logger", recorder)
    listener = OobListener(bind_host="0.0.0.0", port=0)  # noqa: S104 - wildcard bind is the scenario under test (no socket is opened)

    base_first = listener.callback_base
    base_second = listener.callback_base

    assert base_first == base_second
    assert len(recorder.warnings) == 1


def test_wildcard_callback_warning_fires_once_under_concurrency(monkeypatch):
    """The warn-once flag is test-and-set under the listener lock:
    concurrent mints evaluating callback_base must produce exactly one
    warning (the pre-fix unlocked check-then-set could duplicate it).
    Asserts the invariant, never a timing-dependent winner."""
    recorder = _RecordingLogger()
    monkeypatch.setattr(oob_mod, "logger", recorder)
    listener = OobListener(bind_host="0.0.0.0", port=0)  # noqa: S104 - wildcard bind is the scenario under test (no socket is opened)
    start = threading.Event()
    bases: list[str] = []

    def reader() -> None:
        start.wait()
        bases.append(listener.callback_base)

    pool = [threading.Thread(target=reader, daemon=True) for _ in range(8)]
    for t in pool:
        t.start()
    start.set()
    for t in pool:
        t.join(timeout=30)

    assert all(not t.is_alive() for t in pool)
    assert len(bases) == 8
    assert len(set(bases)) == 1
    assert len(recorder.warnings) == 1
