"""Raw wait-status side channel: injection can only refuse, never forge.

The pid-ns init (``_pid1_split_for_waiter``) reports the target's raw
kernel wait status to the setup child over a pipe whose write end sits
in the init's fd table for the target's whole life — same-uid reachable
via ``/proc/1/fd/N`` (procfs fd re-open is gated by PTRACE_MODE_READ,
not the Yama attach scope). The pre-fix reader ``int()``-ed the drained
stream, so a target that wrote ``b"1"`` into the pipe and then raised
SIGHUP on itself (genuine status 1) made the reader parse ``b"11"`` —
a forged kernel-grade SIGSEGV; garbage injection silently degraded real
crash evidence; and a pre-filled pipe wedged the init in a blocking
write.

Contract under test: the status travels as exactly one canonical frame
(``W<digits>\n``) written non-blocking only after the target was
reaped, and the reader refuses any stream that is not exactly one
frame. Injection can only produce refusal (fallback to the forgeable
128+sig mirror), never a forged status, and can never block the init.
"""

import errno
import os
import signal
import sys
from pathlib import Path

import pytest

from core.sandbox._spawn import (
    _WSTAT_FRAME_MAX_BYTES,
    _decode_wstat_frame,
    _encode_wstat_frame,
    _read_wstat_frame,
    _write_wstat_frame,
)


class TestFrameCodec:
    @pytest.mark.parametrize("status", [0, 1, 11, 139, 128 + 9, 2 ** 32 - 1])
    def test_round_trip(self, status: int) -> None:
        frame = _encode_wstat_frame(status)
        assert len(frame) <= _WSTAT_FRAME_MAX_BYTES
        assert _decode_wstat_frame(frame) == status

    def test_signalled_status_keeps_waitstatus_semantics(self) -> None:
        # Status 11 == killed by SIGSEGV in wait-status encoding; the
        # consumer applies WIFSIGNALED/WTERMSIG to the decoded value.
        decoded = _decode_wstat_frame(_encode_wstat_frame(11))
        assert decoded is not None
        assert os.WIFSIGNALED(decoded)
        assert os.WTERMSIG(decoded) == signal.SIGSEGV

    @pytest.mark.parametrize("stream", [
        b"",
        b"W\n",                      # no digits
        b"11",                       # pre-fix bare-digits protocol
        b"W11",                      # missing terminator
        b"11\n",                     # missing frame byte
        b"W011\n",                   # non-canonical leading zero
        b"Wxx\n",                    # non-digits
        b"W1\xc2\xb9\n",             # non-ASCII digit lookalike
        b"W-1\n",                    # negative
        b"W4294967296\n",            # 2**32: outside the C domain
        b"1W1\n",                    # injected prefix byte
        b"W1\nW1\n",                 # two frames
        b"W1\n\n",                   # trailing bytes
        b"W" + b"9" * 11 + b"\n",    # over the frame bound
    ])
    def test_refuses_everything_but_one_canonical_frame(
            self, stream: bytes) -> None:
        assert _decode_wstat_frame(stream) is None


class TestInjectionRefusal:
    """Pipe-level re-runs of the pre-fix forgery scenarios."""

    def _pipe(self):
        r, w = os.pipe()
        return r, w

    def test_forged_prefix_digit_refuses_instead_of_minting_sigsegv(
            self) -> None:
        # Pre-fix: target writes b"1", then raises SIGHUP (genuine
        # status 1); the reader concatenated to b"11" and int()-ed it —
        # a forged kernel-grade SIGSEGV (WTERMSIG(11) == 11). Pin the
        # stake, then prove the framed channel refuses the same stream.
        assert int(b"1" + b"1") == 11 and os.WTERMSIG(11) == signal.SIGSEGV
        r, w = self._pipe()
        os.write(w, b"1")              # target-injected via /proc/1/fd
        _write_wstat_frame(w, 1)       # trusted init: genuine SIGHUP
        status, saw_bytes = _read_wstat_frame(r)
        assert status is None
        assert saw_bytes is True

    def test_forged_full_frame_refuses(self) -> None:
        # A target that learned the frame shape and injects a complete
        # fake frame still loses: the genuine frame appends after it.
        r, w = self._pipe()
        os.write(w, _encode_wstat_frame(11))   # forged SIGSEGV frame
        _write_wstat_frame(w, 0)               # genuine clean exit
        status, saw_bytes = _read_wstat_frame(r)
        assert status is None
        assert saw_bytes is True

    def test_garbage_injection_degrades_loudly_not_silently(self) -> None:
        # Pre-fix: one injected non-numeric byte made a later genuine
        # SIGSEGV parse as garbage with no tamper indication. The
        # reader now reports saw_bytes=True so the caller warns.
        r, w = self._pipe()
        os.write(w, b"x")
        _write_wstat_frame(w, 11)              # genuine SIGSEGV
        status, saw_bytes = _read_wstat_frame(r)
        assert status is None
        assert saw_bytes is True

    def test_clean_channel_delivers_the_status(self) -> None:
        r, w = self._pipe()
        _write_wstat_frame(w, 139)
        assert _read_wstat_frame(r) == (139, True)

    def test_absent_writer_reads_as_absence(self) -> None:
        r, w = self._pipe()
        os.close(w)
        assert _read_wstat_frame(r) == (None, False)

    def test_prefilled_pipe_cannot_wedge_the_init(self) -> None:
        # Pre-fix the init's blocking write on a target-filled pipe
        # never returned (run wedged until the outer timeout). The
        # frame write is non-blocking: it fails, the init exits, and
        # the reader refuses the attacker-authored stream.
        r, w = self._pipe()
        os.set_blocking(w, False)
        filler = b"0" * 65536
        while True:
            try:
                os.write(w, filler)
            except OSError as exc:
                assert exc.errno == errno.EAGAIN
                break
        _write_wstat_frame(w, 11)  # must return, not block
        status, saw_bytes = _read_wstat_frame(r)
        assert status is None
        assert saw_bytes is True


def _native_guards():
    from core.sandbox.tests.capability import (
        requires_landlock,
        requires_mount,
        requires_userns,
    )
    return [requires_landlock, requires_mount, requires_userns]


@pytest.mark.slow
@pytest.mark.linux_native
@pytest.mark.skipif(sys.platform != "linux",
                    reason="Linux pid-ns init side channel")
def test_native_target_cannot_forge_kernel_grade_signal_via_proc_1_fd(
        tmp_path):
    """End-to-end closure: a sandboxed target sprays bytes into every
    /proc/1/fd entry it can open, then dies of a genuine SIGHUP. The
    run must report SIGHUP — never the forged SIGSEGV the pre-fix
    concatenation produced, and never a wedge."""
    for guard in _native_guards():
        if guard.args and guard.args[0]:
            pytest.skip(guard.kwargs["reason"])
    from core.testing.standalone_cli import run_standalone_cli

    driver = r'''
import signal, sys
sys.path.insert(0, sys.argv[1])
from core.sandbox import sandbox
payload = (
    "for fd in /proc/1/fd/*; do printf 1 > \"$fd\" 2>/dev/null; done; "
    "kill -HUP $$"
)
with sandbox(profile="strict", target=sys.argv[2], output=sys.argv[3]) as run:
    result = run(["/bin/sh", "-c", payload],
                 capture_output=True, text=True, timeout=30)
assert result.returncode != -signal.SIGSEGV, "forged kernel-grade SIGSEGV"
assert result.returncode in (-signal.SIGHUP, 128 + signal.SIGHUP), (
    "expected the genuine SIGHUP death, got %r" % result.returncode)
print("WSTAT_FORGERY_CLOSED", flush=True)
'''
    root = Path(__file__).resolve().parents[3]
    target = tmp_path / "target"
    output = tmp_path / "output"
    target.mkdir()
    output.mkdir()
    result = run_standalone_cli(
        [sys.executable, "-I", "-c", driver,
         str(root), str(target), str(output)],
        env=dict(os.environ), cwd=tmp_path,
        capture_output=True, text=True, timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "WSTAT_FORGERY_CLOSED" in result.stdout
