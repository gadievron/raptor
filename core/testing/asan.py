"""Runtime prerequisites for tests of owned AddressSanitizer fixtures.

A successful link does not prove that the installed ASAN runtime can start.
The clean probe runs outside RAPTOR's sandbox, so sandbox regressions cannot
be mistaken for missing prerequisites. Compile-only tests do not use this gate.
"""
from __future__ import annotations

from functools import lru_cache
import os
from pathlib import Path
import select
import shutil
import subprocess
import tempfile
import time
from typing import NamedTuple

_CLEAN_SOURCE = '''#include <stdlib.h>
#include <stdio.h>
int main(void) {
    volatile char *p = (volatile char *)malloc(64);
    if (!p) return 2;
    p[0] = 1;
    free((void *)p);
    puts("raptor-asan-main");
    return 0;
}
'''

# ASan's SEGV handler prints exactly this line before composing its
# report; a startup shadow-mapping collision re-enters the handler, so
# the line repeats with no report body ever following (same sentinel
# and discrimination doctrine as the witness exec supervisor in
# packages/llm_analysis/exploit_verify.py).
_PROBE_SENTINEL = b"AddressSanitizer:DEADLYSIGNAL\n"
# 4 consecutive sentinel-only lines declare a startup crash-loop: a
# genuine crash prints the sentinel once and immediately deviates into
# the report body, so 2 would already discriminate — 4 adds slack for
# a runtime that legitimately re-enters once; higher only delays the
# kill, it cannot improve accuracy because no report shape repeats the
# bare sentinel.
_PROBE_LOOP_LINES = 4
# Per-exec wall for one clean-probe attempt. The no-op probe binary
# completes in well under 100ms even on loaded CI, so 2s is >20x
# headroom against a false timeout skip. Larger values buy no accuracy
# — the collision presentations are discriminated by stderr content
# (sentinel lines, killed in milliseconds by the loop reader below),
# never by duration — and every extra second is paid in full, per
# attempt, on a genuinely hung runtime before the honest skip.
_PROBE_EXEC_TIMEOUT_SECONDS = 2.0
# Total wall across collision retries. require_asan_runtime() runs in
# the TEST BODY of the gated witness tests, so probe wall counts
# against the default per-test tier budget (10s): without this cap
# the pathological tail (attempts that dribble sentinel lines slowly
# enough to dodge the loop kill and burn the full per-exec timeout)
# costs up to 8 x 2s = 16s and turns a skip-or-retry decision into a
# tier-red. Smaller values would start refusing retries that recover
# (a killed colliding attempt costs only milliseconds, so 5s admits
# the full 8-attempt budget in every observed presentation); larger
# values put the probe back over the tier wall.
_PROBE_RETRY_WALL_SECONDS = 5.0
# 8 attempts bound the residual false-skip probability near 1e-4 at
# the worst measured ~28% per-exec collision rate; more attempts only
# delay the honest skip on a deterministically broken runtime.
_PROBE_MAX_ATTEMPTS = 8
# Held-stderr analysis cap: the loop verdict is decided within the
# first few lines, and a deviating (non-loop) run only needs enough
# bytes for the operator-facing exit check — 64KiB keeps a
# garbage-spewing binary from ballooning memory while never clipping
# any legitimate probe output (the clean probe emits a few bytes).
_PROBE_STDERR_CAP = 65536


class _ProbeAttempt(NamedTuple):
    """One exec of the clean probe binary.

    ``returncode`` is None when the probe was killed by this module
    (startup crash-loop detected, or per-exec timeout); ``startup_loop``
    and ``timed_out`` say which.
    """

    returncode: int | None
    stdout: str
    stderr: str
    startup_loop: bool
    timed_out: bool


def _sentinel_split(buf: bytes) -> tuple[int, bool]:
    """(complete sentinel lines at the head, remainder still loop-shaped)."""
    count = 0
    i = 0
    while buf.startswith(_PROBE_SENTINEL, i):
        i += len(_PROBE_SENTINEL)
        count += 1
    return count, _PROBE_SENTINEL.startswith(buf[i:])


def _probe_exec(binary: str, env: dict[str, str]) -> _ProbeAttempt:
    """Run the clean probe once, killing a startup crash-loop early.

    The stochastic shadow-mapping collision's loop presentation never
    exits on its own — left to a plain ``subprocess.run`` it burns the
    full exec timeout per attempt. Reading stderr incrementally and
    killing on ``_PROBE_LOOP_LINES`` consecutive bare sentinel lines
    bounds a colliding attempt at milliseconds instead, so the retry
    budget stays far below the tier's per-test wall. Output beyond the
    sentinel watch is only buffered for the caller's exit checks —
    nothing is relayed."""
    proc = subprocess.Popen(
        [binary], env=env, cwd=os.sep, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert proc.stderr is not None and proc.stdout is not None
    stderr_fd = proc.stderr.fileno()
    os.set_blocking(stderr_fd, False)
    deadline = time.monotonic() + _PROBE_EXEC_TIMEOUT_SECONDS
    err = b""
    watching = True
    startup_loop = timed_out = False
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            timed_out = True
            break
        ready, _, _ = select.select([stderr_fd], [], [], left)
        if not ready:
            timed_out = True
            break
        try:
            chunk = os.read(stderr_fd, 65536)
        except BlockingIOError:  # spurious wakeup
            continue
        if not chunk:  # stderr EOF: the probe finished writing
            break
        if len(err) < _PROBE_STDERR_CAP:
            err += chunk
        if watching:
            count, loop_shaped = _sentinel_split(err)
            if count >= _PROBE_LOOP_LINES:
                startup_loop = True
                break
            if not loop_shaped:
                watching = False
    if startup_loop or timed_out:
        proc.kill()
    # The process is finished or killed: both pipes drain to EOF
    # without blocking beyond the exit of an already-signalled child.
    out_b, err_tail = proc.communicate()
    if err_tail and len(err) < _PROBE_STDERR_CAP:
        err += err_tail
    returncode: int | None = None if (startup_loop or timed_out) \
        else proc.returncode
    return _ProbeAttempt(
        returncode=returncode,
        stdout=(out_b or b"").decode("utf-8", "replace"),
        stderr=err.decode("utf-8", "replace"),
        startup_loop=startup_loop,
        timed_out=timed_out,
    )


@lru_cache(maxsize=16)
def _runtime_unavailable_reason(compiler: str) -> str | None:
    from core.config import RaptorConfig

    with tempfile.TemporaryDirectory(prefix="raptor-test-asan-") as raw:
        root = Path(raw)
        binary = root / "clean"
        env = RaptorConfig.get_safe_env()
        env["TMPDIR"] = str(root)
        env["ASAN_OPTIONS"] = "detect_leaks=0:symbolize=0:abort_on_error=0"
        try:
            built = subprocess.run(
                [compiler, "-fsanitize=address", "-x", "c++", "-", "-o", str(binary)],
                input=_CLEAN_SOURCE, timeout=15, env=env, cwd=os.sep,
                capture_output=True, text=True,
            )
        except subprocess.TimeoutExpired:
            return "clean ASAN probe compilation timed out"
        except OSError as exc:
            return f"clean ASAN probe unavailable ({type(exc).__name__})"
        if built.returncode:
            return f"clean ASAN probe did not compile (exit {built.returncode})"
        # Some installed runtimes fail BEFORE main with per-exec
        # probability (ASLR placing a mapping inside the sanitizer
        # shadow region): repeated "AddressSanitizer:DEADLYSIGNAL"
        # lines with no report body, either looping until killed or
        # dying fast by signal. That is a property of the individual
        # exec, not of the installation — retry exactly that shape so
        # a stochastic collision cannot masquerade as a missing
        # runtime and silently skip the sanitizer test family. The
        # loop presentation is killed by _probe_exec's sentinel reader
        # in milliseconds, so the full retry budget normally costs
        # well under a second; _PROBE_RETRY_WALL_SECONDS bounds the
        # pathological tail so the probe can never spend the gated
        # test's tier budget (see the constants above for both
        # directions of each limit).
        retry_started = time.monotonic()
        for _ in range(_PROBE_MAX_ATTEMPTS):
            try:
                ran = _probe_exec(str(binary), env)
            except OSError as exc:
                return f"clean ASAN probe unavailable ({type(exc).__name__})"
            sentinel_seen = "AddressSanitizer:DEADLYSIGNAL" in ran.stderr
            if ran.startup_loop or (ran.timed_out and sentinel_seen) or (
                    ran.returncode and sentinel_seen):
                # Startup collision (loop, sentinel-carrying hang, or
                # fast signal death): exec-local, retry inside the wall.
                if (time.monotonic() - retry_started
                        >= _PROBE_RETRY_WALL_SECONDS):
                    return ("clean ASAN probe failed in sanitizer startup "
                            "on every attempt")
                continue
            if ran.timed_out:
                return "clean ASAN probe timed out before successful completion"
            break
        else:
            return "clean ASAN probe failed in sanitizer startup on every attempt"
        if ran.returncode or ran.stdout.strip() != "raptor-asan-main":
            return f"clean ASAN probe did not complete normally (exit {ran.returncode})"
    return None


def require_asan_runtime() -> None:
    """Skip only if this compiler's independent clean runtime probe fails."""
    import pytest
    from packages.autonomous.exploit_validator import _detect_cxx_compiler

    try:
        compiler = shutil.which(_detect_cxx_compiler())
    except RuntimeError:
        compiler = None
    if compiler is None:
        pytest.skip("ASAN runtime prerequisite: no C++ compiler")
    reason = _runtime_unavailable_reason(compiler)
    if reason is not None:
        from core.build.toolchain import macos_sanitizer_timeout_hint

        message = f"ASAN runtime prerequisite: {reason} (compiler: {compiler})"
        if reason.startswith(("clean ASAN probe timed out", "clean ASAN probe did not complete normally")):
            hint = macos_sanitizer_timeout_hint(["address"])
            if hint:
                message += ". " + hint
        pytest.skip(message)
