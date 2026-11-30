"""Independent ASAN runtime prerequisites never certify sandbox outcomes."""
import os
import stat
import subprocess
import time
from types import SimpleNamespace

import pytest

from core.testing import asan
from core.testing.module_bindings import patch_module_attribute


@pytest.fixture(autouse=True)
def clear_probe_cache(monkeypatch):
    from functools import lru_cache
    borrowed = asan._runtime_unavailable_reason
    fresh = lru_cache(**borrowed.cache_parameters())(borrowed.__wrapped__)
    from core.testing.module_state import isolated_module_state

    with isolated_module_state(asan, {"_runtime_unavailable_reason": fresh}):
        try:
            yield
        finally:
            monkeypatch.undo()


_DEADLYSIGNAL_SPEW = 'AddressSanitizer:DEADLYSIGNAL\n' * 4


def _attempt(returncode=0, stdout='', stderr='',
             startup_loop=False, timed_out=False):
    return asan._ProbeAttempt(returncode=returncode, stdout=stdout,
                              stderr=stderr, startup_loop=startup_loop,
                              timed_out=timed_out)


@pytest.mark.parametrize('mode', [
    'healthy', 'hang', 'compile-hang', 'compile-failure',
    'startup-failure', 'no-main-marker',
    'startup-crash-loop', 'startup-crash-transient',
    'startup-crash-fast-death', 'startup-crash-timeout-then-ok',
    'startup-crash-budget-exhausted',
])
def test_clean_runtime_probe_checks_execution_and_is_cached(monkeypatch, mode):
    from core.config import RaptorConfig
    compiles = []
    execs = []
    monkeypatch.setattr(RaptorConfig, 'get_safe_env', lambda: {'PATH': '/usr/bin:/bin'})
    if mode == 'startup-crash-budget-exhausted':
        # Wall-clock budget cannot be burned hermetically — zero it so
        # the first collision retry already exhausts it.
        monkeypatch.setattr(asan, '_PROBE_RETRY_WALL_SECONDS', 0.0)

    def run(command, **kwargs):
        compiles.append(command)
        assert kwargs['cwd'] == '/'
        assert kwargs['env']['ASAN_OPTIONS'] == 'detect_leaks=0:symbolize=0:abort_on_error=0'
        assert command[:5] == ['/usr/bin/c++', '-fsanitize=address', '-x', 'c++', '-']
        assert kwargs['input'] == asan._CLEAN_SOURCE
        if mode == 'compile-hang':
            raise subprocess.TimeoutExpired(command, 15)
        return SimpleNamespace(returncode=1 if mode == 'compile-failure' else 0)

    def probe_exec(binary, env):
        execs.append(binary)
        assert env['ASAN_OPTIONS'] == 'detect_leaks=0:symbolize=0:abort_on_error=0'
        if mode == 'hang':
            return _attempt(returncode=None, timed_out=True)
        # Stochastic sanitizer startup collision: DEADLYSIGNAL spew
        # with no report body. The loop variant never recovers; the
        # transient variants recover after two crashes / one
        # banner-carrying hang; fast-death exits by signal instead of
        # being killed by the loop reader.
        if mode in ('startup-crash-loop', 'startup-crash-budget-exhausted') or (
                mode == 'startup-crash-transient' and len(execs) <= 2):
            return _attempt(returncode=None, stderr=_DEADLYSIGNAL_SPEW,
                            startup_loop=True)
        if mode == 'startup-crash-fast-death' and len(execs) <= 2:
            return _attempt(returncode=-11, stderr=_DEADLYSIGNAL_SPEW)
        if mode == 'startup-crash-timeout-then-ok' and len(execs) == 1:
            return _attempt(returncode=None, stderr=_DEADLYSIGNAL_SPEW,
                            timed_out=True)
        return _attempt(returncode=1 if mode == 'startup-failure' else 0,
                        stdout='' if mode == 'no-main-marker' else 'raptor-asan-main\n')

    patch_module_attribute(monkeypatch, asan, 'subprocess', 'run', run)
    monkeypatch.setattr(asan, '_probe_exec', probe_exec)
    reason = asan._runtime_unavailable_reason('/usr/bin/c++')
    assert (reason is None) == (mode in (
        'healthy', 'startup-crash-transient', 'startup-crash-fast-death',
        'startup-crash-timeout-then-ok'))
    assert asan._runtime_unavailable_reason('/usr/bin/c++') == reason
    assert len(compiles) == 1
    expected_execs = {
        'compile-failure': 0,
        'compile-hang': 0,
        # 8 collision-shaped attempts, then the honest skip
        'startup-crash-loop': 8,
        # the zeroed retry wall stops the retries after one attempt
        'startup-crash-budget-exhausted': 1,
        # 2 collisions + 1 clean completion
        'startup-crash-transient': 3,
        'startup-crash-fast-death': 3,
        # 1 banner-carrying timeout + 1 clean completion
        'startup-crash-timeout-then-ok': 2,
    }.get(mode, 1)
    assert len(execs) == expected_execs
    if mode == 'compile-hang':
        assert 'compilation timed out' in reason
    if mode == 'hang':
        assert 'timed out before successful completion' in reason
    if mode in ('startup-crash-loop', 'startup-crash-budget-exhausted'):
        assert 'failed in sanitizer startup on every attempt' in reason


def _fake_toolchain(tmp_path, runtime_payload: str) -> str:
    """A fake C++ compiler whose produced binary is ``runtime_payload``.

    Mirrors the real probe contract: the compiler consumes the source
    on stdin and writes an executable to the ``-o`` argument, so the
    REAL ``_runtime_unavailable_reason`` runs end to end against a
    controlled runtime presentation.
    """
    compiler = tmp_path / 'fake-c++'
    compiler.write_text(
        '#!/bin/sh\n'
        'out=\nprev=\n'
        'for a in "$@"; do\n'
        '  [ "$prev" = "-o" ] && out="$a"\n'
        '  prev="$a"\n'
        'done\n'
        'cat > /dev/null\n'
        "cat > \"$out\" <<'PAYLOAD'\n"
        + runtime_payload +
        'PAYLOAD\n'
        'chmod +x "$out"\n'
    )
    compiler.chmod(compiler.stat().st_mode | stat.S_IXUSR)
    return str(compiler)


_ETERNAL_LOOP_PAYLOAD = (
    '#!/bin/sh\n'
    'while :; do echo "AddressSanitizer:DEADLYSIGNAL" >&2; done\n'
)

_TRANSIENT_LOOP_PAYLOAD = (
    '#!/bin/sh\n'
    'echo x >> "$0.count"\n'
    'if [ "$(wc -l < "$0.count")" -le 2 ]; then\n'
    '  while :; do echo "AddressSanitizer:DEADLYSIGNAL" >&2; done\n'
    'fi\n'
    'echo raptor-asan-main\n'
)


@pytest.mark.skipif(os.name != 'posix', reason='POSIX sh probe runtimes')
def test_eternal_startup_loop_skips_honestly_within_the_tier_wall(tmp_path):
    """A runtime whose every exec presents the startup crash-loop must
    yield the honest skip FAST: each colliding attempt is killed by
    the sentinel reader in milliseconds, so the whole 8-attempt budget
    stays far below the 10s default tier wall. Pre-fix, every such
    attempt burned the full per-exec timeout and two attempts already
    breached the wall. The 4s ceiling discriminates (the retry wall
    alone would admit ~5-7s; observed cost is ~0.1s) while leaving
    headroom for a loaded runner."""
    compiler = _fake_toolchain(tmp_path, _ETERNAL_LOOP_PAYLOAD)
    started = time.monotonic()
    reason = asan._runtime_unavailable_reason(compiler)
    elapsed = time.monotonic() - started
    assert reason == 'clean ASAN probe failed in sanitizer startup on every attempt'
    assert elapsed < 4.0, f'loop attempts were not killed early: {elapsed:.1f}s'


@pytest.mark.skipif(os.name != 'posix', reason='POSIX sh probe runtimes')
def test_transient_startup_loop_recovers_without_a_skip(tmp_path):
    """Two crash-loop execs followed by a clean completion is the real
    collision presentation — the retry must recover (no skip) and the
    colliding attempts must still be killed early."""
    compiler = _fake_toolchain(tmp_path, _TRANSIENT_LOOP_PAYLOAD)
    started = time.monotonic()
    reason = asan._runtime_unavailable_reason(compiler)
    elapsed = time.monotonic() - started
    assert reason is None
    assert elapsed < 4.0, f'loop attempts were not killed early: {elapsed:.1f}s'


def test_unusable_runtime_is_a_prerequisite_skip(monkeypatch):
    from packages.autonomous import exploit_validator
    import sys
    monkeypatch.setattr(exploit_validator, '_detect_cxx_compiler', lambda: sys.executable)
    monkeypatch.setattr(asan, '_runtime_unavailable_reason', lambda compiler: 'clean ASAN probe timed out')
    with pytest.raises(pytest.skip.Exception, match='ASAN runtime prerequisite:.*timed out'):
        asan.require_asan_runtime()


@pytest.mark.parametrize('reason,has_hint', [
    ('clean ASAN probe timed out before successful completion', True),
    ('clean ASAN probe did not complete normally (exit -9)', True),
    ('clean ASAN probe compilation timed out', False),
    ('clean ASAN probe did not compile (exit 1)', False),
], ids=['startup-timeout', 'startup-exit', 'compile-timeout', 'compile-error'])
def test_macos_runtime_skip_explains_selected_toolchain(monkeypatch, reason, has_hint):
    import sys
    from packages.autonomous import exploit_validator
    monkeypatch.setattr(exploit_validator, '_detect_cxx_compiler', lambda: sys.executable)
    monkeypatch.setattr(asan, '_runtime_unavailable_reason', lambda compiler: reason)
    monkeypatch.setattr(sys, 'platform', 'darwin')
    with pytest.raises(pytest.skip.Exception) as skipped:
        asan.require_asan_runtime()
    message = str(skipped.value)
    assert 'compiler:' in message
    assert ('xcode-select -p' in message) == has_hint
    assert ('DEVELOPER_DIR' in message) == has_hint
