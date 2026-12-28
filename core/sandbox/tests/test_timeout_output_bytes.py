"""Timeout snapshots preserve raw bytes; successful text results remain text."""
from contextlib import contextmanager
import subprocess
import sys

import pytest

from core.sandbox import context
from core.sandbox.tests.capability import requires_landlock, requires_mount, requires_userns
from core.testing.module_views import module_function_view


pytestmark = [pytest.mark.slow, pytest.mark.linux_native, requires_landlock,
              pytest.mark.skipif(sys.platform != 'linux', reason='Linux native timeout snapshots')]
RAW_OUT = b'\xff\r\n'
RAW_ERR = b'\xfe\r\n'
COMMAND = ['/bin/sh', '-c', 'printf "\\377\\r\\n"; printf "\\376\\r\\n" >&2; exec /bin/sleep 30']


@pytest.fixture
def execution(tmp_path, request):
    backend = request.cls.lane
    target, output = tmp_path / 'target', tmp_path / 'output'
    target.mkdir()
    output.mkdir()
    if backend == 'namespace':
        owner = context.sandbox(profile='strict', target=str(target), output=str(output))
    else:
        from core.sandbox.ptrace_probe import check_ptrace_available
        from core.sandbox.seccomp import check_seccomp_available
        if not (check_ptrace_available() and check_seccomp_available()):
            pytest.skip('requires actual ptrace and seccomp audit support')
        # Route isolation only; actual backend policy, audit gate and kernel calls run.
        private = module_function_view(context, bindings={
            'sandbox': context.sandbox.__wrapped__,
            'check_net_available': lambda: False,
            'check_mount_available': lambda: False,
        })
        owner = contextmanager(private.sandbox)(
            profile='full', target=str(target), output=str(output),
            block_network=False, audit=True, audit_required=True)
    with owner as run:
        yield run, backend


def _without_sandbox_diagnostics(stream):
    """Drop host-dependent sandbox diagnostics from a captured stderr.

    On hosts with locked child mounts (container runtimes), mount_ns's
    pre-exec child emits its `sandbox: mount_ns: non-recursive /etc bind
    refused ...` fallback warning onto the target's stderr pipe, so the
    raw-byte pin below failed on exactly those hosts. Strip ONLY
    complete leading `sandbox: ` lines — the target's own payload here
    starts with a non-ASCII byte, so a forged partial line cannot be
    confused for a diagnostic."""
    while stream is not None and stream.startswith(b'sandbox: '):
        _, _, stream = stream.partition(b'\n')
    return stream


def assert_snapshot(execution, mode, text_options):
    run, backend = execution
    positive = run(['/bin/sh', '-c', 'printf ready'], capture_output=True,
                   timeout=15, **text_options)
    assert positive.returncode == 0
    assert positive.stdout == (b'ready' if text_options.get('text') is False else 'ready')
    assert positive.sandbox_info['mount_ns_active' if backend == 'namespace' else 'audit_engaged'] is True
    flags = {'capture_output': True} if mode == 'both' else {
        'stdout': subprocess.PIPE if mode == 'stdout' else subprocess.DEVNULL,
        'stderr': subprocess.PIPE if mode == 'stderr' else subprocess.DEVNULL,
    }
    command = COMMAND if mode != 'none' else ['/bin/sleep', '30']
    with pytest.raises(subprocess.TimeoutExpired) as caught:
        run(command, timeout=1, **text_options, **flags)
    assert caught.value.output == (RAW_OUT if mode in ('both', 'stdout') else None)
    assert caught.value.stdout == caught.value.output
    assert _without_sandbox_diagnostics(caught.value.stderr) == (
        RAW_ERR if mode in ('both', 'stderr') else None)


class _LaneContract:
    lane = ""

    def test_text_timeout_preserves_raw_captured_bytes(self, execution):
        assert_snapshot(execution, 'both', {'text': True})

    @pytest.mark.parametrize('mode,text_options', [
        ('both', {'text': False}),
        ('both', {'text': True, 'encoding': 'ascii', 'errors': 'strict'}),
        ('stdout', {'text': True}),
        ('stderr', {'text': True}),
        ('none', {'text': True}),
    ], ids=['bytes-control', 'strict-codec', 'stdout-only', 'stderr-only', 'uncaptured'])
    def test_timeout_snapshot_stream_and_codec_contract(self, execution, mode, text_options):
        assert_snapshot(execution, mode, text_options)

    def test_timeout_snapshot_clip_facts_are_out_of_band(self, execution):
        """The timeout exception carries the trusted (stdout, stderr)
        transport-clip flags, never a parsed in-band marker: complete
        snapshots read (False, False), and a capture that was clipped while
        draining must not present as complete."""
        from core.sandbox import _capture
        run, backend = execution
        with pytest.raises(subprocess.TimeoutExpired) as clean:
            run(COMMAND, timeout=1, capture_output=True)
        assert clean.value.output == RAW_OUT
        assert _capture.capture_truncated(clean.value) == (False, False)
        if backend == 'namespace':
            # The native parent clips at max_capture_bytes while draining
            # and records the loss on the exception itself. The audit
            # lane's only transport clip is its per-fd drain cap (covered
            # by test_landlock_audit_drain.py), impractical to reach here.
            with pytest.raises(subprocess.TimeoutExpired) as clipped:
                run(COMMAND, timeout=1, capture_output=True, max_capture_bytes=2)
            assert _capture.capture_truncated(clipped.value) == (True, True)
            assert clipped.value.output.startswith(RAW_OUT[:2])


@requires_mount
@requires_userns
class TestNamespaceLane(_LaneContract):
    lane = 'namespace'


@pytest.mark.credential_free_process
class TestLandlockAuditLane(_LaneContract):
    lane = 'audit'
