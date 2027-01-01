"""Direct backend capture-limit admission, stopped before setup or fork."""

import os

import pytest

from core.sandbox import _spawn
from core.testing.module_views import module_function_view

pytestmark = pytest.mark.fresh_process(whole_file=True)


class BeforeSetup(BaseException):
    pass


def _call(cap, tmp_path):
    def stop_before_setup(descriptor):
        raise BeforeSetup()

    target, output = tmp_path / "target", tmp_path / "output"
    target.mkdir(mode=0o700)
    output.mkdir(mode=0o700)
    private = module_function_view(_spawn, bindings={
        "run_sandboxed": _spawn.run_sandboxed.__wrapped__,
        "os": module_function_view(os, bindings={"fstat": stop_before_setup}),
    })
    # Private body globals own the fault seams; retain the real generic key
    # launch guard. This private alias cannot enroll the canonical native route.
    private.run_sandboxed = _spawn._guard_original_key_launch(private.run_sandboxed)
    private.run_sandboxed(
        ["/bin/true"], target=str(target), output=str(output), block_network=True,
        nproc_limit=64, limits={}, writable_paths=[str(output)],
        readable_paths=["/usr", "/lib", "/lib64", "/etc", str(target)],
        restrict_reads=True, landlock_required=True,
        allowed_tcp_ports=None, seccomp_profile=None, seccomp_block_udp=False,
        env={}, cwd=None, timeout=1, pass_fds=(0,), max_capture_bytes=cap,
    )


@pytest.mark.parametrize("cap,kind", [("invalid", ValueError), (float("nan"), ValueError),
                                      (float("inf"), OverflowError)])
def test_invalid_capture_limit_refuses_before_setup(cap, kind, tmp_path):
    with pytest.raises(kind):
        _call(cap, tmp_path)


@pytest.mark.parametrize("cap", [None, -1, 0, "4", 4])
def test_valid_capture_limit_reaches_descriptor_validation(cap, tmp_path):
    with pytest.raises(BeforeSetup):
        _call(cap, tmp_path)
