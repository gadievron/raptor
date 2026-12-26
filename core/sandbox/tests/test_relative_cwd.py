"""Non-image relative working directories retain the caller's base after pivot."""
import os
from pathlib import Path
import sys

import pytest

from core.testing.standalone_cli import run_standalone_cli
from core.testing.module_views import module_function_view


def _missing_original_capability(name):
    # Evaluate the original mark only for a selected native item.
    from core.sandbox.tests import capability
    return getattr(capability, name).mark.args[0]


@pytest.mark.slow
@pytest.mark.linux_native
@pytest.mark.skipif("_missing_original_capability('requires_landlock')",
                    reason='requires Landlock: exercises confinement that the sandbox refuses (by design) on Landlock-less kernels')
@pytest.mark.skipif("_missing_original_capability('requires_mount')",
                    reason='requires mount namespace: exercises isolation that needs newuidmap/newgidmap (uidmap package) on non-root hosts')
@pytest.mark.skipif("_missing_original_capability('requires_userns')",
                    reason='requires unprivileged user namespaces: exercises the namespace backend, which the sandbox refuses (by design) on this host')
@pytest.mark.skipif(sys.platform != 'linux', reason='Linux native mount transition')
@pytest.mark.parametrize('kind', ['text', 'bytes', 'path'])
def test_relative_cwd_uses_owned_parent_directory(tmp_path, kind):
    target, output = tmp_path / 'target', tmp_path / 'output'
    target.mkdir()
    output.mkdir()
    driver = r'''
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
assert os.getcwd() == sys.argv[2]
from core.sandbox import sandbox
target = str(Path(sys.argv[2]) / 'target')
output = str(Path(sys.argv[2]) / 'output')
with sandbox(profile='strict', target=target, output=output) as run:
    positive = run(['/bin/sh', '-c', 'pwd'], cwd=target,
                   capture_output=True, text=True, timeout=15)
    assert positive.returncode == 0, positive.stderr
    assert positive.stdout.strip() == target
    assert positive.sandbox_info['mount_ns_active'] is True
    print('ABSOLUTE_NATIVE_OK', flush=True)
    relative = b'target' if sys.argv[3] == 'bytes' else Path('target') if sys.argv[3] == 'path' else 'target'
    actual = run(['/bin/sh', '-c', 'pwd'], cwd=relative,
                 capture_output=True, text=True, timeout=15)
    assert actual.returncode == 0, actual.stderr
    assert actual.stdout.strip() == target
    assert actual.sandbox_info['mount_ns_active'] is True
    print('RELATIVE_NATIVE_OK', flush=True)
'''
    root = Path(__file__).resolve().parents[3]
    result = run_standalone_cli(
        [sys.executable, '-I', '-c', driver, str(root), str(tmp_path), kind],
        env=dict(os.environ), cwd=tmp_path, capture_output=True, text=True, timeout=40,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.splitlines() == ['ABSOLUTE_NATIVE_OK', 'RELATIVE_NATIVE_OK']


@pytest.mark.parametrize('cwd', ['image-relative', b'image-relative', Path('image-relative')],
                         ids=['text', 'bytes', 'path'])
def test_image_relative_cwd_does_not_read_host_cwd_before_launch(tmp_path, cwd):
    from core.sandbox import _spawn

    class BeforeLaunch(BaseException):
        pass

    rootfs = tmp_path / "owned-image"
    rootfs.mkdir()
    calls = []

    def no_host_cwd():
        pytest.fail('image cwd must not resolve against host cwd')

    def stop_at_descriptor_validation(descriptor):
        calls.append(descriptor)
        raise BeforeLaunch()

    private = module_function_view(_spawn, bindings={
        'os': module_function_view(os, bindings={
            'getcwd': no_host_cwd, 'fstat': stop_at_descriptor_validation,
        }),
    })
    with pytest.raises(BeforeLaunch):
        assert private._prepare_native_cwd(cwd, rootfs=str(rootfs)) is cwd
        private._validate_native_pass_fds((0,))
    assert calls == [0]
