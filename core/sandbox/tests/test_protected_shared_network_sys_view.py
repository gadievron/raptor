"""Protected shared-network mount plans expose no host sysfs."""

import errno
import os

import pytest

from core.sandbox import mount_ns
from core.testing.module_bindings import patch_module_attribute
from core.testing.module_views import module_function_view


class _ReachedProc(Exception):
    """Stop the mechanical view before any later mount/setup component."""


def _view(tmp_path, *, fresh, protected, error=None, flags=0):
    root = tmp_path / 'owned-root'
    calls = []
    warnings = []

    def mount(source, target, filesystem, flags=0, data=None):
        calls.append((source, target, filesystem, flags, data))
        if target == str(root / 'sys') and error is not None:
            raise error
        if target == str(root / 'proc'):
            raise _ReachedProc()

    view = module_function_view(mount_ns, bindings={
        '_mount': mount,
        '_mount_minimal_dev': lambda root: None,
        '_fresh_sysfs_flags': lambda: flags,
        '_SYSTEM_RO_DIRS': (),
        'warn_post_fork': warnings.append,
    })

    def invoke():
        # Original function, own scratch directories, no real mount/pivot,
        # namespace, device, syscall filter, key owner or target execution.
        view.setup_mount_ns(None, None, root_path=str(root),
                            fresh_netns=fresh, protected_key_view=protected)

    return root, calls, warnings, invoke


def test_shared_network_protected_view_is_empty_readonly_private_sys(tmp_path):
    root, calls, warnings, invoke = _view(tmp_path, fresh=False, protected=True)
    with pytest.raises(_ReachedProc):
        invoke()
    sys_calls = [call for call in calls if call[1] == str(root / 'sys')]
    assert sys_calls == [('tmpfs', str(root / 'sys'), 'tmpfs',
                          mount_ns.MS_RDONLY | mount_ns.MS_NOSUID
                          | mount_ns.MS_NODEV | mount_ns.MS_NOEXEC,
                          'mode=555,size=4096,nr_inodes=1')]
    assert not any(call[0] == '/sys' for call in calls)
    assert warnings == []


@pytest.mark.parametrize('error_type', [OSError, KeyboardInterrupt, SystemExit])
def test_private_sys_mount_failure_never_falls_back_to_host(tmp_path, error_type):
    error = error_type('owned private mount failure')
    root, calls, _, invoke = _view(tmp_path, fresh=False, protected=True, error=error)
    with pytest.raises(error_type) as caught:
        invoke()
    assert caught.value is error
    assert [call[0] for call in calls if call[1] == str(root / 'sys')] == ['tmpfs']
    assert not any(call[0] in ('/sys', '/proc') for call in calls)


@pytest.mark.parametrize('flags', [0, mount_ns.MS_RDONLY | mount_ns.MS_NOSUID])
@pytest.mark.parametrize('protected', [False, True])
def test_fresh_network_keeps_genuine_sysfs_plan(tmp_path, protected, flags):
    root, calls, _, invoke = _view(tmp_path, fresh=True, protected=protected, flags=flags)
    with pytest.raises(_ReachedProc):
        invoke()
    assert [call for call in calls if call[1] == str(root / 'sys')] == [
        ('sysfs', str(root / 'sys'), 'sysfs', flags, None)]


@pytest.mark.parametrize('host, expected', [
    pytest.param(0, 0, id='host-writable'),
    pytest.param(os.ST_RDONLY | os.ST_NOSUID,
                 mount_ns.MS_RDONLY | mount_ns.MS_NOSUID
                 | mount_ns.MS_NODEV | mount_ns.MS_NOEXEC, id='container-read-only'),
])
def test_fresh_sysfs_is_read_only_where_the_visible_one_is(monkeypatch, host, expected):
    """An unprivileged container shows /sys read-only; the kernel then refuses
    a writable new one, and every launch beside a config with it."""
    from types import SimpleNamespace

    patch_module_attribute(monkeypatch, mount_ns, 'os', 'statvfs',
                           lambda path: SimpleNamespace(f_flag=host))
    assert mount_ns._fresh_sysfs_flags() == expected


def test_fresh_network_protected_mount_failure_still_refuses(tmp_path):
    root, calls, _, invoke = _view(tmp_path, fresh=True, protected=True,
                                  error=OSError(errno.EPERM, 'actual sysfs fault'))
    with pytest.raises(OSError, match='key protection requires fresh sysfs') as caught:
        invoke()
    assert caught.value.errno == errno.EACCES
    assert [call[0] for call in calls if call[1] == str(root / 'sys')] == ['sysfs']
    assert not any(call[0] in ('/sys', '/proc', 'tmpfs')
                   for call in calls if call[1] == str(root / 'sys'))


def test_unprotected_shared_network_preserves_original_host_view(tmp_path):
    root, calls, _, invoke = _view(tmp_path, fresh=False, protected=False)
    with pytest.raises(_ReachedProc):
        invoke()
    assert [call for call in calls if call[1] == str(root / 'sys')] == [
        ('/sys', str(root / 'sys'), None, mount_ns.MS_BIND | mount_ns.MS_REC, None)]


def test_unprotected_fresh_sysfs_failure_preserves_legacy_fallback(tmp_path):
    root = tmp_path / 'owned-root'
    calls = []
    warnings = []

    def mount(source, target, filesystem, flags=0, data=None):
        calls.append((source, target, filesystem, flags, data))
        if source == 'sysfs':
            raise OSError(errno.EPERM, 'ordinary sysfs unavailable')
        if source == '/proc':
            raise _ReachedProc()

    view = module_function_view(mount_ns, bindings={
        '_mount': mount, '_mount_minimal_dev': lambda root: None,
        '_SYSTEM_RO_DIRS': (), 'warn_post_fork': warnings.append,
    })
    with pytest.raises(_ReachedProc):
        view.setup_mount_ns(None, None, root_path=str(root), fresh_netns=True)
    assert [call[0] for call in calls if call[1] == str(root / 'sys')] == ['sysfs', '/sys']
    assert warnings
