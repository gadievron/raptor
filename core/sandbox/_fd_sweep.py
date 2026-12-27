"""Close ambient Linux descriptors without trusting a reduced NOFILE limit.

Resolve libc before fork. The child must not import modules or inspect paths
that its own Landlock policy deliberately hides. Existing descriptors remain
valid above both reduced rlimits and arbitrary numeric sweep ceilings.
"""
from __future__ import annotations

import ctypes
import errno
import os
import platform
import stat
import sys

_close_range = None
_fstatfs = None
_StatfsBuffer = ctypes.c_long * 32
if sys.platform == 'linux':
    _libc = ctypes.CDLL(None, use_errno=True)
    if platform.machine() in ('x86_64', 'aarch64') and ctypes.sizeof(ctypes.c_long) == 8:
        _fstatfs = getattr(_libc, 'fstatfs', None)
        if _fstatfs is not None:
            _fstatfs.argtypes = [ctypes.c_int, ctypes.c_void_p]
            _fstatfs.restype = ctypes.c_int
    _close_range = getattr(_libc, 'close_range', None)
    if _close_range is not None:
        _close_range.argtypes = [ctypes.c_uint, ctypes.c_uint, ctypes.c_int]
        _close_range.restype = ctypes.c_int
    elif platform.machine() in ('x86_64', 'aarch64'):
        # Same syscall number on the two architectures supported by _spawn;
        # older libc need not export a wrapper for a newer running kernel.
        _syscall = _libc.syscall
        _syscall.argtypes = [ctypes.c_long]
        _syscall.restype = ctypes.c_long

        def _close_range(first, last, flags):
            return _syscall(436, ctypes.c_uint(first), ctypes.c_uint(last),
                            ctypes.c_uint(flags))


_LOCAL_DATA_FILESYSTEMS = frozenset({
    0xEF53,       # ext2/3/4
    0x58465342,   # XFS
    0x9123683E,   # Btrfs
    0x794C7630,   # overlayfs
    0x01021994,   # tmpfs (including ordinary memfd data)
    0xF2F52010,   # F2FS
    0xE0F5E1E2,   # EROFS
    0x73717368,   # Squashfs
    0x2FC12FC1,   # ZFS
})


def require_plain_data_descriptor(descriptor) -> None:
    """Reject host-namespace and privileged handles during key protection.

    Linux x86_64/aarch64 native statfs begins with a native long f_type;
    the oversized native-long buffer covers the supported libc structures.
    Unknown ABIs/filesystems refuse. This is a deny-only capability check,
    not source ownership or authorization inferred from a filesystem name.
    Resolve libc in the parent; no imports, path discovery or locks here.
    """
    info = os.fstat(descriptor)
    if stat.S_ISFIFO(info.st_mode):
        return
    if stat.S_ISCHR(info.st_mode):
        if os.major(info.st_rdev) == 1 and os.minor(info.st_rdev) == 3:
            return  # Linux /dev/null, never an arbitrary device or terminal.
        raise OSError(errno.EACCES, 'device capability is not admitted under key protection')
    if not stat.S_ISREG(info.st_mode):
        raise OSError(errno.EACCES, 'descriptor capability is not admitted under key protection')
    require_local_data_filesystem(descriptor)


def require_local_data_filesystem(descriptor) -> None:
    """Deny pseudo-filesystem bind aliases as well as forwarded files."""
    if _fstatfs is None:
        raise OSError(errno.ENOTSUP, 'descriptor filesystem admission is unsupported')
    buffer = _StatfsBuffer()
    if _fstatfs(descriptor, buffer) != 0:
        raise OSError(ctypes.get_errno(), 'descriptor filesystem could not be verified')
    if buffer[0] & 0xFFFFFFFF not in _LOCAL_DATA_FILESYSTEMS:
        # procfs memory files and debug/control pseudo-files can expose more
        # authority than their ordinary S_IFREG metadata suggests.
        raise OSError(errno.EACCES, 'descriptor filesystem is not admitted under key protection')


def close_fds_except(keep) -> None:
    """Post-fork sweep; retain stdio and *keep*, or refuse to exec.

    close_range covers the entire descriptor table, independently of procfs
    access and rlimits. Enumeration is a safe compatibility fallback when
    the syscall is missing or externally blocked. If neither method works,
    fail closed instead of executing with an incomplete descriptor sweep.
    """
    keep = {fd for fd in keep if fd is not None and fd > 2}
    if _close_range is not None:
        first = 3
        for descriptor in sorted(keep):
            if first < descriptor and _close_range(first, descriptor - 1, 0) != 0:
                break
            first = descriptor + 1
        else:
            if _close_range(first, 0xffffffff, 0) == 0:
                return
    try:
        opened = [int(name) for name in os.listdir('/proc/self/fd')]
    except (OSError, ValueError) as exc:
        raise OSError(errno.EPERM,
                      'cannot close ambient descriptors: close_range and '
                      'procfs enumeration unavailable; refusing exec') from exc
    for descriptor in opened:
        if descriptor > 2 and descriptor not in keep:
            try:
                os.close(descriptor)
            except OSError as exc:
                if exc.errno != errno.EBADF:
                    raise
