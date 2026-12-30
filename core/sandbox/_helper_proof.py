"""Make the end of a launch's helper process provable.

A launch is retired when the kernel reports the first process of its PID
namespace dead: nothing in that namespace is left then. A helper outside the
namespace (the proxy relay) needs its own proof, and its exit alone would say
nothing about processes it had started. So the helper first gives up, for
good, the ability to create a process. Then it hands RAPTOR a pidfd of itself.
Once the kernel reports that pidfd dead, the helper and everything it could
have started are gone.

prepare() runs in the parent, prove() in the forked helper before it handles
any data, receive() in the parent. Every failure means "not proven", never
that the launch itself failed.
"""

import array
import ctypes
import errno
import os
import platform
import signal
import socket
import sys

from .seccomp import _MetadataBpfInstruction, _MetadataBpfProgram

_PR_SET_SECCOMP, _PR_SET_NO_NEW_PRIVS = 22, 38
_KILL_PROCESS, _ALLOW = 0x80000000, 0x7FFF0000
_EPERM = 0x00050000 | errno.EPERM
_X32_SYSCALL_BIT = 0x40000000
_TIMEOUT_S = 15.0
_PROVEN, _UNAVAILABLE = b"H1", b"U1"

# Every system call that creates a process or a thread, by native ABI.
# arch/x86/entry/syscalls/syscall_64.tbl; include/uapi/asm-generic/unistd.h.
_ABIS = {
    "x86_64": (0xC000003E, {"clone": 56, "fork": 57, "vfork": 58, "clone3": 435}),
    "aarch64": (0xC00000B7, {"clone": 220, "clone3": 435}),
}

# socket and io_uring_setup, whose ring could open a socket past the filter.
_SOCKET_CALLS = {"x86_64": (41, 425), "aarch64": (198, 425)}


class HelperProofUnavailable(OSError):
    """The end of this helper cannot be proven; the launch may still run."""


def _instructions(audit_arch, numbers):
    numbers = tuple(numbers)
    rules = [
        (0x20, 0, 0, 4),  # seccomp_data.arch
        (0x15, 1, 0, audit_arch),
        (0x06, 0, 0, _KILL_PROCESS),  # Another ABI has other numbers.
        (0x20, 0, 0, 0),  # seccomp_data.nr
        (0x45, 0, 1, _X32_SYSCALL_BIT),
        (0x06, 0, 0, _KILL_PROCESS),
    ]
    for index, number in enumerate(numbers):
        rules.append((0x15, len(numbers) - index, 0, number))
    rules += [(0x06, 0, 0, _ALLOW), (0x06, 0, 0, _EPERM)]
    return rules


class _Prepared:
    """Everything the forked helper needs, resolved before the fork."""

    def __init__(self, libc, sockets):
        machine = platform.machine()
        if (not sys.platform.startswith("linux") or libc is None
                or ctypes.sizeof(ctypes.c_void_p) != 8 or machine not in _ABIS
                or not hasattr(os, "pidfd_open")):
            raise HelperProofUnavailable("helper proof is not supported here")
        audit_arch, numbers = _ABIS[machine]
        rules = _instructions(audit_arch, (
            *numbers.values(), *(() if sockets else _SOCKET_CALLS[machine])))
        self.array = (_MetadataBpfInstruction * len(rules))(
            *(_MetadataBpfInstruction(*rule) for rule in rules))
        self.program = _MetadataBpfProgram(len(rules), self.array)
        self.prctl, self.syscall, self.exit = libc.prctl, libc.syscall, libc._exit
        self.clone = numbers["clone"]


def prepare(libc, *, sockets=True):
    """Without *sockets* the process can also reach no further service."""
    return _Prepared(libc, sockets)


def _give_up_process_creation(prepared):
    if prepared.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise HelperProofUnavailable("helper could not give up privileges")
    if prepared.prctl(_PR_SET_SECCOMP, 2, ctypes.byref(prepared.program), 0, 0) != 0:
        raise HelperProofUnavailable("helper could not give up process creation")
    # Ask the kernel instead of trusting the filter. The raw call runs no
    # fork handlers; an unexpected child leaves at once and is waited for.
    zero = ctypes.c_long(0)
    ctypes.set_errno(0)
    pid = prepared.syscall(ctypes.c_long(prepared.clone), ctypes.c_long(signal.SIGCHLD),
                           zero, zero, zero, zero)
    if pid == 0:
        prepared.exit(0)
    if pid > 0:
        os.waitpid(pid, 0)
    if pid != -1 or ctypes.get_errno() != errno.EPERM:
        raise HelperProofUnavailable("helper can still create processes")


def prove(sock, prepared):
    """In the helper: give up process creation, then send our own pidfd."""
    fd = None
    try:
        sock.settimeout(_TIMEOUT_S)
        try:
            _give_up_process_creation(prepared)
            fd = os.pidfd_open(os.getpid(), 0)
            sock.sendmsg([_PROVEN], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                      array.array("i", [fd]))])
        except Exception:  # noqa: BLE001 — the helper itself still works
            sock.send(_UNAVAILABLE)
    except OSError:
        pass  # The parent reads the closed channel as "not proven".
    finally:
        if fd is not None:
            os.close(fd)
        sock.close()


def receive(sock, owner, role, parent_pid):
    """In the parent: attach the helper's pidfd to the launch record.

    *parent_pid* is the process that forked the helper. Raises when nothing is
    proven; the descriptor then stays ours and is closed here.
    """
    received = []
    try:
        sock.settimeout(_TIMEOUT_S)
        rights = array.array("i")
        message, ancillary, flags, _address = sock.recvmsg(
            8, socket.CMSG_SPACE(rights.itemsize),
            getattr(socket, "MSG_CMSG_CLOEXEC", 0))
        for level, kind, data in ancillary:
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                values = array.array("i")
                values.frombytes(data[:len(data) - len(data) % values.itemsize])
                received.extend(values)
        if (message != _PROVEN or len(received) != 1
                or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)):
            raise HelperProofUnavailable(f"the {role} gave no proof handle")
        owner.attach_helper_fd(role, received[0], parent_pid)
        received.clear()  # The record owns it now.
    finally:
        try:
            for fd in received:
                os.close(fd)
        finally:
            sock.close()
