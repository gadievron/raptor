"""Seccomp-bpf syscall-level filter.

Layered on top of Landlock to close escape vectors Landlock doesn't cover:
non-allowlisted socket() families (AF_UNIX → docker.sock escape, AF_PACKET
raw packets, AF_VSOCK's per-VM transport reachable through an empty netns,
AF_ALG and friends' capability-free kernel attack surface),
ptrace (cross-process attacks on same-UID host processes when ptrace_scope=0),
keyctl/bpf/user_faultfd/perf_event_open (weird-corner syscalls historically
used in container escapes),
broadcast signal delivery (kill(-1)/rt_sigqueueinfo(-1) reach every
same-UID host process on Landlock-only floors without a pid namespace;
Landlock ABI v6 signal scoping is the primary fix on 6.12+ kernels,
this deny is the pre-v6 tier and belt-and-braces above it).

SYSCALL axis: blocklist not allowlist — RAPTOR runs arbitrary target
builds, so default-deny would require per-tool syscall profiles.
Blocklist has near-zero breakage risk because we only block things
gcc/make/python/etc. don't use.

SOCKET-FAMILY axis: allowlist, deny-by-default (the inverse). The
kernel's AF_* table is a moving population of module-autoloadable
attack surface, and a family denylist fails open one live member at a
time — AF_SMC and then AF_RXRPC each shipped kernel-internal INET
transports that rode past Landlock's TCP-only connect hook / the
caller-created-DGRAM-only UDP block until someone enumerated them.
socket(2) is denied unless the family is in the small allowlist the
sandboxed tool population actually uses (see
_SOCKET_FAMILY_ALLOWLIST_BASE), so an unknown or future family gets
EPERM without anyone having to enumerate it. Unlike the syscall axis,
this default-deny needs no per-tool profiles: the family population
in real use is tiny and stable.

SOCKET-TYPE axis: allowlist as well, for the same reason PLUS a
kernel remap the family axis cannot see: seccomp evaluates the
caller's registers, but net/socket.c's __sock_create rewrites
family==AF_INET + type==SOCK_PACKET into AF_PACKET afterwards, so
the allowlisted AF_INET spelling minted a live packet-capture socket
past the family rules. Only SOCK_STREAM / SOCK_DGRAM /
SOCK_SEQPACKET are creatable (_SOCKET_TYPE_ALLOWLIST); SOCK_RAW,
SOCK_PACKET, SOCK_RDM, SOCK_DCCP and every unassigned type value
get EPERM in every profile, flag-garnished spellings included.

Default action: ALLOW. Blocked syscalls return EPERM (not SIGSYS / kill)
so processes fail gracefully — connect() returns -1, caller can handle it,
and _check_blocked can suggest --sandbox debug / network-only if needed.
"""

import array
import ctypes
import ctypes.util
import errno
import logging
import os
import socket
import sys

from . import state
from core.security._journal_refusal import JournalProtectionRefused

logger = logging.getLogger(__name__)

# libseccomp action constants (from include/seccomp.h)
_SCMP_ACT_ALLOW = 0x7fff0000
# SCMP_ACT_NOTIFY: route the syscall to a userspace supervisor over
# the filter's notification fd (include/uapi/linux/seccomp.h
# SECCOMP_RET_USER_NOTIF, libseccomp >= 2.5). Used by the AF_UNIX
# connect-scoping path only.
_SCMP_ACT_NOTIFY = 0x7FC00000
_SCMP_ACT_KILL_PROCESS = 0x80000000

# Filter attribute numbers (from include/seccomp.h, enum scmp_filter_attr).
_SCMP_FLTATR_ACT_BADARCH = 2


def _SCMP_ACT_ERRNO(errno_val):
    return 0x00050000 | (errno_val & 0x0000ffff)


def _SCMP_ACT_TRACE(msg_num: int = 0):
    """Construct the SCMP_ACT_TRACE action value.

    When a syscall hits a TRACE-action rule, the kernel pauses the tracee
    and notifies the attached ptrace tracer with PTRACE_EVENT_SECCOMP
    (event code 7). The tracer reads the offending syscall via
    PTRACE_GETREGSET and decides what to do (in audit mode: log + resume).

    REQUIRES a tracer to be attached when the rule fires. If no tracer
    is attached, the kernel default action is to kill the process with
    SIGSYS. Used by `--audit` mode (orthogonal flag, composes with any
    enforcement profile that has a seccomp filter) where
    core/sandbox/tracer.py is the attached tracer; never use TRACE
    without ensuring a tracer is wired in for the target's lifetime.
    """
    return 0x7ff00000 | (msg_num & 0x0000ffff)


# Additional syscalls traced under audit mode (b3: filesystem path
# audit + connect-attempt audit). These are NOT in the blocklist —
# under enforcement they're allowed normally; under audit_mode they
# get the TRACE action so the tracer logs each call and the operator
# sees what files / connect targets the workload uses.
_AUDIT_EXTRA_TRACE_SYSCALLS = (
    "open", "openat", "openat2",  # b3: filesystem path coverage
    "connect",                    # b3: outbound network attempts
    # Filesystem-mutation families: destructive / namespace-changing
    # ops that need no open() and were previously invisible to the
    # audit JSONL — including exactly the metadata ops (chmod / chown
    # / xattr) the Landlock metadata gap leaves unrestricted at the
    # enforcement layer. Legacy non-at names (unlink, rename, link,
    # symlink, mkdir, mknod, chmod, chown, lchown) resolve to -1 on
    # at-only ABIs (aarch64); the install loop skips negative
    # resolutions so listing them is harmless there.
    "unlink", "unlinkat",
    "rename", "renameat", "renameat2",
    "link", "linkat",
    "symlink", "symlinkat",
    "mkdir", "mkdirat",
    "mknod", "mknodat",
    "truncate",
    "chmod", "fchmodat",
    "chown", "fchownat", "lchown",
    "setxattr", "lsetxattr",
    "removexattr", "lremovexattr",
)

# Additional syscalls traced under observe mode ON TOP OF the audit
# set. Stat-family covers "binary probed for X but didn't open" — a
# common shape for config-discovery in tools like Claude Code that
# enumerate candidate config locations. Pure read access, no write
# intent; never blocked at any layer (Landlock applies to opens not
# stats), so they're observe-only signal — no use under enforcement
# audit, where the question is "what got denied".
#
# `stat`/`lstat` are x86_64-only — aarch64 userspace uses newfstatat
# exclusively. libseccomp's seccomp_syscall_resolve_name returns -1
# for unsupported names on the current arch; the install loop skips
# negative resolutions so this is harmless.
class KeyMetadataProtectionRefused(JournalProtectionRefused):
    """Required metadata denial cannot be installed; never a degraded tier."""


# Whole-family denial: seccomp cannot safely compare userspace path strings.
# This also forbids metadata changes to ordinary child files, so a caller
# whose mount view already keeps credentials out of reach may release the mode
# family alone (_KEY_METADATA_MODE_CHANGES). Every denied spelling
# must resolve; an old resolver or an ABI lacking a spelling is unsupported,
# not evidence that the kernel lacks that entry point.
_KEY_METADATA_MUTATIONS = (
    "chmod", "fchmod", "fchmodat", "fchmodat2",
    "chown", "lchown", "fchown", "fchownat",
    "setxattr", "lsetxattr", "fsetxattr", "setxattrat",
    "removexattr", "lremovexattr", "fremovexattr", "removexattrat",
    "file_setattr",
)
# Compilers, linkers and build systems need these on their own outputs.
_KEY_METADATA_MODE_CHANGES = frozenset(("chmod", "fchmod", "fchmodat", "fchmodat2"))
_KEY_METADATA_NATIVE_ABIS = frozenset((0xC000003E, 0xC00000B7))  # x86-64, AArch64
_X32_SYSCALL_BIT = 0x40000000

# Linux v6.13 UAPI numbers on the supported native ABIs. Older libseccomp
# name tables may omit these calls even on a kernel that implements them.
# Keep the hard deny by number; never treat an unknown name as absence.
# arch/x86/entry/syscalls/syscall_64.tbl; include/uapi/asm-generic/unistd.h.
_KEY_METADATA_ABI_NUMBERS = {
    0xC000003E: {"setxattrat": 463, "removexattrat": 466, "file_setattr": 469},
    0xC00000B7: {"setxattrat": 463, "removexattrat": 466, "file_setattr": 469},
}

#: Calls that set the limits, priority or processors of any process of the same
#: user. Neither Landlock nor the rules for signals cover them, and a time limit
#: ends its process like a signal. For each: number on x86-64 and AArch64, and
#: the arguments that name the calling process itself. All others are refused.
_PROCESS_CONTROL = {
    "prlimit64": (302, 261, {0: 0}),
    "setpriority": (141, 140, {0: 0, 1: 0}),  # PRIO_PROCESS, 0
    "sched_setaffinity": (203, 122, {0: 0}),
    "sched_setscheduler": (144, 119, {0: 0}),
    "sched_setparam": (142, 118, {0: 0}),
    "sched_setattr": (314, 274, {0: 0}),
    "ioprio_set": (251, 30, {0: 1, 1: 0}),  # IOPRIO_WHO_PROCESS, 0
}


class _MetadataBpfInstruction(ctypes.Structure):
    _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte),
                ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint32)]


class _MetadataBpfProgram(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort),
                ("filter", ctypes.POINTER(_MetadataBpfInstruction))]


def _key_metadata_number_filter():
    """Parent-owned classic BPF: reject x32-tagged syscall numbers outright.

    x32 shares x86-64's audit architecture, so BADARCH alone is insufficient.
    Other compat architectures still require the main filter's BADARCH deny.
    Native numbers pass this extra layer, not the complete filter stack.
    """
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        raise KeyMetadataProtectionRefused("key metadata filter requires a supported 64-bit ABI")
    instructions = (_MetadataBpfInstruction * 4)(
        _MetadataBpfInstruction(0x20, 0, 0, 0),  # LD W ABS seccomp_data.nr
        _MetadataBpfInstruction(0x45, 0, 1, _X32_SYSCALL_BIT),  # JMP JSET K
        _MetadataBpfInstruction(0x06, 0, 0, _SCMP_ACT_KILL_PROCESS),  # RET K
        _MetadataBpfInstruction(0x06, 0, 0, _SCMP_ACT_ALLOW),
    )
    program = _MetadataBpfProgram(len(instructions), instructions)
    return instructions, program  # Keep both backing array and header alive.


def _install_key_metadata_number_filter(prepared, prctl):
    """Use the captured original libc call; a failed attachment is terminal."""
    address = ctypes.addressof(prepared[1])
    if prctl(22, 2, address, 0, 0) != 0:  # PR_SET_SECCOMP, SECCOMP_MODE_FILTER
        raise KeyMetadataProtectionRefused("required syscall-number exclusion failed")


def _key_metadata_rule_plan(resolve, native_arch, *, allow_mode_changes=False):
    """Mechanical parent resolution, not kernel/ABI enforcement evidence."""
    if type(native_arch) is not int or native_arch not in _KEY_METADATA_NATIVE_ABIS:
        raise KeyMetadataProtectionRefused("key metadata protection has an unsupported native ABI")
    rules = []
    for name in _KEY_METADATA_MUTATIONS:
        if allow_mode_changes and name in _KEY_METADATA_MODE_CHANGES:
            continue
        number = resolve(name)
        if type(number) is int and number == -1:
            number = _KEY_METADATA_ABI_NUMBERS.get(native_arch, {}).get(name, number)
        if type(number) is not int or number < 0:
            raise KeyMetadataProtectionRefused(
                "required key metadata syscall cannot be resolved: " + name)
        rules.append((name, number, _SCMP_ACT_ERRNO(errno.EPERM)))
    return tuple(rules)


def _process_control_plan(resolve, native_arch):
    """Number, argument and only allowed value for every rule."""
    rules = []
    for name, (x86_64, aarch64, own) in _PROCESS_CONTROL.items():
        number = resolve(name)
        if number < 0:
            number = {0xC000003E: x86_64, 0xC00000B7: aarch64}.get(native_arch(), -1)
        if number < 0:
            raise RuntimeError(f"seccomp cannot resolve {name} on this architecture")
        rules += [(number, argument, value) for argument, value in own.items()]
    return tuple(rules)


def _add_key_metadata_rules(rules, add_rule):
    """Install the exact hard denies; no audit conversion or retry."""
    for _name, number, action in rules:
        if add_rule(action, number) < 0:
            raise KeyMetadataProtectionRefused("required key metadata rule installation failed")


def _without_metadata_traces(trace_rules, denied_numbers):
    """Keep audit aliases from installing a conflicting allow-and-log rule."""
    return [(name, number) for name, number in trace_rules if number not in denied_numbers]


_OBSERVE_EXTRA_TRACE_SYSCALLS = (
    "stat", "lstat",        # legacy x86_64 stat syscalls
    "newfstatat",            # AT_*-aware variant; aarch64 + modern x86_64
    "access", "faccessat", "faccessat2",
)


# libseccomp comparison ops (scmp_compare)
_SCMP_CMP_NE = 1         # not equal: arg != datum_a (raw u64)
_SCMP_CMP_EQ = 4         # equal to: arg == datum_a
_SCMP_CMP_GE = 5         # greater or equal: arg >= datum_a (raw u64)

# Namespace-creation clone flags (linux/sched.h). A sandboxed payload
# that can create namespaces — a nested user namespace above all —
# reaches the kernel code paths behind most container-escape CVEs
# even though uid_map writes are refused. Nothing a target build or
# PoC legitimately runs creates namespaces, so on install points that
# come AFTER the sandbox's own namespace setup these are pure attack
# surface.
_CLONE_NS_FLAGS = {
    "NEWUSER": 0x10000000, "NEWNS": 0x00020000, "NEWPID": 0x20000000,
    "NEWNET": 0x40000000, "NEWIPC": 0x08000000, "NEWUTS": 0x04000000,
    "NEWCGROUP": 0x02000000, "NEWTIME": 0x00000080,
}
# CLONE_UNTRACED (linux/sched.h): "the tracing process can't force
# CLONE_PTRACE on this clone" — reserved for the kernel's own
# in-kernel thread creation; no userspace target has a legitimate use.
# A child that passes it to clone(2) suppresses the ptrace clone
# event, so an attached audit tracer silently loses the new task and
# every descendant it spawns — the audit JSONL keeps looking complete
# while an entire subtree runs unobserved. Denied with EPERM on the
# same install points as the CLONE_NEW* rules (clone3 is already
# blanket-ENOSYS there, so its spelling cannot carry the flag either).
_CLONE_UNTRACED = 0x00800000
_SCMP_CMP_MASKED_EQ = 7  # masked equal: (arg & datum_a) == datum_b

# MSG_FASTOPEN (include/linux/socket.h): sendto/sendmsg flag that makes
# the kernel perform the TCP connect INSIDE the send path — no
# connect(2) is ever issued, so address-based connect controls
# (connect-scoping supervisor, Landlock CONNECT_TCP) never see it.
_MSG_FASTOPEN = 0x20000000

# AT_EMPTY_PATH (include/uapi/linux/fcntl.h) — arch-uniform. The
# execveat(fd, "", ..., AT_EMPTY_PATH) spelling (glibc fexecve) execs
# the FD ITSELF, no path involved, so neither Landlock (a memfd's
# kernel-internal SB_NOUSER mount is exempt from its rules) nor any
# path-based control ever evaluates. Denied under deny_fd_exec; a
# path-carrying execveat (flags without AT_EMPTY_PATH) stays allowed —
# it resolves a real path that Landlock checks like any execve.
_AT_EMPTY_PATH = 0x1000

# Linux extracts the socket type from the (type | flags) arg with this
# mask (linux/socket.h SOCK_TYPE_MASK). Without it, exact-equality rules
# on `arg=1` for `SOCK_DGRAM` (2) miss the very common
# `SOCK_DGRAM | SOCK_CLOEXEC` (524290 = 0x80002) and
# `SOCK_DGRAM | SOCK_NONBLOCK` (2050 = 0x802) variants. Same for
# SOCK_RAW (3). Use SCMP_CMP_MASKED_EQ with this mask so the rule matches
# regardless of the flag bits.
_SOCK_TYPE_MASK = 0xf


class _ScmpArgCmp(ctypes.Structure):
    """Matches `struct scmp_arg_cmp` from seccomp.h."""
    _fields_ = [
        ("arg", ctypes.c_uint),
        ("op", ctypes.c_int),
        ("datum_a", ctypes.c_uint64),
        ("datum_b", ctypes.c_uint64),
    ]


# Syscalls that are DEFINITELY blocked in every filter mode (even `debug`)
# because they have no legitimate use in a target build or a debugger and are
# well-known container-escape primitives. Names are resolved per-architecture
# at install time via seccomp_syscall_resolve_name().
_SECCOMP_BLOCK_ALWAYS = (
    "keyctl", "add_key", "request_key",     # kernel keyring
    "bpf",                                    # eBPF program loading
    "userfaultfd",                            # userspace page-fault handler
    # process_vm_readv / process_vm_writev: cross-process memory access.
    # Moved to _SECCOMP_BLOCK_UNLESS_DEBUG (2026-06-13) because gdb's
    # inferior-memory plumbing under runtime_inspect needs them. The
    # debug profile is only used by runtime_inspect; widening its
    # surface to enable real interactive debugging is the explicit
    # tradeoff (an operator opting into exploit-dev tooling accepts
    # this; the surface stays narrow for every other profile).
    # io_uring bypasses Landlock on kernels 5.13-6.2 — Landlock hooks don't
    # cover io_uring opcodes for file ops, so a sandboxed process can use
    # io_uring to read/write/unlink files Landlock would otherwise block.
    # Kernel 6.3+ integrated Landlock+io_uring, but we block unconditionally
    # because tools we run (gcc, make, python, semgrep, etc.) don't use
    # io_uring — zero breakage risk, closes the bypass on older kernels.
    "io_uring_setup", "io_uring_enter", "io_uring_register",
    # pidfd_getfd extracts a file descriptor from another process. In our
    # PID namespace only our own process tree is visible, so targets are
    # self or ancestors — not useful for cross-sandbox attacks today. But
    # blocking it costs nothing and forecloses an easy escalation route if
    # future RAPTOR layouts share a PID namespace across sandboxes.
    "pidfd_getfd",
    # Defense-in-depth adds — Docker's default profile blocks all of these.
    # None is a verified bypass in our current config; each forecloses a
    # category we'd otherwise be relying on user-ns capability semantics
    # to block.
    # kcmp: compare two processes' kernel resources (fd table, vm, sighand,
    # io context). Within our PID ns only our own tree is visible, but the
    # syscall is a side-channel and info-leak primitive with no legitimate
    # use for build tools.
    "kcmp",
    # open_by_handle_at / name_to_handle_at: open a file by a filesystem
    # handle rather than a path. Bypasses path-based checks. The open side
    # requires CAP_DAC_READ_SEARCH in init_user_ns (not granted in
    # user-ns), so not exploitable today — but Landlock is path-based, so
    # any future relaxation of the capability check would route around it.
    "open_by_handle_at", "name_to_handle_at",
)
# NOTE on namespace/mount syscalls: LANE-DEPENDENT. The unshare-CLI
# subprocess lane does NOT block them — its filter installs before
# the `unshare` CLI bootstrap execs, so blocking unshare(2) there
# kills the sandbox's own setup (documented residual: that lane's
# payload keeps kernel namespace-creation surface; the kernel's
# unmapped-uid checks bound what a created ns can do). The
# FORK-BACKEND lane and the PLAIN subprocess lane (no unshare
# bootstrap — the payload execs directly under the filter) DO block
# namespace creation (block_ns_creation below): the fork backend
# installs in the grandchild after every namespace the sandbox itself
# needs exists, and the plain lane never legitimately unshares. mount/umount2/pivot_root
# stay unblocked at the seccomp layer on all lanes — a landlocked
# process is already denied every mount(2) topology change
# (Landlock's sb_mount hook), which is also why the grandchild mounts
# its fresh /proc BEFORE the Landlock install. On the preexec lanes
# the nested-namespace residual is bounded by: (1) Landlock
# path_beneath uses dentry chains, not the bind-mount-visible path;
# (2) NO_NEW_PRIVS is inherited so seccomp can't be dropped;
# (3) Landlock rules inherit across nested namespaces.

# rr alone permits tightly scoped per-thread perf events. Keep the ordinary
# profiles' blanket denial, including under audit.
_SECCOMP_BLOCK_UNLESS_RR = ("perf_event_open",)

# Syscalls blocked in full, allowed in the debug AND frida profiles
# (both are opt-in instrumentation profiles; the constant's name
# predates the frida exemption — see the profile check in
# _make_seccomp_preexec).
_SECCOMP_BLOCK_UNLESS_DEBUG = (
    "ptrace",
    # gdb's bulk read/write of the inferior's memory; its other
    # route, /proc/PID/mem, sits behind the same ATTACH-class ptrace
    # gate (Yama's scope-1 descendant exception passes for gdb's own
    # inferior on either path).
    "process_vm_readv",
    "process_vm_writev",
)

# SysV IPC family — denied whenever the filter confines the child's
# filesystem (deny_sysv_ipc, threaded by context.py from the
# Landlock fs-wall engagement) or the child is restricted-reads
# (deny_fd_exec, the untrusted/strict posture). On the namespace
# lanes the IPC namespace already isolates shm/sem/msg objects; the
# Landlock-only lanes share the HOST IPC namespace, where same-UID
# SysV objects carry no path for Landlock to evaluate — a sandboxed
# child can shmget/shmat another host process's shared-memory
# segments (read AND write) and reach its message queues/semaphores,
# a write primitive that walks straight through the Landlock write
# wall. So the deny keys on the write wall itself, not just the read
# posture: any lane promising "writes confined to these paths" gets
# it, trusted read-everywhere lanes included (macOS parity — seatbelt
# denies ipc-sysv* on every hardened-profile build). Of the sandboxed
# tools only AFL++ uses SysV IPC, and it has its own carve-out below
# (POSIX shm is open()-based and Landlock-governed), so any other
# child loses nothing it should have. The legacy `ipc` multiplexer
# rides along — on arches that kept it (s390x) it wraps the whole
# family in one syscall whose real arguments live in user memory;
# each spelling resolves negative where the arch lacks it and the
# install loop skips those, so the family is covered on every
# supported arch without a missing-name warning.
_SECCOMP_BLOCK_SYSV_IPC = (
    "shmget", "shmat", "shmdt", "shmctl",
    "msgget", "msgsnd", "msgrcv", "msgctl",
    "semget", "semop", "semtimedop", "semctl",
    "ipc",  # legacy multiplexer: one syscall wraps the whole family
)

# The one carve-out from that family (``private_sysv_shm``). AFL++ hands
# its coverage map to the target through a System V segment and has no
# other transport in the packaged Linux builds, so a wholesale deny stops
# afl-fuzz and afl-showmap before the first execution. Only the exact
# operations that hand-off needs are admitted, and the rest of the family
# keeps its EPERM:
#
#   shmget  only with key IPC_PRIVATE (0): a new segment, never a lookup
#           of an existing one by key;
#   shmctl  only IPC_RMID (0): no IPC_STAT/SHM_INFO listing, no IPC_SET;
#   shmat, shmdt  by id, unfiltered (ids are namespace-scoped).
#
# A BPF filter cannot see which IPC namespace it runs in, so this is safe
# only behind a private one. ``_spawn.run_sandboxed`` is the only builder
# that passes the flag, and its child proves the namespace before exec.
# The value is the argument index that must be zero, or None for no
# argument condition.
_SECCOMP_PRIVATE_SYSV_SHM = {
    "shmget": 0,
    "shmctl": 1,
    "shmat": None,
    "shmdt": None,
}

# Escape-primitive subset that stays HARD-DENIED (SCMP_ACT_ERRNO)
# even under audit mode. Audit mode exists to OBSERVE what a workload
# does so operators can build policy — but converting these
# particular denials into allow-and-log hands an audited child the
# exact capability the sandbox exists to deny for the duration of the
# audit run: ptrace/process_vm_* read same-UID host process memory
# (credential exfil), keyctl/add_key/request_key reach the kernel
# keyring, bpf/userfaultfd are classic container-escape primitives,
# and io_uring_* bypasses Landlock's file hooks on pre-6.3 kernels.
# None of these has observational value that justifies granting it —
# unlike open/connect/stat (the _AUDIT_EXTRA/_OBSERVE_EXTRA sets),
# which stay trace-allow so the tracer can report what the workload
# wanted.
#
# INVARIANT (pinned by test_seccomp_audit): every _SECCOMP_BLOCK_ALWAYS
# entry appears here. That set is by definition "no legitimate use in a
# target build or a debugger" — converting any of it to allow-and-log
# hands the audited child the primitive for the run's duration. The
# omission this closes: perf_event_open (side channels / kernel attack
# surface), pidfd_getfd (descriptor theft from same-UID host processes
# on a Landlock-only, no-pid-ns audit run), kcmp (cross-process
# side-channel probe), open_by_handle_at / name_to_handle_at
# (path-check bypass by filesystem handle) were TRACE under audit while
# being classified "DEFINITELY blocked in every filter mode".
#
# The blocked tty ioctls (TIOCSTI et al) get the same treatment via
# an unconditional ERRNO action on the ioctl rules — TIOCSTI injects
# keystrokes into the operator's shell, which is not observable-then-
# harmless either.
#
# The socket()-argument rules (AF_UNIX/AF_NETLINK/AF_PACKET, SOCK_RAW,
# and the proxy-mode UDP block) are escape primitives too and keep the
# ERRNO action under audit mode: socket(AF_UNIX)+connect() reaches
# /var/run/docker.sock (root-equivalent when the operator is in the
# docker group) on Landlock-only hosts where the mount-ns cannot mask
# /run, AF_PACKET/SOCK_RAW sniff host traffic, and the UDP block is an
# operator-selected exfil control. Converting those denials into
# allow-and-log would hand an audited child the capability for the
# duration of the run — the same rationale as this set. The cost is
# the same logging residual described below (the child sees EPERM
# instead of the tracer seeing an event).
#
# Logging residual: SCMP_ACT_ERRNO does not notify the tracer, so an
# attempt on this set surfaces to the child as EPERM (picked up by
# the stderr-pattern enforcement detection) rather than as a tracer
# JSONL record. Logging AND denying in one filter would need a
# tracer-side syscall rewrite (PTRACE_SETREGSET per arch), which is
# not worth the complexity for syscalls that are pure attack signal.
_AUDIT_HARD_DENY_SYSCALLS = frozenset({
    "ptrace", "process_vm_readv", "process_vm_writev",
    *_SECCOMP_BLOCK_ALWAYS,
    *_SECCOMP_BLOCK_UNLESS_RR,
})

# socket() family / type values used by the argument filters (arg 0 /
# arg 1). AF_* values are arch-uniform on Linux
# (include/linux/socket.h), so one value set covers every supported
# arch. AF_INET/AF_INET6 are allowlisted — namespace --net removes
# the interfaces anyway, so allowing AF_INET costs nothing and avoids
# breakage for tools that create a socket and check if it works.
# NOTE: an allowlisted family is NOT the whole verdict — the kernel
# remaps AF_INET + SOCK_PACKET to AF_PACKET after seccomp ran, so
# the TYPE allowlist below (_SOCKET_TYPE_ALLOWLIST) carries the
# other half of the socket-creation contract.
_AF_UNIX = 1
_AF_INET = 2
_AF_INET6 = 10
_SOCK_STREAM = 1
_SOCK_RAW = 3
_SOCK_DGRAM = 2

# Socket-family ALLOWLIST — socket(2) is deny-by-default on the
# family axis (see the module docstring). Every family NOT
# allowlisted gets EPERM in every profile. The previous per-family
# denylist (AF_NETLINK / AF_PACKET / AF_VSOCK / AF_ALG / AF_KEY /
# AF_BLUETOOTH / AF_RDS / AF_TIPC / AF_SMC / AF_RXRPC / AF_XDP) kept
# failing open one live member at a time: AF_SMC shipped a
# kernel-internal TCP clcsock that Landlock's sk_is_tcp()-only
# connect hook never evaluates, then AF_RXRPC shipped the
# datagram-model sibling — a kernel-internal UDP transport the
# caller-created-DGRAM-only block_udp rule never sees (live-verified
# delivering attacker payload while UDP/UDPLITE/L2TP sockets were
# EPERM). Families still creatable after BOTH fixes (AF_KCM /
# AF_PPPOX / AF_APPLETALK / AF_ATMPVC / AF_ATMSVC / AF_NFC /
# AF_QIPCRTR / AF_MCTP) were each open module-autoloadable kernel
# attack surface that only an inversion closes by construction —
# along with every family the kernel grows in the future. The old
# denylist's per-family judgments (vsock's per-VM transport
# reachable from an empty netns, ALG/KEY/BLUETOOTH's CVE-rich
# message surfaces, XDP's capability-free setsockopt surface) all
# still hold; they are now consequences of the default instead of
# rows in a table.
#
# The membership is EMPIRICAL, not guessed: the sandboxed tool
# population (compilers, build systems, interpreters, git, scanners,
# fuzzers, HTTP/DNS clients) was instrumented across the full
# core/sandbox test suite plus calibration workloads (C builds,
# Python multiprocessing forkserver, git, urllib over an allowed TCP
# port, getaddrinfo) and created exactly three families: AF_UNIX,
# AF_INET, AF_INET6. AF_UNIX stays PROFILE-CONDITIONAL exactly as
# before (mount-ns and frida lanes allow it, the preexec-only lane
# denies it — see the allow_unix_sockets docstring), so it joins
# per-call rather than sitting in this base tuple. AF_NETLINK is
# deliberately absent: route/interface enumeration attempts (glibc
# getifaddrs) degrade gracefully on EPERM, the whole suite is green
# with it denied, and netlink's message parsers are CVE-rich kernel
# attack surface.
#
# Rule construction (_family_deny_rule_material): one MASKED_EQ
# EPERM rule per non-allowlisted family BELOW the allowlist ceiling,
# plus one GE rule at the ceiling denying everything at or above it.
# The GE compare reads the RAW 64-bit register, so a high-bit-
# garnished value (fam | 1<<32 — which the kernel truncates to fam)
# is denied fail-closed even when its low 32 bits spell an
# allowlisted family; no legitimate caller garnishes the family
# argument.
_SOCKET_FAMILY_ALLOWLIST_BASE = (_AF_INET, _AF_INET6)

# socketpair(2) family allowlist, same construction. The kernel
# implements socketpair for more families than AF_UNIX (AF_TIPC has
# ops->socketpair), and Linux permits sendto/sendmsg with an
# EXPLICIT destination on a connected datagram-model socket — so a
# non-UNIX socketpair half can recreate exactly the
# destination-bearing primitive the socket(2) family denies exist to
# remove, without any socket(2) reaching the filter. Only AF_UNIX
# socketpair is a tool-population need (Rust std::process::Command,
# Python multiprocessing — observed in the same instrumentation
# corpus). Unconditional in every profile: unlike socket(AF_UNIX), a
# UNIX socketpair names no external address, so no posture denies it
# wholesale (the AF_UNIX+SOCK_DGRAM shape rule below stays
# separately conditional).
_SOCKETPAIR_FAMILY_ALLOWLIST = (_AF_UNIX,)


def _family_deny_rule_material(
        allowed: tuple[int, ...]) -> tuple[tuple[int, ...], int]:
    """Deny-by-default rule material for a family allowlist.

    Returns ``(deny_values, deny_floor)``: every family value below
    ``deny_floor`` (= max(allowed) + 1) that is not allowlisted gets
    its own MASKED_EQ EPERM rule, and one GE rule at ``deny_floor``
    denies every raw 64-bit value at or above it — families newer
    than any table plus high-bit-garnished spellings included. A
    rule set built from this material permits EXACTLY the plain
    allowlisted values and nothing else. (libseccomp accepts at most
    one comparator per argument per rule, so "family in allowed set"
    is not expressible as range compares — complement enumeration
    below a ceiling plus the GE tail is the fail-closed equivalent.)
    """
    deny_floor = max(allowed) + 1
    deny_values = tuple(
        fam for fam in range(deny_floor) if fam not in allowed
    )
    return deny_values, deny_floor

# Kernel-bypass stream transports (denied unconditionally, hard_deny).
# Landlock's network rules cover IPPROTO_TCP only and the UDP block
# matches SOCK_DGRAM only, so an SCTP one-to-one socket —
# socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP) — was created past every
# socket() rule and connect(2)ed past Landlock CONNECT_TCP: full
# bidirectional stream egress to any host:port on the Landlock-port-pin
# postures (egress-proxy tier 2, any caller passing allowed_tcp_ports
# on the shared netns). Worse, SCTP_SOCKOPT_CONNECTX performs the
# connect IN-KERNEL through a setsockopt pointer no seccomp filter can
# inspect, so even the connect-notify supervisor is architecturally
# blind to it — denying socket creation covers connectx by
# construction. DCCP has the same shape (its own socket type, not
# covered by Landlock TCP rules), and MPTCP (IPPROTO_MPTCP=262) is a
# distinct sk_protocol that predates Landlock's TCP hook on some
# kernels — denied alongside rather than audited per kernel version.
# Judgment, documented: nothing in RAPTOR's sandboxed tool population
# (compilers, scanners, interpreters, fuzzers, LLM-emitted exploits,
# build systems) legitimately speaks SCTP, DCCP, or opts into MPTCP;
# apps must request these protocols explicitly, so the deny costs
# nothing on the supported workloads. The netns egress tier was never
# exposed (no route out); this closes the tier-2 / shared-netns arm.
# SOCK_SEQPACKET / SOCK_DCCP on AF_INET* are denied by TYPE as well:
# protocol=0 with those types defaults to SCTP / DCCP in the kernel,
# dodging a protocol-only match. AF_UNIX SOCK_SEQPACKET is unaffected
# (family-scoped rules).
_IPPROTO_SCTP = 132
_IPPROTO_DCCP = 33
_IPPROTO_MPTCP = 262
# IPPROTO_SMC (kernel >= 6.4): socket(AF_INET[6], SOCK_STREAM,
# IPPROTO_SMC) creates the SAME SMC socket the AF_SMC family
# spelling does — family rule passes (INET), type rule passes
# (STREAM), so without this protocol row the TCP-clcsock
# fallback rides straight past Landlock's TCP-only connect hook
# (live-verified: plain TCP connect EACCES under the degraded
# deny while the IPPROTO_SMC connect succeeded).
_IPPROTO_SMC = 256
_SOCK_SEQPACKET = 5
_SOCK_DCCP = 6

# Socket-TYPE allowlist — socket(2)/socketpair(2) are deny-by-default
# on the type axis (arg 1, masked to the kernel's SOCK_TYPE_MASK) in
# every profile, mirroring the family inversion above. The family
# axis alone is BYPASSABLE: net/socket.c's ``__sock_create`` remaps
# ``family == PF_INET && type == SOCK_PACKET`` to PF_PACKET *after*
# seccomp evaluated the registers, so ``socket(AF_INET, SOCK_PACKET,
# htons(ETH_P_ALL))`` passed the family allowlist on its allowlisted
# AF_INET spelling and returned a live AF_PACKET socket
# (live-verified: SO_DOMAIN == 17 under the production ``full``
# filter) — the packet_create kernel attack surface plus, on
# shared-netns lanes, host/sibling traffic capture, behind a family
# value the allowlist deliberately admits. A value-level
# SOCK_PACKET deny would close that one remap; the inversion closes
# the AXIS the same way the family inversion did, so a future
# kernel-side type alias cannot reopen it.
#
# Membership is the same empirical adjudication as the family
# allowlist: the instrumented tool population creates exactly
# SOCK_STREAM (TCP, unix streams), SOCK_DGRAM (UDP/DNS, unix
# datagrams where a profile permits them) and SOCK_SEQPACKET (unix
# IPC — AF_INET* SEQPACKET stays denied by the family-scoped
# SCTP-default rules above). Everything else is denied:
# SOCK_RAW (3) is a raw-socket capability (denied pre-inversion
# too), SOCK_RDM (4) has no INET/UNIX handler, SOCK_DCCP (6) is the
# kernel-bypass transport, SOCK_PACKET (10) is the remap, and
# 0/7-9/11-15 are unassigned — denied fail-closed so a future type
# gets EPERM without enumeration. The MASKED_EQ compare bounds the
# axis to 0..15 (flag bits SOCK_CLOEXEC/SOCK_NONBLOCK live above
# the mask), so complement enumeration over range(16) is total —
# no GE tail is needed, unlike the unbounded family axis.
_SOCKET_TYPE_ALLOWLIST = (_SOCK_STREAM, _SOCK_DGRAM, _SOCK_SEQPACKET)
_SOCKET_TYPE_DENIES = tuple(
    sock_type for sock_type in range(16)
    if sock_type not in _SOCKET_TYPE_ALLOWLIST
)

# The UDP block (AF_INET / AF_INET6 + SOCK_DGRAM) is only filtered
# when the caller requests it (proxy mode); otherwise DNS via UDP/53
# is needed for normal operation. Under proxy mode, the proxy resolves
# on the child's behalf — DNS client-side is unnecessary.

# ioctl command numbers we reject via argument filter on arg 1 (cmd).
# Values are the asm-generic encodings used by x86_64, aarch64, riscv64,
# s390x, loongarch64 — i.e. every architecture in _LANDLOCK_ARCH_OK. On
# legacy archs (powerpc, alpha, mips, sparc, parisc) the per-arch
# <asm/ioctls.h> overrides these with _IOW()-derived numbers, so a
# sandbox running on those archs would not match and the filter would
# silently let the ioctl through. We do not support those archs.
# TIOCSTI — "Simulate Terminal Input" — pushes a character into the tty's
# input buffer. When RAPTOR is run interactively, stdin is the invoking
# user's tty; a sandboxed process can ioctl(0, TIOCSTI, &c) in a loop to
# queue arbitrary commands into the user's shell, executed the instant
# the sandbox exits. Classic escape vector blocked by Docker's default.
_TIOCSTI = 0x5412
# TIOCCONS — redirect console (/dev/console) output to the caller's tty.
# Requires CAP_SYS_ADMIN in init_user_ns so not exploitable from our
# unprivileged user-ns, but blocked in Docker's default profile. No
# legitimate use for the tools we run.
_TIOCCONS = 0x541D
# TIOCSCTTY — make caller's tty the controlling terminal of its session.
# Requires the caller to be a session leader AND the tty to have no
# controlling session — so not exploitable by a sandboxed child that's
# not a session leader. Blocked by Docker's default profile.
_TIOCSCTTY = 0x540E
# TIOCLINUX — Linux virtual-console multiplexer ioctl. Subcommand 2
# ("set selection" + paste) injects bytes into the console input
# buffer on a real VT — the TIOCSTI-adjacent console-injection
# escape. Harmless on ptys (ENOTTY) so blocking costs nothing on the
# common path.
_TIOCLINUX = 0x541C

_BLOCKED_IOCTL_CMDS = (_TIOCSTI, _TIOCCONS, _TIOCSCTTY, _TIOCLINUX)

# Broadcast signal delivery. kill(-1, sig) fans out to EVERY process
# the caller's credentials permit — on the Landlock-only containment
# floor (no pid namespace: unprivileged user namespaces blocked) that
# is the operator's entire same-UID session. SIGKILL silences the
# supervisor and loggers, SIGSTOP freezes the sandbox's own timeout
# machinery so it never fires, SIGTERM nukes every session on the box.
# Landlock ABI v6 signal scoping (landlock.py `scoped`) is the primary,
# domain-semantic fix on kernels >= 6.12; this arg-filtered deny is the
# pre-v6 tier and belt-and-braces above it. rt_sigqueueinfo rides
# along: its pid == -1 spelling answers ESRCH on current kernels
# (kill_proc_info has no broadcast arm — live-verified), so nothing
# legitimate can be calling it and the deny keeps the spelling closed
# if a future kernel ever grows one.
#
# Deliberately NOT denied, with reasons:
#   * kill(0, sig) — the caller's OWN process group: legitimate job
#     control (build/test harnesses), and sandbox children are session
#     leaders of their own fresh group (_spawn.py start_new_session
#     default), so the group is inside the sandbox tree. A sandboxed
#     descendant cannot setpgid() into a host group either — setpgid
#     is same-session-only.
#   * kill(-pgid) — targeted, not broadcast; covered by Landlock
#     signal scoping on v6+ kernels. Below v6 it stays a residual of
#     the same class as a per-pid kill() sweep, which no argument
#     filter can close (pids/pgids are ordinary positive integers).
#   * tkill/tgkill/rt_tgsigqueueinfo — tid/tgid-targeted; -1 is
#     EINVAL/ESRCH (tkill live-verified), no broadcast form exists.
#   * pidfd_send_signal — targets via an fd; cannot broadcast by
#     construction.
_SIGNAL_BROADCAST_SYSCALLS = ("kill", "rt_sigqueueinfo")
# The kernel reads the pid argument as a 32-bit pid_t, so -1 (the
# broadcast value) is any register whose low 32 bits are all-ones:
# MASKED_EQ on _ARG32_MASK matches both the sign-extended libc
# spelling (0xFFFFFFFFFFFFFFFF) and a zero-extended raw-syscall
# garnish (0x00000000FFFFFFFF) that the kernel still truncates to -1.
_PID_BROADCAST_LOW32 = 0xFFFFFFFF

# 32-bit argument mask for MASKED_EQ deny rules. The kernel truncates
# socket()'s family and ioctl()'s cmd to int/unsigned int, but seccomp
# compares the RAW 64-bit register — an exact-equality rule misses
# ``AF_UNIX | 1<<32``, which the kernel then treats as plain AF_UNIX
# (default-allow => blocklist bypass). Masking the compare to the low
# 32 bits makes the rule see exactly what the kernel will use.
_ARG32_MASK = 0xFFFFFFFF


def _seccomp_functional_selftest(lib) -> bool:
    """Fork a child, ACTUALLY apply a minimal allow-all seccomp filter, and
    verify it loads.

    Library-loadable is necessary but NOT sufficient: the kernel can still
    reject ``seccomp_load()`` (no ``CONFIG_SECCOMP_FILTER``, a restrictive
    container/seccomp policy, etc.). If we only checked loadability, such a
    host would pass the probe, set a seccomp_profile, then die mid-spawn in
    the child (``seccomp_load`` raises → exit 126 + empty stdout), which a
    consumer reads as a silent "0 findings". Applying the filter for real
    here — same sequence as ``_make_seccomp_preexec``: ``PR_SET_NO_NEW_PRIVS``
    → ``seccomp_init`` → ``seccomp_load`` — reports unavailability up front so
    seccomp is simply SKIPPED (real results under weaker isolation) instead.
    Mirrors ``check_landlock_available()``'s functional self-test.

    Child is ctypes + ``os._exit`` only (no Python logger — not fork-safe).
    """
    # Resolve all ctypes handles + signatures in the PARENT, before fork, so
    # the forked child does NO dlopen/CDLL — a child that dlopens can deadlock
    # if a sibling thread (the scanner's ThreadPoolExecutor workers) holds
    # glibc's malloc-arena lock at the fork instant. The child only CALLS
    # already-resolved functions.
    _PR_SET_NO_NEW_PRIVS = 38
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl.restype = ctypes.c_int
        libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong,
                               ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
        lib.seccomp_init.restype = ctypes.c_void_p
        lib.seccomp_init.argtypes = [ctypes.c_uint32]
        lib.seccomp_load.restype = ctypes.c_int
        lib.seccomp_load.argtypes = [ctypes.c_void_p]
        lib.seccomp_release.restype = None
        lib.seccomp_release.argtypes = [ctypes.c_void_p]
    except (OSError, AttributeError):
        return False
    import warnings as _warnings
    with _warnings.catch_warnings():
        _warnings.filterwarnings(
            "ignore", category=DeprecationWarning,
            message=r".*fork.*may lead to deadlocks.*",
        )
        pid = os.fork()
    if pid == 0:
        # ===== CHILD ===== (calls only — no dlopen/CDLL)
        try:
            if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
                os._exit(1)
            ctx = lib.seccomp_init(_SCMP_ACT_ALLOW)
            if not ctx:
                os._exit(1)
            rc = lib.seccomp_load(ctx)
            lib.seccomp_release(ctx)
            os._exit(0 if rc == 0 else 1)
        except BaseException:  # noqa: BLE001 — post-fork: must never unwind into parent state
            os._exit(1)
    # ===== PARENT =====
    try:
        _, status = os.waitpid(pid, 0)
    except ChildProcessError:
        return False
    return os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0


def check_seccomp_available() -> bool:
    """Check whether libseccomp is loadable AND seccomp_load() functions.
    Cached per process."""
    with state._cache_lock:
        if state._libseccomp_cache is not None:
            return bool(state._libseccomp_cache)
        libname = ctypes.util.find_library("seccomp")
        if not libname:
            logger.debug("Sandbox: libseccomp not found on system")
            state._libseccomp_cache = 0
            return False
        try:
            lib = ctypes.CDLL(libname, use_errno=True)
            # Sanity: the functions we need must exist — including
            # seccomp_attr_set, which _make_seccomp_preexec calls
            # unconditionally (bad-arch action). Omitting it would
            # pass the probe on a build lacking it and then die with
            # AttributeError inside the spawn child.
            _ = lib.seccomp_init
            _ = lib.seccomp_rule_add_array
            _ = lib.seccomp_load
            _ = lib.seccomp_release
            _ = lib.seccomp_syscall_resolve_name
            _ = lib.seccomp_attr_set
        except (OSError, AttributeError) as e:
            logger.debug("Sandbox: libseccomp load failed: %s", e)
            state._libseccomp_cache = 0
            return False
        # Functional self-test (see _seccomp_functional_selftest): loadable
        # libseccomp is necessary but not sufficient. A host where the
        # kernel rejects seccomp_load() must report unavailable here so
        # seccomp is skipped, rather than dying mid-spawn with empty output.
        if not _seccomp_functional_selftest(lib):
            logger.debug("Sandbox: libseccomp loads but seccomp_load() "
                         "self-test failed — treating seccomp as unavailable")
            state._libseccomp_cache = 0
            return False
        state._libseccomp_cache = lib
        logger.debug("Sandbox: libseccomp available (functional self-test passed)")
        return True


def _make_seccomp_preexec(profile: str | None, block_udp: bool = False,
                          audit_mode: bool = False,
                          observe_mode: bool = False,
                          allow_unix_sockets: bool = False,
                          unix_scope_export_sock=None,
                          block_ns_creation: bool = False,
                          deny_fd_exec: bool = False,
                          deny_sysv_ipc: bool = False,
                          private_sysv_shm: bool = False,
                          deny_metadata_mutation: bool = False,
                          allow_mode_changes: bool = False,
                          own_processes: bool = False):
    """Create a preexec_fn that installs the seccomp filter for `profile`.

    Runs POST-fork in the child. Same fork-safety rules as Landlock: capture
    libc/libseccomp handles in parent, use os.write(2, ...) for errors
    instead of the Python logger (which is not fork-safe).

    rr always denies socket(AF_UNIX) and datagram socketpairs, and rejects a
    connect-notify supervisor. Its private anonymous stream pairs remain
    available without hiding target syscalls from rr's recorder.

    `block_udp=True` additionally rejects socket(AF_INET|AF_INET6, SOCK_DGRAM)
    — enabled by the use_egress_proxy mode in context.sandbox() so that a
    sandboxed child can't do DNS (UDP/53) or any UDP protocol directly.
    With the proxy allowlisting hostnames, the proxy resolves on behalf of
    the child, so UDP client-side is unnecessary. Disabled by default
    because UDP/DNS is needed for normal sandbox use (e.g. block_network=True
    with no proxy — DNS still used inside the net-ns for loopback lookups).

    ``deny_metadata_mutation=True`` requires whole-family chmod/chown/xattr
    EPERM rules even in audit/observe profiles. It refuses disabled/missing
    filtering, unknown native ABIs and any unresolved spelling. Consequently
    older libseccomp name tables and ABIs without legacy spellings refuse.
    This is not a successful installed-filter or alternate-ABI attestation.

    ``allow_mode_changes=True`` releases only the chmod family from that
    denial; chown and xattr stay denied. ONLY safe where the mount view itself
    keeps protected credentials unreachable and every read-only bind is
    enforced by the mount (chmod then fails EROFS): Landlock does not mediate
    chmod. It grants nothing without ``deny_metadata_mutation``.

    ``own_processes=True`` says that the child gets a process namespace of its
    own. Without one it may not set the limits, priority or processors of any
    process but the calling one, see ``_PROCESS_CONTROL``.

    ``block_ns_creation=True`` denies namespace creation to the child:
    unshare/clone with any CLONE_NEW* flag and setns return EPERM, and
    clone3 returns ENOSYS (its flags live in a user-memory struct that
    seccomp cannot inspect; ENOSYS makes glibc and runtimes fall back
    to the filterable clone). ONLY safe on install points that run
    AFTER the sandbox's own namespace setup (the fork-backend
    grandchild): the subprocess/preexec lanes install the filter
    BEFORE exec'ing the unshare CLI bootstrap and must keep the
    syscalls. Hard-denied even under audit mode — TRACE resumes (i.e.
    grants) the syscall, and namespace creation is an escape
    primitive, not an observable.

    `audit_mode=True` swaps the deny action from SCMP_ACT_ERRNO(EPERM) to
    SCMP_ACT_TRACE — the kernel pauses the tracee and notifies the
    attached ptrace tracer (core/sandbox/tracer.py) instead of erroring
    the syscall. Also adds open/openat/connect to the trace set for b3
    filesystem + network audit coverage. EXCEPTION: the escape-primitive
    subset (_AUDIT_HARD_DENY_SYSCALLS — ptrace/process_vm_* plus the
    whole _SECCOMP_BLOCK_ALWAYS set), the blocked tty ioctls, AND the
    socket()-argument rules (the family allowlist's deny rules,
    SOCK_RAW, the SCTP/DCCP/MPTCP kernel-bypass transports, the UDP
    block)
    keep the ERRNO action under audit too; converting THOSE denials
    into allow-and-log would grant an audited child the very
    capabilities the sandbox exists to deny (e.g. socket(AF_UNIX) →
    connect("/var/run/docker.sock") on a Landlock-only host where /run
    is not masked). CRITICAL: TRACE rules require a ptrace
    tracer to be attached for the target's lifetime; without it, the
    kernel default action for unhandled TRACE is SIGSYS-kill the
    process. The caller (_spawn.py) is responsible for ensuring tracer
    is attached before any traced syscall fires.

    `allow_unix_sockets=True` adds AF_UNIX to the socket-family
    allowlist. Only pass this when BOTH isolation layers that make
    AF_UNIX harmless are engaged for this child: the mount namespace
    (fresh tmpfs over /run masks pathname sockets like docker.sock;
    pivot_root leaves the rest of the host read-only, and connect(2)
    to a pathname socket on a read-only mount fails the MAY_WRITE
    inode check) and a fresh/coordinator network namespace (abstract-
    namespace AF_UNIX sockets are netns-scoped, so the host's are
    unreachable). Blanket-blocking socket(AF_UNIX) breaks Python >=
    3.14 inside the sandbox: multiprocessing's default start method
    changed to forkserver, whose listener needs socket(AF_UNIX) —
    observed as the CodeQL python extractor dying with EPERM. The
    preexec-only path (no mount-ns) must keep the block.

    ``deny_fd_exec=True`` closes the FILELESS-EXEC class for the
    restricted-reads (untrusted / strict) posture — threaded from that
    posture by every builder call site, never a profile field, so
    trusted read-everywhere lanes keep a byte-identical filter:

      * ``memfd_create`` is denied WHOLESALE (EPERM, no argument
        gating — no memfd_create flag combination distinguishes exec
        intent, and the MFD_* flags are attacker-chosen, so any
        argument filter is bypassable by construction). This is the LOAD-BEARING memfd deny: a memfd's
        inode lives on a kernel-internal SB_NOUSER mount that Landlock
        exempts from ALL rules (live-verified), so
        ``execve("/proc/self/fd/<memfd>")`` passes every Landlock
        layer including a handled EXECUTE bit — seccomp cannot see the
        path either, so refusing CREATION is the only sound
        chokepoint. Nothing in the sandboxed tool population
        (compilers, interpreters, scanners, PoCs) legitimately calls
        memfd_create; RAPTOR's own memfd use (evidence.py
        anonymous_fd) happens in the unsandboxed parent/tracer.
      * ``execveat`` with AT_EMPTY_PATH in flags (arg 4, MASKED_EQ) is
        denied — the fd-exec spelling (glibc fexecve) works below the
        Landlock floor and on fds acquired without memfd_create.
        Path-carrying execveat stays allowed.

    Both are hard_deny under audit mode (escape-primitive class: an
    allow-and-log would hand the audited child an unauditable
    in-memory process image for the run's duration). On-filesystem
    exec scoping (O_TMPFILE, unlinked files, non-allowlisted trees)
    is Landlock's job — see landlock.py's EXECUTE handling.

    ``deny_sysv_ipc=True`` keys the SysV IPC family deny
    (_SECCOMP_BLOCK_SYSV_IPC): shm*/msg*/sem* plus the legacy ``ipc``
    multiplexer get EPERM. ``deny_fd_exec=True`` implies it (the
    restricted-reads population is a strict subset of the confined
    one), but the flag is independent because the keying differs:
    context.py threads ``deny_sysv_ipc`` from the Landlock
    FILESYSTEM-WALL engagement, so a TRUSTED read-everywhere lane
    whose writes are confined (target/output write wall) also loses
    SysV IPC — same-UID shm segments carry no path for Landlock to
    evaluate, so shmat is a write primitive that walks straight
    through the write wall. Only wall-less lanes (network-only
    postures, profile "none", bare rlimit runs) keep a byte-identical
    filter; the fileless-exec arms above keep their own byte-identical
    promise for every ``deny_fd_exec=False`` build. hard_deny under
    audit mode too — cross-process shared-memory access against
    same-UID host processes is an escape primitive, not an
    observable.

    ``private_sysv_shm=True`` narrows that deny for a child whose private
    IPC namespace the caller has proved: see _SECCOMP_PRIVATE_SYSV_SHM.
    It never lifts msg*/sem*/``ipc`` and has no effect on a filter that
    does not carry the SysV deny.

    FRIDA-PROFILE CARVE-OUT (threat model, stated): under
    ``profile == "frida"`` the memfd_create arm is NOT installed; the
    execveat AT_EMPTY_PATH arm still is. frida-core cannot function
    without memfd: agent injection writes frida-agent.so into a memfd
    (``frida_memory_file_descriptor_from_bytes``) and the target maps
    it via dlopen("/proc/self/fd/N") — a wholesale memfd deny aborts
    every sandboxed frida run at injection. Permitting memfd_create
    here is a CONSENTED-INSTRUMENTATION capability, not a containment
    loss: the frida profile already omits the ptrace /
    process_vm_readv / process_vm_writev blocks (that is what the
    profile IS — dynamic instrumentation injects and runs arbitrary
    in-memory code in the target by design, the dynamic-validation
    trust surface the operator opted into by running frida), so
    "anonymous in-memory code" is this lane's granted capability
    already, and an exec'd memfd image still inherits every OTHER
    layer (seccomp filter survives execve, Landlock read/write
    scoping, network policy, namespace-creation deny). What the
    carve-out gives up is exactly the no-anonymous-process-image
    AUDITABILITY property — unattainable in an instrumentation lane
    by definition. The carve-out is keyed on the frida seccomp
    profile string (explicit lane posture, selected only by
    packages/frida/sandboxed.py; same precedent as the AF_UNIX and
    dgram-socketpair carve-outs above) — never ambient state — and
    every non-frida profile builds the full two-arm deny
    byte-identically.

    `observe_mode=True` extends the trace set with stat-family syscalls
    (stat/lstat/newfstatat/access/faccessat/faccessat2) on top of the
    audit set. Stat-family events surface "binary probed candidate
    paths" — useful for profile-extraction probes (e.g., calibrating
    Claude Code's filesystem reach) where the question is "what does
    this binary touch", not "what did the sandbox deny". Implies
    audit_mode (TRACE action, tracer attached); enforcement-shape
    audits should leave it off.

    `unix_scope_export_sock` (a connected AF_UNIX socket object, the
    child end of a parent-created socketpair) engages CONNECT SCOPING
    alongside `allow_unix_sockets=True` in enforcement mode: connect(2)
    gets the SCMP_ACT_NOTIFY action, the resulting notify fd is shipped
    to the parent over the socketpair (SCM_RIGHTS) for the
    core/sandbox/_unix_scope.py supervisor, and socket(AF_UNIX,
    SOCK_DGRAM) is denied (datagram sendto-with-address would bypass
    the connect chokepoint; nothing sandboxed needs unix datagrams).
    socketpair(AF_UNIX, SOCK_DGRAM) is denied alongside it — Linux
    permits sendto/sendmsg with an explicit destination on a
    socketpair half, recreating the same destination-bearing datagram
    primitive without any connect(2) reaching the supervisor.
    SOCK_STREAM / SOCK_SEQPACKET socketpair stays unfiltered (Python
    multiprocessing forkserver and Rust's spawn plumbing need it).
    Fail-closed: if the notify fd cannot be created or exported the
    child exits 126 — an unsupervised NOTIFY filter would leave every
    connect(2) blocking forever. Mutually exclusive with audit_mode
    (audit routes connect through the ptrace tracer instead).

    Returns None on non-Linux hosts, where native backends own containment.
    Also returns None if libseccomp is unavailable or the profile
    indicates "no seccomp" — both falsy values (None, "") and the
    literal string "none" are accepted as disable triggers, matching
    callers that may convert via `profile_dict["seccomp"] or None`
    (context.py) and callers that pass the raw profile name.
    """
    # Default False preserves ordinary/non-owning profile behavior. Required
    # metadata protection cannot take a disabled or unavailable return path.
    if type(deny_metadata_mutation) is not bool:
        raise KeyMetadataProtectionRefused("key metadata requirement must be explicit")
    if type(allow_mode_changes) is not bool:
        raise KeyMetadataProtectionRefused("mode-change allowance must be explicit")
    if deny_metadata_mutation and (sys.platform != "linux" or not profile or profile == "none"):
        raise KeyMetadataProtectionRefused("key metadata protection requires an enabled Linux filter")
    # Seccomp is a Linux layer. Seatbelt hosts do not lose protection
    # merely because libseccomp is unavailable there.
    if sys.platform != "linux" or not profile or profile == "none":
        return None
    if not check_seccomp_available():
        if deny_metadata_mutation:
            raise KeyMetadataProtectionRefused("required key metadata filter is unavailable")
        # A profile was REQUESTED but the filter cannot engage — the
        # child runs without the socket-family allowlist (AF_UNIX →
        # docker.sock on Landlock-only hosts), the io_uring/keyring/bpf
        # escape-primitive blocks, and the UDP/DNS-exfil block. This
        # must never be silent. Refuse-vs-warn is decided PER POSTURE
        # upstream of this builder:
        #   - strict fail-closes at profile resolution (context.py
        #     strict_required gate) and never reaches here;
        #   - run_untrusted / run_untrusted_networked fail-close in
        #     _require_userns_or_optin (RAPTOR_ALLOW_DEGRADED_UNTRUSTED
        #     is the explicit override, which warns per call there);
        #   - default run()/sandbox() postures degrade with THIS
        #     once-per-process warning (kernel/library capability does
        #     not change at runtime; scan loops spawn hundreds of
        #     children).
        if state.warn_once("_seccomp_filter_lost_warned"):
            logger.warning(
                "Sandbox: seccomp profile %r was requested but "
                "libseccomp is unavailable or non-functional — "
                "children run WITHOUT the seccomp layer: the "
                "socket-family allowlist (incl. AF_UNIX → "
                "docker.sock), the io_uring/keyring/bpf "
                "escape-primitive blocks, the UDP block and the "
                "fileless-exec deny (memfd_create + execveat "
                "AT_EMPTY_PATH for restricted-reads children — "
                "Landlock cannot cover the memfd spelling) are all "
                "inactive. Install libseccomp (libseccomp2 package) "
                "to restore the filter.", profile,
            )
        return None

    lib = state._libseccomp_cache  # CDLL captured at check time

    # Declare signatures so ctypes doesn't mangle pointer-sized returns on 64-bit.
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_attr_set.restype = ctypes.c_int
    lib.seccomp_attr_set.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_uint32]
    lib.seccomp_rule_add_array.restype = ctypes.c_int
    lib.seccomp_rule_add_array.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int,
        ctypes.c_uint, ctypes.POINTER(_ScmpArgCmp),
    ]
    lib.seccomp_load.restype = ctypes.c_int
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.restype = None
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    if unix_scope_export_sock is not None:
        # Present on libseccomp >= 2.5; probed by _unix_scope before
        # any caller passes an export sock.
        lib.seccomp_notify_fd.restype = ctypes.c_int
        lib.seccomp_notify_fd.argtypes = [ctypes.c_void_p]

    # Resolve syscall names to numbers in the PARENT so the child doesn't
    # need to call back into libseccomp's name tables post-fork.
    def _resolve(name: str) -> int:
        num = lib.seccomp_syscall_resolve_name(name.encode("ascii"))
        return num  # negative means unknown on this arch; caller checks


    def _native_arch() -> int:
        lib.seccomp_arch_native.restype = ctypes.c_uint32
        lib.seccomp_arch_native.argtypes = []
        return lib.seccomp_arch_native()

    process_rules = () if own_processes else _process_control_plan(_resolve, _native_arch)
    if deny_metadata_mutation:
        metadata_rules = _key_metadata_rule_plan(
            _resolve, _native_arch(), allow_mode_changes=allow_mode_changes)
    else:
        metadata_rules = ()
    metadata_numbers = frozenset(number for _name, number, _action in metadata_rules)
    metadata_number_filter = _key_metadata_number_filter() if deny_metadata_mutation else None

    if profile == "rr":
        if unix_scope_export_sock is not None:
            raise ValueError("rr cannot use seccomp connection notification")
        # Anonymous connected stream/seqpacket pairs remain available.
        # Named and abstract sockets require socket(AF_UNIX), which stays
        # denied so rr needs no record-breaking connect mediator.
        allow_unix_sockets = False

    if unix_scope_export_sock is not None and audit_mode:
        # The tracer owns connect observability under audit; a NOTIFY
        # rule would fight the TRACE rule for the same syscall.
        msg = "unix_scope_export_sock is incompatible with audit_mode"
        raise ValueError(msg)

    blocked_syscalls = list(_SECCOMP_BLOCK_ALWAYS)
    if profile != "rr":
        blocked_syscalls += list(_SECCOMP_BLOCK_UNLESS_RR)
    if profile not in ("debug", "frida", "rr"):
        blocked_syscalls += list(_SECCOMP_BLOCK_UNLESS_DEBUG)
    rr_perf_num = _resolve("perf_event_open") if profile == "rr" else -1
    if profile == "rr" and rr_perf_num < 0:
        raise RuntimeError("rr perf-event syscall cannot be resolved on this architecture")
    # Audit mode: add b3 syscalls (open/openat/connect) to the trace
    # set so the tracer logs every file path attempt and connect
    # target. Under enforcement these aren't blocked at all (Landlock
    # / egress proxy handle them at other layers); under audit they
    # become observable via SCMP_ACT_TRACE.
    audit_extra: list = []
    if audit_mode:
        audit_names = list(_AUDIT_EXTRA_TRACE_SYSCALLS)
        if observe_mode:
            # Stat-family on top of audit's open/connect. Resolves
            # to -1 on arches missing a given syscall (e.g. aarch64
            # has no `stat`/`lstat`); the install loop below skips
            # negative resolutions so this is a no-op on those
            # arches rather than an error.
            audit_names += list(_OBSERVE_EXTRA_TRACE_SYSCALLS)
        audit_extra = [(name, _resolve(name)) for name in audit_names]
        # Compare actual resolved identities, including any alias spelling.
        audit_extra = _without_metadata_traces(audit_extra, metadata_numbers)
    resolved_blocks = [(name, _resolve(name)) for name in blocked_syscalls]
    ns_syscall_nums = None
    if block_ns_creation:
        ns_syscall_nums = {
            n: _resolve(n) for n in ("unshare", "setns", "clone", "clone3")
        }
    # Sockets: filter by argument (family). Same syscall number, multiple rules.
    socket_num = _resolve("socket")
    socketpair_num = _resolve("socketpair")
    # socketcall(2): the legacy multiplexer routes EVERY socket-API
    # call through one syscall whose real arguments live in a
    # user-memory array seccomp cannot dereference — on architectures
    # that retain it (s390x among the supported set) an un-filtered
    # socketcall would bypass every socket-argument rule below
    # (family allowlist, SOCK_RAW, protocol/type denies, the UDP
    # block, MSG_FASTOPEN). Resolves negative on arches without it
    # (x86_64/aarch64 never had the multiplexer wired for 64-bit
    # userspace); the install loop skips negative numbers, so the
    # rule below is a no-op there and load-bearing exactly where the
    # bypass exists.
    socketcall_num = _resolve("socketcall")
    connect_num = (_resolve("connect")
                   if unix_scope_export_sock is not None else -1)
    # ioctl — filter only specific cmd numbers (TIOCSTI for tty injection).
    # Most ioctls are legitimate (FIONBIO, TIOCGWINSZ, etc.); we only
    # reject the known-dangerous ones.
    ioctl_num = _resolve("ioctl")
    # send-path syscalls carrying a flags argument that can smuggle an
    # in-kernel connect (MSG_FASTOPEN): sendto(arg 3), sendmsg(arg 2),
    # sendmmsg(arg 3 — the call-level flags; per-message msg_hdr flags
    # do not carry MSG_FASTOPEN through the TFO path).
    send_flag_syscalls = [("sendto", _resolve("sendto"), 3),
                          ("sendmsg", _resolve("sendmsg"), 2),
                          ("sendmmsg", _resolve("sendmmsg"), 3)]
    # Broadcast-signal deny (pid == -1) — see _SIGNAL_BROADCAST_SYSCALLS.
    # Unconditional across profiles, debug/frida included: debuggers and
    # instrumentation signal specific pids, never every process on the
    # host, so no profile has a legitimate broadcast need.
    signal_broadcast_syscalls = [(name, _resolve(name))
                                 for name in _SIGNAL_BROADCAST_SYSCALLS]
    # Fileless-exec deny (deny_fd_exec): memfd_create wholesale +
    # execveat(AT_EMPTY_PATH). Resolved in the parent like everything
    # else; the child fail-closes if either is unresolved while the
    # deny was requested (same posture as block_udp's socket() check —
    # a requested control must not silently vanish).
    #
    # "frida" profile carve-out: memfd_create stays PERMITTED (the
    # execveat AT_EMPTY_PATH arm still installs). frida-core's agent
    # injection is memfd-based — frida_memory_file_descriptor_from_
    # bytes() memfd_creates the agent .so and the target dlopen-maps
    # it from /proc/self/fd (never an exec of the fd) — so the
    # wholesale memfd deny aborts every sandboxed spawn/attach at
    # injection time. See the docstring for why this is a consented
    # instrumentation capability, not a containment loss.
    # Chromium's shared-memory regions also use memfd_create. This admits
    # shared-memory allocation, not fd-based process execution: execveat's
    # AT_EMPTY_PATH deny remains installed, as do ptrace and perf denies.
    deny_memfd_create = deny_fd_exec and profile not in ("frida", "chromium")
    memfd_create_num = _resolve("memfd_create") if deny_memfd_create else -1
    execveat_num = _resolve("execveat") if deny_fd_exec else -1
    # SysV IPC deny keys on filesystem confinement (deny_sysv_ipc,
    # threaded from the Landlock fs-wall engagement by context.py) OR
    # the restricted-reads posture (deny_fd_exec — kept as a key so a
    # degraded untrusted lane whose wall collapsed still carries the
    # deny). See _SECCOMP_BLOCK_SYSV_IPC for the full rationale.
    sysv_ipc_syscalls: list[tuple[str, int]] = (
        [(name, _resolve(name)) for name in _SECCOMP_BLOCK_SYSV_IPC]
        if (deny_fd_exec or deny_sysv_ipc) else []
    )

    # socketpair(AF_UNIX, SOCK_DGRAM) is denied exactly when the
    # matching socket(AF_UNIX, SOCK_DGRAM) is denied: either AF_UNIX
    # is outside the family allowlist (default posture) or connect
    # scoping is engaged (AF_UNIX allowed but datagrams denied). A dgram
    # socketpair half accepts sendto/sendmsg with an EXPLICIT
    # destination address, so leaving socketpair unfiltered recreates
    # the destination-bearing datagram primitive those denies exist
    # to remove — without any connect(2) reaching the supervisor.
    # SOCK_STREAM / SOCK_SEQPACKET socketpair stays unfiltered in all
    # postures (see the rule-installation comment below).
    deny_unix_dgram_socketpair = (
        (profile != "frida" and not allow_unix_sockets)
        or unix_scope_export_sock is not None
    )

    # Gap 6: warn once per process when intended blocks silently skip
    # because the syscall isn't defined on this architecture. libseccomp
    # returns a negative value for unresolved names — RISC-V older cores
    # and some cross-compiled builds hit this for specific syscalls. We
    # name the missing ones so operators can decide if the gap is tolerable.
    # (socketpair() now carries the family-allowlist deny rules in
    # every posture, so an unresolved socketpair is always reported.)
    missing = [name for name, num in resolved_blocks if num < 0]
    if socket_num < 0:
        missing.append("socket")
    if ioctl_num < 0:
        missing.append("ioctl")
    if socketpair_num < 0:
        missing.append("socketpair")
    missing += [name for name, num, _arg in send_flag_syscalls
                if num < 0]
    missing += [name for name, num in signal_broadcast_syscalls
                if num < 0]
    if missing and state.warn_once("_seccomp_arch_missing_warned"):
        logger.warning(
            "Sandbox: seccomp could not resolve syscall(s) %s on this architecture — those blocks are NOT installed. Likely harmless on x86_64/aarch64 (this should be empty); investigate on other architectures if any entries appear.", missing
        )
    # Socket-family allowlist (see _SOCKET_FAMILY_ALLOWLIST_BASE):
    # deny-by-default on arg 0; type allowlist on arg 1 (see
    # _SOCKET_TYPE_ALLOWLIST — closes the AF_INET+SOCK_PACKET
    # kernel remap alongside SOCK_RAW). "frida"
    # profile: AF_UNIX joins the allowlist (frida-helper uses Unix
    # sockets for its internal IPC with the target process), exactly
    # like the mount-ns lane's allow_unix_sockets — no profile widens
    # the family set beyond that one trade.
    if profile == "frida" or allow_unix_sockets:
        socket_allowed_families: tuple[int, ...] = (
            _AF_UNIX, *_SOCKET_FAMILY_ALLOWLIST_BASE)
    else:
        socket_allowed_families = _SOCKET_FAMILY_ALLOWLIST_BASE
    socket_family_denies, socket_family_deny_floor = (
        _family_deny_rule_material(socket_allowed_families))
    socketpair_family_denies, socketpair_family_deny_floor = (
        _family_deny_rule_material(_SOCKETPAIR_FAMILY_ALLOWLIST))
    socket_type_denies = _SOCKET_TYPE_DENIES

    _os_write = os.write

    # Resolve libc.prctl in the parent so the child doesn't have to dlopen.
    # PR_SET_NO_NEW_PRIVS is a hard prerequisite for seccomp_load() unless
    # the caller has CAP_SYS_ADMIN. Landlock's preexec sets it when it's
    # configured; without Landlock (no writable_paths and no allowed_tcp_ports),
    # nobody set NNP and seccomp_load fails with EPERM — silently degrading
    # to "no seccomp" before this commit's fail-closed change at load,
    # and to a hard exit (126) afterwards. Either way the operator's
    # filter never installed. Set NNP unconditionally inside _apply_seccomp
    # so the filter installs regardless of whether Landlock ran. NNP is
    # one-way / idempotent: calling it twice (once from Landlock, once
    # from here) is a no-op.
    _libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6",
                        use_errno=True)
    _libc.prctl.restype = ctypes.c_int
    _libc.prctl.argtypes = [
        ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
        ctypes.c_ulong, ctypes.c_ulong,
    ]
    _PR_SET_NO_NEW_PRIVS = 38
    if profile == "rr":
        from ._rr_caps import make_capability_drop
        rr_drop = make_capability_drop(_libc)
    else:
        rr_drop = None

    def _apply_seccomp():
        try:
            if _libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
                _os_write(2, b"sandbox: prctl(PR_SET_NO_NEW_PRIVS) failed -- "
                             b"seccomp filter cannot be installed\n")
                os._exit(126)

            if rr_drop is not None:
                rr_drop()

            if metadata_number_filter is not None:
                # This independent layer precedes the library filter. A
                # failed installation aborts through the existing child fatal
                # handler; there is no audit/profile downgrade or retry.
                _install_key_metadata_number_filter(metadata_number_filter, _libc.prctl)

            ctx = lib.seccomp_init(_SCMP_ACT_ALLOW)
            if not ctx:
                # Fail-closed: was a bare `return`, which let the child
                # exec with NO seccomp filter despite the operator
                # asking for one. Match the policy at seccomp_load:
                # a security layer that the operator requested but
                # failed to install MUST NOT silently degrade.
                _os_write(2, b"sandbox: seccomp_init failed -- "
                             b"refusing to exec without filter\n")
                os._exit(126)
            try:
                # Explicitly set BADARCH = KILL_PROCESS. Current libseccomp
                # (2.5.x) defaults to KILL_PROCESS, but we've relied on
                # that implicitly — a future libseccomp release or a
                # patched build could silently weaken it to ALLOW. Setting
                # it explicitly makes the 32-bit-compat-arch protection
                # robust against supply-chain drift (int 0x80 / x32 / AArch32
                # syscalls arrive with arch != native and get killed rather
                # than falling through to the native filter rules).
                ret = lib.seccomp_attr_set(ctx, _SCMP_FLTATR_ACT_BADARCH,
                                          _SCMP_ACT_KILL_PROCESS)
                if ret < 0:
                    _os_write(2, b"sandbox: seccomp BADARCH attr_set failed -- "
                                 b"refusing to exec without filter\n")
                    os._exit(126)

                errno_eperm = 1  # EPERM
                # Audit mode: swap the deny action from ERRNO to TRACE.
                # Under TRACE, the kernel pauses on the offending syscall
                # and notifies our ptrace tracer (core/sandbox/tracer.py)
                # which logs the event and resumes the syscall. CRITICAL:
                # with no tracer attached, the kernel default for TRACE
                # is to SIGSYS the process — _spawn.py is responsible
                # for ensuring the tracer is attached BEFORE any traced
                # syscall fires.
                if audit_mode:
                    deny = _SCMP_ACT_TRACE(0)
                else:
                    deny = _SCMP_ACT_ERRNO(errno_eperm)
                # Escape primitives never downgrade to allow-and-log:
                # under audit mode the _AUDIT_HARD_DENY_SYSCALLS
                # subset (and the blocked tty ioctls below) keeps the
                # enforcement action while everything else in the
                # blocklist becomes trace-observable. See the constant
                # for the rationale + logging residual.
                hard_deny = _SCMP_ACT_ERRNO(errno_eperm)

                # Never turn these denies into audit/observe allow-and-log.
                def add_metadata_rule(action, number):
                    return lib.seccomp_rule_add_array(
                        ctx, action, number, 0, ctypes.POINTER(_ScmpArgCmp)())

                _add_key_metadata_rules(metadata_rules, add_metadata_rule)

                for name, num in resolved_blocks:
                    if num < 0:
                        # Unknown syscall on this arch — harmless to skip
                        continue
                    act = (hard_deny
                           if audit_mode and name in _AUDIT_HARD_DENY_SYSCALLS
                           else deny)
                    # rr supports a socket-transfer fallback when this
                    # optional kernel API is unavailable. Keep it denied;
                    # ENOSYS selects the fallback instead of an abort.
                    if profile == "rr" and name == "pidfd_getfd":
                        act = _SCMP_ACT_ERRNO(errno.ENOSYS)
                    null_args = ctypes.POINTER(_ScmpArgCmp)()
                    ret = lib.seccomp_rule_add_array(ctx, act, num, 0, null_args)
                    if ret < 0:
                        _os_write(2, b"sandbox: seccomp add_rule failed -- "
                                     b"refusing to exec without filter\n")
                        os._exit(126)

                if rr_perf_num >= 0:
                    # perf_event_open(attr, pid, cpu, group_fd, flags).
                    # Only nonnegative canonical pid values and cpu == -1
                    # (per-task, not per-CPU) are accepted. Linux truncates
                    # cpu to int; inspect its LOW 32 bits so both zero- and
                    # sign-extended -1 work without high-bit bypasses.
                    # Each zero bit denies independently: default ALLOW
                    # plus deny rules cannot express masked inequality.
                    checks = [_ScmpArgCmp(arg=1, op=_SCMP_CMP_GE,
                                          datum_a=0x80000000, datum_b=0),
                              _ScmpArgCmp(arg=4, op=_SCMP_CMP_MASKED_EQ,
                                          datum_a=4, datum_b=4)]
                    checks += [_ScmpArgCmp(arg=2, op=_SCMP_CMP_MASKED_EQ,
                                           datum_a=1 << bit, datum_b=0)
                               for bit in range(32)]
                    for check in checks:
                        ret = lib.seccomp_rule_add_array(
                            ctx, hard_deny, rr_perf_num, 1, ctypes.byref(check))
                        if ret < 0:
                            _os_write(2, b"sandbox: rr perf rule failed -- refusing exec\n")
                            os._exit(126)

                # Audit-mode-only extras: open/openat/connect get the
                # TRACE action so the tracer logs every file path and
                # connect attempt for b3 coverage. Skipped under
                # enforcement (these aren't blocked at the seccomp
                # layer in any non-audit profile).
                if audit_mode:
                    trace_act = _SCMP_ACT_TRACE(0)
                    for name, num in audit_extra:
                        if num < 0:
                            continue
                        null_args = ctypes.POINTER(_ScmpArgCmp)()
                        ret = lib.seccomp_rule_add_array(
                            ctx, trace_act, num, 0, null_args,
                        )
                        if ret < 0:
                            _os_write(2, b"sandbox: seccomp audit rule failed -- "
                                         b"refusing to exec without filter\n")
                            os._exit(126)

                # Namespace creation (block_ns_creation) — see the
                # docstring. Per-flag MASKED_EQ rules so unshare(0)/
                # clone without CLONE_NEW* stay usable (fork, threads);
                # setns has no legitimate in-sandbox caller and is
                # denied whole; clone3's flags hide in a user-memory
                # struct, so it returns ENOSYS and callers fall back
                # to the filterable clone. hard_deny: an escape
                # primitive never downgrades to allow-and-log.
                if block_ns_creation and ns_syscall_nums:
                    _errno_enosys = 38
                    for _name, _fl in _CLONE_NS_FLAGS.items():
                        # Chromium builds its renderer sandbox inside the outer
                        # jail. Retain mount/IPC/UTS/cgroup/time namespace denies,
                        # setns, clone3->ENOSYS and execveat AT_EMPTY_PATH denies.
                        # Landlock rules and NO_NEW_PRIVS survive nested userns.
                        if profile == "chromium" and _name in ("NEWUSER", "NEWPID", "NEWNET"):
                            continue
                        for _sysname in ("unshare", "clone"):
                            _num = ns_syscall_nums.get(_sysname, -1)
                            if _num < 0:
                                continue
                            arg = _ScmpArgCmp(arg=0,
                                              op=_SCMP_CMP_MASKED_EQ,
                                              datum_a=_fl, datum_b=_fl)
                            arg_arr = (_ScmpArgCmp * 1)(arg)
                            ret = lib.seccomp_rule_add_array(
                                ctx, hard_deny, _num, 1, arg_arr,
                            )
                            if ret < 0:
                                _os_write(2, b"sandbox: seccomp ns-creation rule "
                                             b"failed -- refusing to exec "
                                             b"without filter\n")
                                os._exit(126)
                    # CLONE_UNTRACED — kernel-reserved flag that hides
                    # the clone from an attached ptrace tracer (see
                    # the _CLONE_UNTRACED constant). Same MASKED_EQ
                    # construction as the CLONE_NEW* rules above (the
                    # mask IS the flag bit, so any flag combination —
                    # high-bit garnish included — matches); clone(2)
                    # only — unshare takes no thread-creation flags
                    # and clone3 is blanket-ENOSYS below. hard_deny:
                    # blinding the audit tracer is an escape from
                    # observability, never observable-then-harmless.
                    # No profile carve-out — no userspace caller,
                    # chromium's nested sandbox included, legitimately
                    # passes a kernel-reserved flag.
                    _cl = ns_syscall_nums.get("clone", -1)
                    if _cl >= 0:
                        arg = _ScmpArgCmp(arg=0,
                                          op=_SCMP_CMP_MASKED_EQ,
                                          datum_a=_CLONE_UNTRACED,
                                          datum_b=_CLONE_UNTRACED)
                        arg_arr = (_ScmpArgCmp * 1)(arg)
                        ret = lib.seccomp_rule_add_array(
                            ctx, hard_deny, _cl, 1, arg_arr,
                        )
                        if ret < 0:
                            _os_write(2, b"sandbox: seccomp "
                                         b"CLONE_UNTRACED rule failed"
                                         b" -- refusing to exec "
                                         b"without filter\n")
                            os._exit(126)
                    _sn = ns_syscall_nums.get("setns", -1)
                    if _sn >= 0:
                        null_args = ctypes.POINTER(_ScmpArgCmp)()
                        ret = lib.seccomp_rule_add_array(
                            ctx, hard_deny, _sn, 0, null_args,
                        )
                        if ret < 0:
                            _os_write(2, b"sandbox: seccomp setns rule failed"
                                         b" -- refusing to exec without filter\n")
                            os._exit(126)
                    _c3 = ns_syscall_nums.get("clone3", -1)
                    if _c3 >= 0:
                        null_args = ctypes.POINTER(_ScmpArgCmp)()
                        ret = lib.seccomp_rule_add_array(
                            ctx, _SCMP_ACT_ERRNO(_errno_enosys), _c3, 0,
                            null_args,
                        )
                        if ret < 0:
                            _os_write(2, b"sandbox: seccomp clone3 rule failed"
                                         b" -- refusing to exec without filter\n")
                            os._exit(126)

                # Fileless-exec deny (deny_fd_exec — see the docstring
                # for the full rationale). memfd_create: wholesale,
                # no argument comparators (argument gating is unsound
                # here). execveat: MASKED_EQ on the flags argument —
                # any flag combination containing AT_EMPTY_PATH is the
                # fd-exec spelling; path-carrying calls don't match.
                # hard_deny on both: escape-primitive class, never
                # downgrades to allow-and-log under audit mode.
                if deny_fd_exec:
                    if ((deny_memfd_create and memfd_create_num < 0)
                            or execveat_num < 0):
                        # Requested control unresolvable on this arch —
                        # fail-closed like block_udp's socket() check.
                        _os_write(2, b"sandbox: seccomp fd-exec deny "
                                     b"requested but memfd_create/execveat "
                                     b"unresolved -- refusing to exec "
                                     b"without filter\n")
                        os._exit(126)
                    # memfd rule skipped exactly on the frida-profile
                    # carve-out (deny_memfd_create False); the
                    # execveat AT_EMPTY_PATH rule below installs for
                    # every deny_fd_exec build.
                    if deny_memfd_create:
                        null_args = ctypes.POINTER(_ScmpArgCmp)()
                        ret = lib.seccomp_rule_add_array(
                            ctx, hard_deny, memfd_create_num, 0, null_args,
                        )
                        if ret < 0:
                            _os_write(2, b"sandbox: seccomp memfd_create "
                                         b"rule failed -- refusing to exec "
                                         b"without filter\n")
                            os._exit(126)
                    _ev = _ScmpArgCmp(arg=4, op=_SCMP_CMP_MASKED_EQ,
                                      datum_a=_AT_EMPTY_PATH,
                                      datum_b=_AT_EMPTY_PATH)
                    _ev_arr = (_ScmpArgCmp * 1)(_ev)
                    ret = lib.seccomp_rule_add_array(
                        ctx, hard_deny, execveat_num, 1, _ev_arr,
                    )
                    if ret < 0:
                        _os_write(2, b"sandbox: seccomp execveat "
                                     b"AT_EMPTY_PATH rule failed -- "
                                     b"refusing to exec without filter\n")
                        os._exit(126)

                # SysV IPC family — filesystem-confined and
                # restricted-reads postures (deny_sysv_ipc /
                # deny_fd_exec; see _SECCOMP_BLOCK_SYSV_IPC).
                # hard_deny: cross-process
                # shared-memory / message-queue / semaphore access
                # against the host IPC namespace is an escape
                # primitive, never observable-then-harmless under
                # audit mode. Negative resolutions are skipped, not
                # warned: every arch keeps exactly one of the two
                # spellings (direct syscalls vs the legacy `ipc`
                # multiplexer), and the resolvable one carries the
                # deny.
                for _si_name, _si_num in sysv_ipc_syscalls:
                    if _si_num < 0:
                        continue
                    _si_count = 0
                    _si_args = ctypes.POINTER(_ScmpArgCmp)()
                    if (private_sysv_shm
                            and _si_name in _SECCOMP_PRIVATE_SYSV_SHM):
                        _si_zero = _SECCOMP_PRIVATE_SYSV_SHM[_si_name]
                        if _si_zero is None:
                            continue
                        # Deny unless the argument is exactly zero. The
                        # compare is 64-bit, so junk in the upper half of
                        # an int argument is refused, never admitted.
                        _si_count = 1
                        _si_args = (_ScmpArgCmp * 1)(_ScmpArgCmp(
                            arg=_si_zero, op=_SCMP_CMP_NE,
                            datum_a=0, datum_b=0))
                    ret = lib.seccomp_rule_add_array(
                        ctx, hard_deny, _si_num, _si_count, _si_args,
                    )
                    if ret < 0:
                        _os_write(2, b"sandbox: seccomp SysV IPC rule"
                                     b" failed -- refusing to exec"
                                     b" without filter\n")
                        os._exit(126)

                # socketcall(2) — deny the legacy multiplexer with
                # ENOSYS wherever the arch defines it (see the
                # resolution comment in the parent). Its call number
                # is arg 0 but the real socket()/connect()/sendto()
                # arguments sit in a user-memory array no BPF filter
                # can dereference, so argument-scoped filtering is
                # impossible by construction — the only sound options
                # are deny or blanket-allow, and blanket-allow would
                # let a multiplexed socket() bypass every rule below.
                # ENOSYS rather than EPERM, same treatment as clone3:
                # libcs built for modern kernels use the direct
                # socket syscalls (wired on s390 since kernel 4.3),
                # and a caller that probes socketcall first treats
                # ENOSYS as "multiplexer absent" and falls back to
                # the direct, filterable spellings where every rule
                # below applies. Unconditional across profiles and
                # hard (never TRACE) under audit mode: a multiplexed
                # socket call must never be more permissive than the
                # direct one it wraps.
                if socketcall_num >= 0:
                    _errno_enosys_sc = 38
                    null_args = ctypes.POINTER(_ScmpArgCmp)()
                    ret = lib.seccomp_rule_add_array(
                        ctx, _SCMP_ACT_ERRNO(_errno_enosys_sc),
                        socketcall_num, 0, null_args,
                    )
                    if ret < 0:
                        _os_write(2, b"sandbox: seccomp socketcall rule"
                                     b" failed -- refusing to exec"
                                     b" without filter\n")
                        os._exit(126)

                # socket() family allowlist, deny-by-default — one
                # MASKED_EQ rule per non-allowlisted family below the
                # allowlist ceiling, then one GE rule at the ceiling
                # (see _family_deny_rule_material). MASKED_EQ on the
                # low 32 bits, not EQ: the kernel truncates the
                # family to int, so EQ misses `fam | 1<<32` while the
                # kernel still sees `fam`. The GE compare reads the
                # raw 64-bit register, so every value at or above the
                # ceiling — unknown future families and garnished
                # spellings included — is denied without enumeration.
                # hard_deny (not deny): the socket-argument rules are
                # escape primitives (docker.sock via AF_UNIX on
                # Landlock-only hosts, host-traffic sniffing via
                # AF_PACKET/SOCK_RAW, kernel-internal transports like
                # AF_SMC/AF_RXRPC) and must NOT downgrade to
                # allow-and-log under audit mode — see the
                # _AUDIT_HARD_DENY_SYSCALLS rationale.
                if socket_num >= 0:
                    for fam in socket_family_denies:
                        arg = _ScmpArgCmp(arg=0, op=_SCMP_CMP_MASKED_EQ,
                                          datum_a=_ARG32_MASK, datum_b=fam)
                        arg_arr = (_ScmpArgCmp * 1)(arg)
                        ret = lib.seccomp_rule_add_array(
                            ctx, hard_deny, socket_num, 1, arg_arr,
                        )
                        if ret < 0:
                            _os_write(2, b"sandbox: seccomp socket family rule failed"
                                         b" -- refusing to exec without filter\n")
                            os._exit(126)
                    arg = _ScmpArgCmp(arg=0, op=_SCMP_CMP_GE,
                                      datum_a=socket_family_deny_floor,
                                      datum_b=0)
                    arg_arr = (_ScmpArgCmp * 1)(arg)
                    ret = lib.seccomp_rule_add_array(
                        ctx, hard_deny, socket_num, 1, arg_arr,
                    )
                    if ret < 0:
                        _os_write(2, b"sandbox: seccomp socket family rule failed"
                                     b" -- refusing to exec without filter\n")
                        os._exit(126)

                    # socket() type allowlist, deny-by-default — one
                    # MASKED_EQ rule per non-allowlisted type value
                    # (see _SOCKET_TYPE_ALLOWLIST: only SOCK_STREAM /
                    # SOCK_DGRAM / SOCK_SEQPACKET survive; SOCK_RAW,
                    # SOCK_PACKET — which the kernel remaps to a live
                    # AF_PACKET socket past the family allowlist —
                    # SOCK_RDM and every unassigned value get EPERM).
                    # Argument 1 is type with optional SOCK_NONBLOCK/
                    # SOCK_CLOEXEC bits; MASKED_EQ with the kernel's
                    # SOCK_TYPE_MASK (0xf) matches bare and
                    # flag-garnished spellings alike, and bounds the
                    # axis to 0..15 so the complement enumeration is
                    # total. Raw sockets also require CAP_NET_RAW on
                    # the host, but the sandbox's own userns grants
                    # that over its netns — the type rules are a
                    # primary control, not belt-and-braces. Lives
                    # alongside the other socket() rules (depends on
                    # socket_num, not ioctl_num).
                    for sock_type in socket_type_denies:
                        arg = _ScmpArgCmp(arg=1, op=_SCMP_CMP_MASKED_EQ,
                                          datum_a=_SOCK_TYPE_MASK,
                                          datum_b=sock_type)
                        arg_arr = (_ScmpArgCmp * 1)(arg)
                        ret = lib.seccomp_rule_add_array(
                            ctx, hard_deny, socket_num, 1, arg_arr,
                        )
                        if ret < 0:
                            _os_write(2, b"sandbox: seccomp socket type rule"
                                         b" failed -- refusing to exec"
                                         b" without filter\n")
                            os._exit(126)

                    # Kernel-bypass stream transports — see the
                    # _IPPROTO_SCTP constant block for the full
                    # rationale (SCTP dodges Landlock's TCP-only port
                    # rules and its CONNECTX setsockopt dodges the
                    # connect-notify supervisor; DCCP/MPTCP share the
                    # not-IPPROTO_TCP gap). Unconditional and
                    # hard_deny: escape-primitive class, must not
                    # downgrade to allow-and-log under audit mode.
                    # (a) protocol-argument denies, family-agnostic:
                    # MASKED_EQ low-32 on arg 2 for the same
                    # high-bit-set reason as the family rules.
                    for proto in (_IPPROTO_SCTP, _IPPROTO_DCCP,
                                  _IPPROTO_MPTCP, _IPPROTO_SMC):
                        arg = _ScmpArgCmp(arg=2, op=_SCMP_CMP_MASKED_EQ,
                                          datum_a=_ARG32_MASK,
                                          datum_b=proto)
                        arg_arr = (_ScmpArgCmp * 1)(arg)
                        ret = lib.seccomp_rule_add_array(
                            ctx, hard_deny, socket_num, 1, arg_arr,
                        )
                        if ret < 0:
                            _os_write(2, b"sandbox: seccomp SCTP-family "
                                         b"protocol rule failed -- refusing"
                                         b" to exec without filter\n")
                            os._exit(126)
                    # (b) type-argument denies on AF_INET/AF_INET6:
                    # socket(AF_INET, SOCK_SEQPACKET, 0) defaults to
                    # SCTP and socket(AF_INET, SOCK_DCCP, 0) to DCCP,
                    # so a zero protocol argument would dodge (a).
                    # Family-scoped: AF_UNIX SOCK_SEQPACKET (legit
                    # IPC) is untouched.
                    for fam in (_AF_INET, _AF_INET6):
                        for sock_type in (_SOCK_SEQPACKET, _SOCK_DCCP):
                            args = (_ScmpArgCmp * 2)(
                                _ScmpArgCmp(arg=0, op=_SCMP_CMP_MASKED_EQ,
                                            datum_a=_ARG32_MASK,
                                            datum_b=fam),
                                _ScmpArgCmp(arg=1, op=_SCMP_CMP_MASKED_EQ,
                                            datum_a=_SOCK_TYPE_MASK,
                                            datum_b=sock_type),
                            )
                            ret = lib.seccomp_rule_add_array(
                                ctx, hard_deny, socket_num, 2, args,
                            )
                            if ret < 0:
                                _os_write(2, b"sandbox: seccomp SCTP-family"
                                             b" type rule failed -- "
                                             b"refusing to exec without "
                                             b"filter\n")
                                os._exit(126)

                # AF_UNIX connect scoping (enforcement only): route
                # every connect(2) to the parent-side supervisor via
                # SCMP_ACT_NOTIFY. The supervisor executes the connect
                # on the child's behalf (see _unix_scope.py), so no
                # TOCTOU-prone CONTINUE is ever issued. Also deny
                # socket(AF_UNIX, SOCK_DGRAM): datagram
                # sendto-with-address would bypass the connect
                # chokepoint entirely, and nothing sandboxed needs
                # unix datagrams (forkserver and Rust's spawn plumbing
                # are SOCK_STREAM / socketpair).
                if unix_scope_export_sock is not None:
                    if connect_num < 0:
                        _os_write(2, b"sandbox: seccomp connect scoping "
                                     b"requested but connect() is "
                                     b"unresolved -- refusing to exec\n")
                        os._exit(126)
                    null_args = ctypes.POINTER(_ScmpArgCmp)()
                    ret = lib.seccomp_rule_add_array(
                        ctx, _SCMP_ACT_NOTIFY, connect_num, 0, null_args,
                    )
                    if ret < 0:
                        _os_write(2, b"sandbox: seccomp connect NOTIFY "
                                     b"rule failed -- refusing to exec\n")
                        os._exit(126)
                    if socket_num >= 0:
                        args = (_ScmpArgCmp * 2)(
                            _ScmpArgCmp(arg=0, op=_SCMP_CMP_MASKED_EQ,
                                        datum_a=_ARG32_MASK,
                                        datum_b=_AF_UNIX),
                            _ScmpArgCmp(arg=1, op=_SCMP_CMP_MASKED_EQ,
                                        datum_a=_SOCK_TYPE_MASK,
                                        datum_b=_SOCK_DGRAM),
                        )
                        ret = lib.seccomp_rule_add_array(
                            ctx, deny, socket_num, 2, args,
                        )
                        if ret < 0:
                            _os_write(2, b"sandbox: seccomp AF_UNIX DGRAM"
                                         b" rule failed -- refusing to "
                                         b"exec\n")
                            os._exit(126)

                # UDP block — only when proxy mode is active. We can't
                # filter on (family, type) simultaneously in a single
                # rule (libseccomp's scmp_rule_add takes multiple arg
                # comparators but they're AND'd, so we'd need one rule
                # per (family, type) combination — which is exactly
                # what we do). Rejects AF_INET/AF_INET6 + SOCK_DGRAM.
                # Datagram sockets of other families are covered by
                # the family allowlist above: only AF_UNIX (per
                # profile) survives it, so a family with a
                # kernel-internal INET transport (AF_RXRPC was the
                # live member under the old denylist) is denied by
                # construction rather than by enumeration.
                if block_udp and socket_num < 0:
                    # Fail-closed: caller asked for proxy-mode UDP block
                    # but we can't install the rule (socket() syscall
                    # unresolved on this arch). Silently skipping would
                    # let DNS/UDP exfil through despite the operator
                    # selecting the hardened mode.
                    _os_write(2, b"sandbox: seccomp block_udp requested but "
                                 b"socket() syscall unresolved -- refusing to "
                                 b"exec without UDP filter\n")
                    os._exit(126)
                if block_udp and socket_num >= 0:
                    for fam in (_AF_INET, _AF_INET6):
                        # arg 1 is type | flags (SOCK_CLOEXEC / SOCK_NONBLOCK).
                        # Use MASKED_EQ with SOCK_TYPE_MASK (0xf) so
                        # `SOCK_DGRAM | SOCK_CLOEXEC` (524290) and
                        # `SOCK_DGRAM | SOCK_NONBLOCK` (2050) both match the
                        # block — exact equality misses both common variants.
                        args = (_ScmpArgCmp * 2)(
                            # MASKED_EQ low-32 on the family — see the
                            # blocked-family rules above for why EQ is
                            # bypassable via high-bit-set values.
                            _ScmpArgCmp(arg=0, op=_SCMP_CMP_MASKED_EQ,
                                        datum_a=_ARG32_MASK, datum_b=fam),
                            _ScmpArgCmp(arg=1, op=_SCMP_CMP_MASKED_EQ,
                                        datum_a=_SOCK_TYPE_MASK,
                                        datum_b=_SOCK_DGRAM),
                        )
                        # hard_deny: the UDP block is an operator-
                        # selected exfil control (proxy mode) — it
                        # must not void under audit mode either.
                        ret = lib.seccomp_rule_add_array(
                            ctx, hard_deny, socket_num, 2, args,
                        )
                        if ret < 0:
                            _os_write(2, b"sandbox: seccomp UDP block rule failed"
                                         b" -- refusing to exec without filter\n")
                            os._exit(126)

                # socketpair() family allowlist — same deny-by-default
                # construction as socket() above, AF_UNIX-only in
                # every posture (see _SOCKETPAIR_FAMILY_ALLOWLIST:
                # the kernel implements socketpair for non-UNIX
                # families too — AF_TIPC — and a connected non-UNIX
                # pair half takes destination-bearing sendto/sendmsg,
                # recreating the primitive the socket() family denies
                # remove without any socket(2) reaching the filter).
                if socketpair_num >= 0:
                    for fam in socketpair_family_denies:
                        arg = _ScmpArgCmp(arg=0, op=_SCMP_CMP_MASKED_EQ,
                                          datum_a=_ARG32_MASK,
                                          datum_b=fam)
                        arg_arr = (_ScmpArgCmp * 1)(arg)
                        ret = lib.seccomp_rule_add_array(
                            ctx, hard_deny, socketpair_num, 1, arg_arr,
                        )
                        if ret < 0:
                            _os_write(2, b"sandbox: seccomp socketpair"
                                         b" family rule failed -- refusing"
                                         b" to exec without filter\n")
                            os._exit(126)
                    arg = _ScmpArgCmp(arg=0, op=_SCMP_CMP_GE,
                                      datum_a=socketpair_family_deny_floor,
                                      datum_b=0)
                    arg_arr = (_ScmpArgCmp * 1)(arg)
                    ret = lib.seccomp_rule_add_array(
                        ctx, hard_deny, socketpair_num, 1, arg_arr,
                    )
                    if ret < 0:
                        _os_write(2, b"sandbox: seccomp socketpair"
                                     b" family rule failed -- refusing"
                                     b" to exec without filter\n")
                        os._exit(126)
                    # socketpair() type allowlist — same deny-by-
                    # default construction as socket() above. The
                    # family allowlist already refuses AF_INET
                    # socketpair (so the SOCK_PACKET remap cannot
                    # fire through this entry today), but the remap
                    # runs in the SHARED __sock_create path both
                    # syscalls use — constraining the axis here too
                    # keeps the pair of entry points symmetric so a
                    # future family-allowlist widening cannot
                    # silently reopen a type-level hole.
                    for sock_type in socket_type_denies:
                        arg = _ScmpArgCmp(arg=1, op=_SCMP_CMP_MASKED_EQ,
                                          datum_a=_SOCK_TYPE_MASK,
                                          datum_b=sock_type)
                        arg_arr = (_ScmpArgCmp * 1)(arg)
                        ret = lib.seccomp_rule_add_array(
                            ctx, hard_deny, socketpair_num, 1, arg_arr,
                        )
                        if ret < 0:
                            _os_write(2, b"sandbox: seccomp socketpair"
                                         b" type rule failed -- refusing"
                                         b" to exec without filter\n")
                            os._exit(126)

                # socketpair(AF_UNIX): only the SOCK_DGRAM shape is
                # additionally filtered (conditionally — see
                # deny_unix_dgram_socketpair). SOCK_STREAM /
                # SOCK_SEQPACKET AF_UNIX socketpair is DELIBERATELY
                # left alone: it returns two already-connected
                # sockets with NO external address — the "peer" is
                # the other half of the pair — and blocking it breaks
                # Rust's std::process::Command (AF_UNIX socketpair
                # for fork+exec error reporting) and Python
                # multiprocessing. The DGRAM shape is different: Linux
                # permits sendto/sendmsg with an EXPLICIT destination
                # on a connected dgram socket, so a dgram socketpair
                # half can address any reachable pathname/abstract
                # dgram socket directly — recreating the primitive the
                # socket(AF_UNIX, SOCK_DGRAM) denies exist to remove,
                # with no connect(2) ever reaching the supervisor.
                # MASKED_EQ with SOCK_TYPE_MASK on arg 1 so
                # SOCK_CLOEXEC / SOCK_NONBLOCK flag bits can't dodge
                # the rule; MASKED_EQ low-32 on the family (arg 0) for
                # the same reason as the socket() family rules.
                # hard_deny: same escape-primitive rationale as the
                # socket()-argument rules — this must not downgrade to
                # allow-and-log under audit mode.
                if deny_unix_dgram_socketpair and socketpair_num >= 0:
                    args = (_ScmpArgCmp * 2)(
                        _ScmpArgCmp(arg=0, op=_SCMP_CMP_MASKED_EQ,
                                    datum_a=_ARG32_MASK,
                                    datum_b=_AF_UNIX),
                        _ScmpArgCmp(arg=1, op=_SCMP_CMP_MASKED_EQ,
                                    datum_a=_SOCK_TYPE_MASK,
                                    datum_b=_SOCK_DGRAM),
                    )
                    ret = lib.seccomp_rule_add_array(
                        ctx, hard_deny, socketpair_num, 2, args,
                    )
                    if ret < 0:
                        _os_write(2, b"sandbox: seccomp socketpair DGRAM"
                                     b" rule failed -- refusing to exec"
                                     b" without filter\n")
                        os._exit(126)

                # MSG_FASTOPEN on the send path: TCP Fast Open performs
                # the connect IN-KERNEL inside sendto/sendmsg — no
                # connect(2) is ever issued, so neither the connect-
                # scoping supervisor nor Landlock CONNECT_TCP evaluates,
                # and a child under allowed_tcp_ports could open (and
                # deliver data on) a TCP connection to any host:port.
                # Nothing in RAPTOR's tool population legitimately uses
                # client-side TFO (a reconnect-latency micro-
                # optimisation), so the flag is denied wholesale for
                # sandboxed children rather than policied per-address.
                # MASKED_EQ on the flag bit alone: any flag combination
                # (or high-bit garnish) containing MSG_FASTOPEN matches.
                # hard_deny: same escape-primitive rationale as the
                # socket()-argument rules — this must not downgrade to
                # allow-and-log under audit mode.
                for _sf_name, _sf_num, _sf_arg in send_flag_syscalls:
                    if _sf_num < 0:
                        continue
                    _sf = _ScmpArgCmp(arg=_sf_arg,
                                      op=_SCMP_CMP_MASKED_EQ,
                                      datum_a=_MSG_FASTOPEN,
                                      datum_b=_MSG_FASTOPEN)
                    _sf_arr = (_ScmpArgCmp * 1)(_sf)
                    ret = lib.seccomp_rule_add_array(
                        ctx, hard_deny, _sf_num, 1, _sf_arr,
                    )
                    if ret < 0:
                        _os_write(2, b"sandbox: seccomp MSG_FASTOPEN rule"
                                     b" failed -- refusing to exec"
                                     b" without filter\n")
                        os._exit(126)

                for number, argument, value in process_rules:
                    # Also refuses a value with set upper bits, which the kernel ignores.
                    check = (_ScmpArgCmp * 1)(_ScmpArgCmp(
                        arg=argument, op=_SCMP_CMP_NE, datum_a=value, datum_b=0))
                    if lib.seccomp_rule_add_array(ctx, hard_deny, number, 1, check) < 0:
                        _os_write(2, b"sandbox: seccomp process rule failed -- "
                                     b"refusing to exec without filter\n")
                        os._exit(126)

                # Broadcast-signal deny — kill(-1, sig) and
                # rt_sigqueueinfo(-1, ...) get EPERM in every profile
                # (see _SIGNAL_BROADCAST_SYSCALLS for the threat and
                # the not-denied neighbours). MASKED_EQ on the low 32
                # bits of the pid argument (arg 0): the kernel reads a
                # 32-bit pid_t, so this matches the sign-extended libc
                # spelling and zero-extended raw-syscall garnish alike
                # while leaving every non-broadcast pid — positive,
                # 0 (own group), negative pgids — completely unfiltered.
                # hard_deny: a broadcast SIGKILL/SIGSTOP against the
                # operator's session is not observable-then-harmless —
                # allow-and-log under audit mode would execute the nuke
                # while recording it (same class as TIOCSTI).
                for _sb_name, _sb_num in signal_broadcast_syscalls:
                    if _sb_num < 0:
                        continue
                    arg = _ScmpArgCmp(arg=0, op=_SCMP_CMP_MASKED_EQ,
                                      datum_a=_ARG32_MASK,
                                      datum_b=_PID_BROADCAST_LOW32)
                    arg_arr = (_ScmpArgCmp * 1)(arg)
                    ret = lib.seccomp_rule_add_array(
                        ctx, hard_deny, _sb_num, 1, arg_arr,
                    )
                    if ret < 0:
                        _os_write(2, b"sandbox: seccomp signal-broadcast"
                                     b" rule failed -- refusing to exec"
                                     b" without filter\n")
                        os._exit(126)

                # ioctl(fd, <cmd>, ...) — filter by cmd argument (arg 1).
                # Blocks tty-input injection (TIOCSTI) and two other tty
                # ioctls Docker's default profile rejects (TIOCCONS,
                # TIOCSCTTY). Most ioctl cmds are legitimate (FIONBIO,
                # TIOCGWINSZ, FIONREAD, etc.) — we only filter the
                # known-dangerous list, one rule per cmd value.
                # hard_deny (not deny): these stay ERRNO under audit
                # mode too — TIOCSTI queues keystrokes into the
                # operator's shell; allow-and-log would execute the
                # injection while recording it.
                if ioctl_num >= 0:
                    for cmd_val in _BLOCKED_IOCTL_CMDS:
                        # MASKED_EQ low-32 on cmd — the kernel reads
                        # an unsigned int, so EQ misses
                        # `TIOCSTI | 1<<32` (see _ARG32_MASK).
                        arg = _ScmpArgCmp(arg=1, op=_SCMP_CMP_MASKED_EQ,
                                          datum_a=_ARG32_MASK,
                                          datum_b=cmd_val)
                        arg_arr = (_ScmpArgCmp * 1)(arg)
                        ret = lib.seccomp_rule_add_array(
                            ctx, hard_deny, ioctl_num, 1, arg_arr,
                        )
                        if ret < 0:
                            _os_write(2, b"sandbox: seccomp ioctl rule failed -- "
                                         b"refusing to exec without filter\n")
                            os._exit(126)

                ret = lib.seccomp_load(ctx)
                if ret >= 0 and unix_scope_export_sock is not None:
                    # Ship the notify fd to the parent supervisor.
                    # From this instant every connect(2) in this
                    # process blocks until supervised — fail-closed if
                    # the export cannot happen (an unsupervised NOTIFY
                    # filter would hang the child forever instead).
                    _nfd = lib.seccomp_notify_fd(ctx)
                    if _nfd < 0:
                        _os_write(2, b"sandbox: seccomp_notify_fd failed"
                                     b" -- refusing to exec\n")
                        os._exit(126)
                    try:
                        # array/socket are imported at MODULE level —
                        # deliberately not here. This block runs in the
                        # post-fork spawn child, and `import` post-fork
                        # is doubly unsafe: (a) the parent is threaded
                        # (unix-scope receiver, proxy lanes), so import
                        # machinery state can be mid-flight at fork;
                        # (b) by this point the child has pivoted into
                        # the sandbox root — an interpreter whose
                        # stdlib lives OUTSIDE the bound system dirs
                        # (hostedtoolcache/uv-managed builds under
                        # /opt or $HOME) cannot load a not-yet-cached
                        # module from the filesystem at all, and the
                        # resulting ImportError aborted the run as an
                        # anonymous "seccomp enforcement failed".
                        _array = array
                        _socket = socket
                        # Pin the private-tmpfs device ids NOW — after
                        # setup_mount_ns (step 9) and before the target
                        # ever runs — and ship them with the notify fd.
                        # The supervisor treats this pinned set as the
                        # ONLY private-tmpfs identity evidence: a
                        # live re-resolution of the child's /tmp would
                        # follow whatever the target later bind-mounts
                        # there (mount(2) is deliberately unblocked at
                        # the seccomp layer and pre-6.15 Landlock does
                        # not freeze mount topology), letting the
                        # shared rw output bind classify as private.
                        # Payload: b"F2" + 1-byte count + count
                        # little-endian u64 device ids. os.stat only —
                        # fork-safe (see the module contract).
                        _devs = bytearray()
                        _ndev = 0
                        for _tp in (b"/tmp", b"/run", b"/dev/shm"):
                            try:
                                _sd = os.stat(_tp).st_dev
                            except OSError:
                                continue
                            _devs += _sd.to_bytes(8, "little")
                            _ndev += 1
                        unix_scope_export_sock.sendmsg(
                            [b"F2" + _ndev.to_bytes(1, "little")
                             + bytes(_devs)],
                            [(_socket.SOL_SOCKET, _socket.SCM_RIGHTS,
                              _array.array("i", [_nfd]))],
                        )
                        unix_scope_export_sock.close()
                        os.close(_nfd)
                    except OSError:
                        _os_write(2, b"sandbox: seccomp notify fd export "
                                     b"failed -- refusing to exec\n")
                        os._exit(126)
                if ret < 0:
                    # Fail-closed (was: write to stderr + continue,
                    # which silently fails OPEN — child execs without
                    # seccomp despite operator running --sandbox full).
                    # Match Landlock's posture: a security layer that
                    # the operator asked for but fails to install MUST
                    # NOT silently degrade enforcement.
                    _os_write(2, b"sandbox: seccomp_load failed -- "
                                 b"refusing to exec without filter\n")
                    os._exit(126)
            finally:
                lib.seccomp_release(ctx)
        except BaseException as _exc:  # noqa: BLE001 — fail-closed: abort child on ANY install error
            # Fail-closed on any unexpected exception -- same reason.
            # BaseException so SystemExit / KeyboardInterrupt also
            # route through the safe-exit path rather than letting
            # the child continue with no seccomp. Name the exception in
            # the one-line reason: this catch-all used to swallow it,
            # which made a runner-only install failure undiagnosable
            # from CI logs (the child is post-fork — stderr is the only
            # channel out). repr() only — no traceback machinery in a
            # dying fork child.
            try:
                _detail = repr(_exc)[:200].encode("utf-8", "replace")
            except BaseException:  # noqa: BLE001 — diagnostics must never mask the fail-closed exit
                _detail = b"<unprintable>"
            _os_write(2, b"sandbox: seccomp enforcement failed (%s) -- "
                         b"refusing to exec without filter\n" % _detail)
            os._exit(126)

    return _apply_seccomp
