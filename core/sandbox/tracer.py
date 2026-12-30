"""Ptrace tracer subprocess for `--audit` mode.

Spawned by the sandbox parent when audit mode is engaged. Attaches via
PTRACE_SEIZE to the sandboxed child, listens for SECCOMP_RET_TRACE
events (set up by core/sandbox/seccomp.py's audit_mode filter), reads
the offending syscall via PTRACE_GETREGSET, and writes a structured
JSONL denial record to the run's evidence directory —
`<run_dir>/.audit/.sandbox-denials.jsonl` (POSIX O_APPEND atomicity —
same trick `core.sandbox.summary.record_denial` uses). When the spawn
parent passed an inherited evidence fd (``evidence_fd`` in the audit
config), every append goes through that held fd instead of a per-
record open — the fd shares the parent's open file description, so a
rename/unlink of the path cannot redirect the tracer's appends (see
core/sandbox/evidence.py).

Why a separate process rather than a thread inside RAPTOR:
- ptrace + multi-threaded parents fight for signal delivery: SIGCHLD
  for the traced child, signals to the tracer thread, and ordinary
  RAPTOR signal handling all collide. A dedicated tracer process
  decouples the signal landscape entirely.
- Tracer crash doesn't take down the whole RAPTOR run.
- Cleaner lifecycle isolation — sandbox parent can wait on the
  tracer's exit independently of its own work.

Architecture:
- Sandbox parent forks the target child AND this tracer.
- Child waits in a SIGSTOP'd state (set up by _spawn.py via a sync
  pipe — the child blocks on a read until the parent writes the
  "go" byte).
- This tracer process attaches via PTRACE_SEIZE, sets options,
  signals "ready" to the parent.
- Parent unblocks the child.
- Tracer enters event loop until child exits.

x86_64 + aarch64. Register-read code uses PTRACE_GETREGSET / NT_PRSTATUS;
new arches are added by appending to _ARCH_INFO (one syscall table
per arch + one register-layout entry).

**Yama scope 1 constraint (commit-4 hazard).** This tracer attaches
to a target via PTRACE_SEIZE. Yama scope 1 (the default on Ubuntu /
Debian / Fedora) only permits tracing one's own descendants — siblings
are forbidden. So commit-4 spawn integration must EITHER:
  (a) make the tracer fork the target itself (target is a descendant
      of the tracer process), OR
  (b) have the target call prctl(PR_SET_PTRACER, tracer_pid) before
      exec, declaring the tracer as an authorised tracer of this
      specific target.
The tracer code itself works for either relationship; callers of
`trace()` are responsible for setting up the Yama-permissible
arrangement.

**Tracer-death contract (commit-4 hazard).** If the tracer process
dies while the target is mid-trace, all tracees are immediately
SIGKILL'd by the kernel (PTRACE_O_EXITKILL is set on attach). This
is different from b1 (egress proxy crash → sandbox continues without
proxy). Commit-4 spawn integration must monitor the tracer's health
so the operator gets a clear "audit infrastructure failed" message
rather than mysterious SIGKILLs in the target's output.

**Audit mode is observable to traced code (anti-debug surface).**
Code running inside an audited sandbox can detect that it's being
traced — `/proc/self/status` exposes `TracerPid: <our pid>`, and
the typical ptrace-detection idioms (`ptrace(PTRACE_TRACEME, ...)`
self-test, syscall timing measurement, `/proc/self/syscall` reads)
all work normally. Hiding this would require process-namespace
games or an eBPF /proc rewriter — both out of scope.

This is acceptable for RAPTOR's threat model: audit mode is for
operator workflows (gcc/make/python builds, claude sub-agents)
that don't try to detect or evade observation. RAPTOR is NOT a
malware-analysis sandbox; if that use case ever lands, the
anti-anti-debug story is a separate engineering effort (PID-ns
isolation, syscall timing normalization, /proc lying, etc.) — not
a tweak to this tracer.

**Audit-record fidelity is best-effort (argument-read TOCTOU,
accepted residual).** At a SECCOMP_RET_TRACE stop this tracer reads
pathname / open_how / sockaddr buffers from the tracee's memory to
build the record and to decide KEEP vs suppress, then resumes the
stopped thread; the kernel re-reads those buffers when it executes
the syscall. A sibling thread in the tracee can rewrite the buffer
in that window, so an audit RECORD can misdescribe — or the
allowlist filter can drop the record for — what actually executed.
ENFORCEMENT is unaffected: every deny is either a kernel-evaluated
argument rule (SCMP_ACT_ERRNO on register-visible arguments) or an
execute-on-behalf supervisor working on a pidfd_getfd dup
(_unix_scope.py), neither of which trusts a userspace re-read.
Only the observability tier races. This is within the documented
audit contract (an operator-workflow observation tier, not malware
analysis — see the anti-debug section above); closing it would need
a ptrace syscall-entry re-validation rewrite that is not
proportionate to the tier. The end-of-run audit_summary record is
stamped ``record_fidelity="best_effort"`` so downstream readers see
the caveat in-band.

Invocation:
    python -m core.sandbox.tracer <child_pid> <run_dir> [<sync_fd> [<config_path>]]

The sync_fd is an optional file descriptor inherited from the parent
on which we write a single byte once attach + setoptions have
succeeded. Used by _spawn.py to coordinate the "tracer is ready,
unblock the child" handshake. When omitted, no handshake is performed.

The config_path is an optional path to a JSON file containing audit-
mode filter configuration (writable_paths, read_allowlist,
allowed_tcp_ports, verbose flag, evidence_fd). When omitted, the
tracer runs in unfiltered (verbose) mode — every traced syscall
produces a record. Production spawn paths pass an anonymous-fd path
(``/proc/self/fd/N`` — resolved by THIS process against its inherited
fd; see core/sandbox/evidence.py) so the nonce-carrying config never
exists at a filesystem path the target can name; the fd is closed
immediately after parsing.

Required when omitted: nothing (testing path).
Required when present: pid + run_dir + sync_fd + config_path
positional ordering. Both ends — _spawn.py constructs argv, this
module parses it — must agree on positional ordering. See the
TestTracerArgvContract structural test.
"""

from __future__ import annotations

import contextlib
import ctypes
import ctypes.util
import json

from core.atomic_fs import open_hardened_append
from core.json import dumps_artifact
import logging
import os
import platform
import signal
import struct
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from core.security.log_sanitisation import sanitise_for_terminal

from . import audit_budget, escalation_signatures
from .evidence import AUDIT_SUBDIR, parse_fd_path

logger = logging.getLogger(__name__)

# Held evidence fd inherited from the spawn parent (see
# core/sandbox/evidence.py). When set, _write_record /
# _write_record_dict append through it instead of opening the JSONL
# path per record. Module-level because the tracer is a dedicated
# single-purpose process; set once at trace() startup.
_evidence_out_fd: int | None = None

# ----- ptrace request constants (see <sys/ptrace.h>) -----
_PTRACE_CONT = 7
_PTRACE_DETACH = 17
_PTRACE_SETOPTIONS = 0x4200
_PTRACE_GETEVENTMSG = 0x4201
_PTRACE_GETREGSET = 0x4204
_PTRACE_SEIZE = 0x4206
_PTRACE_INTERRUPT = 0x4207

# ptrace options
_PTRACE_O_TRACEFORK = 0x00000002
_PTRACE_O_TRACEVFORK = 0x00000004
_PTRACE_O_TRACECLONE = 0x00000008
_PTRACE_O_TRACEEXIT = 0x00000040
_PTRACE_O_TRACESECCOMP = 0x00000080
# EXITKILL: when tracer exits, kernel SIGKILLs all tracees immediately.
# Without it, surviving tracees would SIGSYS-die on their next traced
# syscall (kernel default action for SCMP_ACT_TRACE with no tracer
# attached) — same end result but slower and noisier. EXITKILL gives
# clean predictable teardown.
_PTRACE_O_EXITKILL = 0x00100000

# regset types (see <sys/uio.h> / <linux/elf.h>)
_NT_PRSTATUS = 1

# ptrace event codes (in upper bits of waitpid status)
_PTRACE_EVENT_FORK = 1
_PTRACE_EVENT_VFORK = 2
_PTRACE_EVENT_CLONE = 3
_PTRACE_EVENT_EXIT = 6
_PTRACE_EVENT_SECCOMP = 7
# Set of "child created" events all handled identically: get new PID,
# add to traced set, continue both parent and (when its SIGSTOP arrives)
# new child.
_NEW_TRACEE_EVENTS = frozenset((
    _PTRACE_EVENT_FORK, _PTRACE_EVENT_VFORK, _PTRACE_EVENT_CLONE,
))

# Watchdog cadence for the tracer wait loop. This bounds how quickly
# the tracer notices its parent died (and exits); it does NOT bound
# event latency — with SIGCHLD blocked, ``_idle_wait_for_sigchld``
# wakes the instant a tracee changes state, so a pending ptrace stop
# is serviced immediately rather than on the next tick.
_IDLE_TICK_S = 0.2

# Per-record cap moved to core.sandbox.audit_budget.AuditBudget so
# the macOS seatbelt LogStreamer and Linux ptrace tracer share one
# budget mechanism. See audit_budget.DEFAULT_GLOBAL_CAP for the
# default ceiling and AuditBudget for the token-bucket / per-cat /
# per-PID / sampling refinements.

# JSONL file lives in the run dir. Same name as record_denial uses so
# both writers append to the same aggregation target.
_DENIALS_FILENAME = ".sandbox-denials.jsonl"

# Observe-mode JSONL — same record shape, separate file. Used when the
# tracer is engaged for "what does this binary touch" introspection
# rather than "what did the sandbox deny". Output is the same JSONL
# format as denials with `"observe": True` instead of `"audit": True`,
# parsed by core.sandbox.observe.parse_observe_log into an
# ObserveProfile (paths_read / paths_written / paths_stat / connect_targets).
# Kept separate from the denials file so the denial-summary aggregator
# doesn't misinterpret observe records as enforcement events.
_OBSERVE_FILENAME = ".sandbox-observe.jsonl"

# Live-escalation: syscalls that, if denied, indicate a sandbox-escape
# ATTEMPT rather than ordinary "tool needed something the profile didn't
# allow" noise. Shared with triage.py's post-hoc
# `escape_primitive_denied` signal via the leaf
# core.sandbox.escalation_signatures module (no json/summary/proxy
# import chain on this hot path), so live banner and post-hoc signal
# fire on the same set by construction.
#
# Only reachable when audit mode is engaged (this whole module is a
# `--audit`-only subprocess — see module docstring). In plain
# enforcement mode the kernel ERRNOs these syscalls in-kernel with no
# tracer attached at all, so there is no live per-syscall signal to
# escalate; the operator only learns "some seccomp denial happened,
# identity unknown" post-hoc via observe.py's exit-code heuristic (see
# triage.py's `seccomp_denied_unattributed`, LOW severity). That's an
# existing, unrelated limitation — not something this change addresses.
_LIVE_ESCALATE_SYSCALLS = escalation_signatures.ESCAPE_PRIMITIVE_SYSCALLS


def _announce_escape_primitive(name: str, pid: int) -> None:
    """Best-effort immediate stderr banner for a live escape-primitive
    syscall denial. Never raises — mirrors the existing global-cap
    stderr notice's use of raw `os.write(2, ...)` a few lines below,
    which survives even if stdio has been redirected/closed oddly in
    the sandboxed child's environment.
    """
    try:
        os.write(2, (
            f"RAPTOR sandbox ALERT: escape-primitive syscall "
            f"'{name}' denied (pid={pid}). This is consistent with a "
            f"sandbox-escape ATTEMPT, not ordinary tool denial noise. "
            f"See sandbox-triage.json at run end for full context.\n"
        ).encode("ascii", errors="replace"))
    except OSError:
        pass


# Credential-path pre-budget lane: distinct-path ceiling for the
# guaranteed-keep records below. is_credential_path matches a bounded
# name family, so legitimate workloads touch a handful of distinct
# paths; the cap exists because the MATCH input is attacker-chosen —
# a target minting credential-lookalike names (".env.0001",
# ".env.0002", ...) must not turn the budget-bypass lane itself into
# an unbounded flood channel (JSONL volume and the dedup set's parent
# memory both stay bounded). Keep-lane exhaustion is announced with
# one in-band marker (credential_keep_cap_exceeded); banner-lane
# exhaustion with a one-shot stderr notice — never silently.
#
# Accepted residual (shared with the macOS backend and triage's
# post-hoc signal, all name-based): the dedup key is the LEXICALLY
# normalised path — a symlink whose own name is inconspicuous
# (<writable>/x -> ~/.ssh/id_rsa) does not match, so a
# symlink-spelled credential open evades this lane. The allowlist
# filter's symlink-aware suppression check
# (_suppress_allowlisted_path) still keeps such records when they
# fall inside an allowlisted prefix; closing the lane's half needs
# per-event realpath resolution, deliberately not paid on this hot
# path.
_CRED_KEEP_MAX_PATHS = 200


def _announce_credential_banner_capped() -> None:
    """One-shot stderr notice that the credential-path banner lane
    reached its distinct-path cap — further credential-looking paths
    get no live banner. Mirrors the in-band keep marker so neither
    half of the lane degrades silently. Never raises."""
    try:
        os.write(2, (
            f"RAPTOR sandbox NOTICE: credential-path banner lane "
            f"reached its distinct-path cap ({_CRED_KEEP_MAX_PATHS}); "
            f"further credential-looking paths will not be announced "
            f"live (durable JSONL keeps continue up to the keep "
            f"lane's own cap).\n"
        ).encode("ascii", errors="replace"))
    except OSError:
        pass


def _announce_credential_path_touch(path: str, pid: int) -> None:
    """Best-effort immediate stderr banner for a credential-looking
    path touch — Linux parity with macOS
    seatbelt_audit._announce_credential_path_touch (same wording).

    Evaluated BEFORE the audit budget, so a flooded file-open bucket
    cannot silence it. The path is attacker-controlled (the sandboxed
    target chose what to touch); sanitise + bound it before it reaches
    the operator's terminal — ascii/replace alone keeps ESC/CR/BEL,
    which are ASCII, so a crafted filename could otherwise inject
    terminal control sequences into the banner. Raw os.write(2, ...)
    mirrors _announce_escape_primitive above (survives redirected/odd
    stdio state); never raises.
    """
    try:
        os.write(2, (
            f"RAPTOR sandbox ALERT: credential-looking path touched: "
            f"'{sanitise_for_terminal(path)}' (pid={pid}). "
            f"See sandbox-triage.json at run end for full context.\n"
        ).encode("ascii", errors="replace"))
    except OSError:
        pass


def _resolve_output_filename(observe_mode: bool) -> str:
    """Pick the JSONL filename for tracer records.

    Single source of truth so the per-record write path and the
    end-of-run summary stay aligned. observe_mode flips the
    destination from `.sandbox-denials.jsonl` to `.sandbox-observe.jsonl`.
    """
    if observe_mode:
        return _OBSERVE_FILENAME
    return _DENIALS_FILENAME


def _resolve_record_mode_field(observe_mode: bool) -> str:
    """Pick the boolean stamp field for records.

    Records under audit mode are stamped `"audit": True`; observe-mode
    records are stamped `"observe": True`. Lets a record reader tell
    "I came from the enforcement aggregator" apart from "I came from
    a profile-extraction probe" without having to consult filename.
    """
    if observe_mode:
        return "observe"
    return "audit"


# ----- Architecture-specific syscall ABI -----
#
# Each supported arch contributes a row to _ARCH_INFO with:
#   user_regs_size      bytes returned by PTRACE_GETREGSET(NT_PRSTATUS)
#   syscall_nr_offset   byte offset of the syscall number register
#   arg_offsets         6 byte offsets for args 0..5 in syscall ABI order
#   syscall_table       int → name map for the syscalls we care about
#
# x86_64 ABI: syscall nr in orig_rax (preserved across syscall), args
# in rdi/rsi/rdx/r10/r8/r9 (Linux ABI; differs from C calling
# convention which uses rcx in slot 4).
#
# aarch64 ABI: syscall nr in x8, args in x0-x5. user_regs_struct is
# {regs[31], sp, pc, pstate} = 34 * 8 = 272 bytes; x_N is at offset N*8.
#
# Unsupported archs (riscv64, loongarch64, s390x, armv7l, etc.) are
# detected at startup and cause the tracer to bail with exit code 2.
# The sandbox parent observes that and degrades audit mode for the
# tracer-dependent layers (b2/b3) the same way it does for ptrace-
# blocked environments — b1 (network) is unaffected.

_ARCH = platform.machine()


# x86_64 syscall numbers (subset). Sourced from
# arch/x86/entry/syscalls/syscall_64.tbl in the Linux source.
_X86_64_SYSCALL_NAMES = {
    # File-path syscalls (b3)
    2: "open",
    257: "openat",
    437: "openat2",          # Linux 5.6+, used by glibc/io_uring
    # Filesystem-mutation syscalls (audit-mode trace set) — mutations
    # that need no open() (unlink/rename/metadata ops) and were
    # previously invisible to the audit JSONL. Numbers from
    # arch/x86/entry/syscalls/syscall_64.tbl.
    87: "unlink",
    263: "unlinkat",
    82: "rename",
    264: "renameat",
    316: "renameat2",
    86: "link",
    265: "linkat",
    88: "symlink",
    266: "symlinkat",
    83: "mkdir",
    258: "mkdirat",
    133: "mknod",
    259: "mknodat",
    76: "truncate",
    90: "chmod",
    268: "fchmodat",
    92: "chown",
    260: "fchownat",
    94: "lchown",
    188: "setxattr",
    189: "lsetxattr",
    197: "removexattr",
    198: "lremovexattr",
    # Stat-family syscalls (observe-mode only — claude-style binaries
    # probe candidate config locations via stat without ever opening,
    # so observation needs these to surface "binary looked at X").
    4: "stat",
    6: "lstat",
    262: "newfstatat",       # AT_*-aware variant; replaces stat in modern glibc
    21: "access",
    269: "faccessat",
    439: "faccessat2",       # Linux 5.8+, adds AT_EACCESS
    # Network syscall (b3)
    42: "connect",
    # Existing seccomp blocklist (b2)
    101: "ptrace",
    250: "keyctl",
    248: "add_key",
    249: "request_key",
    321: "bpf",
    323: "userfaultfd",
    298: "perf_event_open",
    310: "process_vm_readv",
    311: "process_vm_writev",
    425: "io_uring_setup",
    426: "io_uring_enter",
    427: "io_uring_register",
    438: "pidfd_getfd",
    312: "kcmp",
    304: "open_by_handle_at",
    303: "name_to_handle_at",
    41: "socket",
    16: "ioctl",
}

# aarch64 syscall numbers. Sourced from
# include/uapi/asm-generic/unistd.h in the Linux source. NOTE: aarch64
# does NOT have a separate `open` syscall — only `openat` exists, so
# entry 2 is omitted. b3 path-coverage on aarch64 relies on openat
# alone (which is what every modern userspace uses anyway).
_AARCH64_SYSCALL_NAMES = {
    # File-path syscalls (b3)
    56: "openat",
    437: "openat2",          # Linux 5.6+, same number on x86_64+aarch64
    # Filesystem-mutation syscalls (audit-mode trace set). aarch64 is
    # an at-only ABI: the legacy non-at names (unlink, rename, link,
    # symlink, mkdir, mknod, chmod, chown, lchown) do not exist, so
    # only the *at variants (plus truncate and the xattr family)
    # appear here. Numbers from include/uapi/asm-generic/unistd.h.
    35: "unlinkat",
    38: "renameat",
    276: "renameat2",
    37: "linkat",
    36: "symlinkat",
    34: "mkdirat",
    33: "mknodat",
    45: "truncate",
    53: "fchmodat",
    54: "fchownat",
    5: "setxattr",
    6: "lsetxattr",
    14: "removexattr",
    15: "lremovexattr",
    # Stat-family syscalls (observe-mode only). aarch64 doesn't have
    # the legacy `stat`/`lstat` syscalls — userspace uses newfstatat
    # exclusively. faccessat2 was added in 5.8 and shares its number
    # across both arches.
    79: "newfstatat",
    48: "faccessat",
    439: "faccessat2",
    # Network syscall (b3)
    203: "connect",
    # Existing seccomp blocklist (b2)
    117: "ptrace",
    219: "keyctl",
    217: "add_key",
    218: "request_key",
    280: "bpf",
    282: "userfaultfd",
    241: "perf_event_open",
    270: "process_vm_readv",
    271: "process_vm_writev",
    425: "io_uring_setup",
    426: "io_uring_enter",
    427: "io_uring_register",
    438: "pidfd_getfd",
    272: "kcmp",
    265: "open_by_handle_at",
    264: "name_to_handle_at",
    198: "socket",
    29: "ioctl",
}

_ARCH_INFO = {
    "x86_64": {
        # 27 * 8 bytes — see arch/x86/include/uapi/asm/ptrace.h
        "user_regs_size": 216,
        # orig_rax (preserves syscall nr across the syscall)
        "syscall_nr_offset": 120,
        # rdi, rsi, rdx, r10, r8, r9 — Linux x86_64 syscall ABI
        "arg_offsets": (112, 104, 96, 56, 72, 64),
        "syscall_table": _X86_64_SYSCALL_NAMES,
    },
    "aarch64": {
        # 34 * 8 bytes — {regs[31], sp, pc, pstate}
        "user_regs_size": 272,
        # x8 = regs[8] = offset 8 * 8 = 64
        "syscall_nr_offset": 64,
        # x0..x5 = regs[0..5] at offsets 0, 8, 16, 24, 32, 40
        "arg_offsets": (0, 8, 16, 24, 32, 40),
        "syscall_table": _AARCH64_SYSCALL_NAMES,
    },
}


def _is_supported_arch() -> bool:
    """True iff the tracer can run on this CPU architecture.

    Currently x86_64 and aarch64 — matches the production-deployment
    intersection of Landlock and mount-ns sandbox support. Other archs
    (riscv64, loongarch64, s390x, armv7l, ppc64le) are cheap to add:
    one row in _ARCH_INFO + one syscall-number table. Defer until
    asked for.
    """
    return _ARCH in _ARCH_INFO


def _arch_info() -> dict | None:
    """Return the active arch's info dict, or None if unsupported."""
    return _ARCH_INFO.get(_ARCH)




# ----- Type mapping: syscall name → denial type for sandbox-summary.json -----
#
# The tracer writes records to the same JSONL the summary aggregates,
# so the `type` field has to match the existing taxonomy. b1 uses
# "network", existing seccomp blocklist hits use "seccomp", and b3
# path syscalls are "write" (paths the child tried to open/write).
_NAME_TO_TYPE = {
    "open": "write", "openat": "write", "openat2": "write",
    # Stat-family (observe-mode only): path syscalls, same "write"
    # bucket as open/openat (which are stamped "write" even for
    # read-only opens — the type means "file-path syscall" here).
    # Without these entries they fell into the "seccomp" fallback
    # that is reserved for blocklist hits, mislabeling the by_type
    # rollup. "write" keeps the canonical type set closed (see
    # summary._suggested_fix and the cross-module drift test).
    "stat": "write", "lstat": "write", "newfstatat": "write",
    "access": "write", "faccessat": "write", "faccessat2": "write",
    # Filesystem-mutation syscalls (audit trace set): file-path
    # syscalls with unconditional write intent — same "write" bucket.
    "unlink": "write", "unlinkat": "write",
    "rename": "write", "renameat": "write", "renameat2": "write",
    "link": "write", "linkat": "write",
    "symlink": "write", "symlinkat": "write",
    "mkdir": "write", "mkdirat": "write",
    "mknod": "write", "mknodat": "write",
    "truncate": "write",
    "chmod": "write", "fchmodat": "write",
    "chown": "write", "fchownat": "write", "lchown": "write",
    "setxattr": "write", "lsetxattr": "write",
    "removexattr": "write", "lremovexattr": "write",
    "connect": "network",
    "socket": "seccomp",   # AF_UNIX/PACKET/NETLINK family check still seccomp-style
    "ioctl": "seccomp",
    # Everything else in the blocklist → "seccomp"
}

# Syscalls that signal an operator-visibility gap — the call itself is
# logged, but follow-on operations issued via the same mechanism are
# invisible to seccomp tracing. Used by the tracer to enrich the audit
# record with a `note:` field so operators understand "we saw the
# setup, but we cannot see what came next".
_VISIBILITY_GAP_NOTES = {
    "io_uring_setup": (
        "io_uring SQEs (read/write/openat/connect submitted via the ring "
        "after this setup) bypass the syscall layer and are NOT captured "
        "by this audit. Treat any subsequent file/network activity by "
        "the same process as untraceable."
    ),
}


def _denial_type(syscall_name: str) -> str:
    """Map a syscall name to the sandbox-summary denial type taxonomy."""
    return _NAME_TO_TYPE.get(syscall_name, "seccomp")


# ----- libc / ptrace ctypes plumbing -----

# Sentinel for "we tried, libc isn't usable." Distinct from None
# (=unprobed) so a cached failure doesn't trigger repeated find_library
# calls. find_library("c") is moderately slow (filesystem walks); on a
# system without libc the re-probes would add up across many ptrace
# helper calls.
_LIBC_UNAVAILABLE = object()
_libc: object = None
# find_library runs other programs. The spawned tracer may not start any, so
# its entry point names the library, which is loaded already.
_libc_fallback: str | None = None


def _get_libc() -> ctypes.CDLL | None:
    """Resolve libc via find_library, lazy and cached.

    Caches BOTH success (the CDLL handle) AND failure (the
    _LIBC_UNAVAILABLE sentinel) so the cost of the find_library +
    CDLL load is paid at most once per process.
    """
    global _libc
    if _libc is _LIBC_UNAVAILABLE:
        return None
    if _libc is not None:
        return _libc  # type: ignore[return-value]
    name = ctypes.util.find_library("c") or _libc_fallback
    if name is None:
        _libc = _LIBC_UNAVAILABLE
        return None
    try:
        lib = ctypes.CDLL(name, use_errno=True)
    except OSError:
        _libc = _LIBC_UNAVAILABLE
        return None
    if not hasattr(lib, "ptrace"):
        _libc = _LIBC_UNAVAILABLE
        return None
    lib.ptrace.restype = ctypes.c_long
    lib.ptrace.argtypes = [
        ctypes.c_long, ctypes.c_int,
        ctypes.c_void_p, ctypes.c_void_p,
    ]
    _libc = lib
    return _libc


class _Iovec(ctypes.Structure):
    """`struct iovec` from <sys/uio.h>."""
    _fields_ = [
        ("iov_base", ctypes.c_void_p),
        ("iov_len", ctypes.c_size_t),
    ]


def _ptrace_seize(pid: int) -> bool:
    """PTRACE_SEIZE the target. Returns True on success.

    SEIZE attaches without stopping the target — unlike PTRACE_ATTACH
    which sends SIGSTOP. The data arg is the options bitfield (set
    atomically with the attach).

    Options set:
    - TRACESECCOMP: get PTRACE_EVENT_SECCOMP for SCMP_ACT_TRACE syscalls
    - TRACEEXIT: get PTRACE_EVENT_EXIT just before tracee dies (clean
      tear-down opportunity)
    - TRACEFORK / TRACEVFORK / TRACECLONE: auto-attach to new processes
      AND new threads created by the tracee. Without these, a
      `make -j 8` build would only audit the make process and miss
      every gcc subprocess — most of the actual work goes dark.
      The kernel auto-stops the new child with SIGSTOP, which the
      tracer's wait loop sees and continues.
    """
    libc = _get_libc()
    if libc is None:
        return False
    options = (
        _PTRACE_O_TRACESECCOMP | _PTRACE_O_TRACEEXIT
        | _PTRACE_O_TRACEFORK | _PTRACE_O_TRACEVFORK
        | _PTRACE_O_TRACECLONE
        # EXITKILL: tracer crash → kernel SIGKILLs all tracees
        # immediately, rather than letting them SIGSYS-die on their
        # next traced syscall. Cleaner failure mode for K7.
        | _PTRACE_O_EXITKILL
    )
    ctypes.set_errno(0)
    rc = libc.ptrace(_PTRACE_SEIZE, pid, None,
                     ctypes.c_void_p(options))
    err = ctypes.get_errno()
    if rc != 0:
        logger.error("tracer: PTRACE_SEIZE(%d) failed errno=%d", pid, err)
        return False
    return True


def _read_tracee_string(pid: int, addr: int,
                        max_bytes: int = 4096) -> str | None:
    """Read a NUL-terminated string from the tracee's address space.

    Used to dereference path pointers in syscall args (open's arg0,
    openat's arg1, etc.). Without this, audit records show only the
    raw uint64 pointer value — useless for operators trying to see
    WHICH path the workload tried.

    Uses process_vm_readv(2) — single syscall, no per-byte ptrace
    overhead. Available since Linux 3.2; same permissions as ptrace
    (already satisfied since we're attached).

    Returns the decoded string (UTF-8 with errors='replace' so
    operator-visible records are always printable; raw filename
    bytes get smuggled in via surrogateescape elsewhere). Returns
    None on read failure or when addr is null.

    Bounds:
    - max_bytes: PATH_MAX-equivalent (4096). Prevents a malicious
      tracee from making us read arbitrary amounts of memory by
      passing a never-NUL'd buffer. Caller wishing to read sockaddr
      structures or other bounded blobs can pass a smaller cap.
    - Returns the bytes-up-to-first-NUL, or all of max_bytes if no
      NUL is found.
    """
    if addr == 0:
        return None
    libc = _get_libc()
    if libc is None:
        return None
    if not hasattr(libc, "process_vm_readv"):
        return None
    libc.process_vm_readv.restype = ctypes.c_ssize_t
    libc.process_vm_readv.argtypes = [
        ctypes.c_int,                     # pid
        ctypes.POINTER(_Iovec),           # local_iov
        ctypes.c_ulong,                   # liovcnt
        ctypes.POINTER(_Iovec),           # remote_iov
        ctypes.c_ulong,                   # riovcnt
        ctypes.c_ulong,                   # flags
    ]

    buf = (ctypes.c_uint8 * max_bytes)()
    local = _Iovec(iov_base=ctypes.cast(buf, ctypes.c_void_p).value,
                   iov_len=max_bytes)
    remote = _Iovec(iov_base=addr, iov_len=max_bytes)
    ctypes.set_errno(0)
    n = libc.process_vm_readv(
        pid,
        ctypes.byref(local), 1,
        ctypes.byref(remote), 1,
        0,
    )
    if n <= 0:
        # Common cases: page boundary issue (the tracee's path may
        # be at the end of a page and reading max_bytes crosses an
        # unmapped page); EFAULT, EPERM. Caller falls back to None
        # which the record-writer renders as a missing path.
        return None
    raw = bytes(buf[:n])
    nul = raw.find(b"\0")
    if nul >= 0:
        raw = raw[:nul]
    try:
        return raw.decode("utf-8", errors="replace")
    except UnicodeDecodeError:
        # Defence-in-depth — utf-8 errors='replace' shouldn't ever
        # raise, but a future Python change could. Return repr to
        # keep the audit record useful.
        return repr(raw)


def _read_tracee_bytes(pid: int, addr: int, n_bytes: int) -> bytes | None:
    """Read exactly ``n_bytes`` from the tracee's address space.

    Used for fixed-size struct reads where _read_tracee_string's
    NUL-termination semantics don't apply (e.g. ``struct open_how``
    for openat2 audit). Same process_vm_readv plumbing as the string
    reader; returns None on read failure or null addr.

    Bounds: caller-supplied; this helper does not enforce a max.
    Use the smallest size needed (open_how flags = 8 bytes).
    """
    if addr == 0 or n_bytes <= 0:
        return None
    libc = _get_libc()
    if libc is None or not hasattr(libc, "process_vm_readv"):
        return None
    libc.process_vm_readv.restype = ctypes.c_ssize_t
    libc.process_vm_readv.argtypes = [
        ctypes.c_int,
        ctypes.POINTER(_Iovec),
        ctypes.c_ulong,
        ctypes.POINTER(_Iovec),
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    buf = (ctypes.c_uint8 * n_bytes)()
    local = _Iovec(iov_base=ctypes.cast(buf, ctypes.c_void_p).value,
                   iov_len=n_bytes)
    remote = _Iovec(iov_base=addr, iov_len=n_bytes)
    ctypes.set_errno(0)
    n = libc.process_vm_readv(
        pid,
        ctypes.byref(local), 1,
        ctypes.byref(remote), 1,
        0,
    )
    if n <= 0:
        return None
    return bytes(buf[:n])


# Filesystem-mutation syscalls traced under audit mode:
# name → (path_arg_index, dirfd_arg_index | None).
#
# The path argument chosen per syscall is the MUTATED namespace
# entry, with its governing dirfd (None = resolve against the
# tracee's cwd, open(2)-style):
# - unlink(path) / unlinkat(dirfd, path, flags): the removed entry.
# - rename family: the OLD path (the object being renamed); the
#   destination is recoverable from the raw `args` on the record.
# - link(old, new) / linkat(olddirfd, old, newdirfd, new, flags):
#   the NEW path — the created directory entry is the mutation (the
#   old path is only read).
# - symlink(target, linkpath) / symlinkat(target, newdirfd,
#   linkpath): the linkpath — `target` is an arbitrary string, not
#   necessarily a real path.
# - mkdir/mknod/truncate/chmod/chown/lchown + at-variants and the
#   xattr family: the single path argument.
#
# All entries carry unconditional write intent (there is no
# read-only unlink), so the audit filter checks them against
# writable_paths only.
_MUTATION_PATH_ARGS: dict[str, tuple[int, int | None]] = {
    "unlink": (0, None), "unlinkat": (1, 0),
    "rename": (0, None), "renameat": (1, 0), "renameat2": (1, 0),
    "link": (1, None), "linkat": (3, 2),
    "symlink": (1, None), "symlinkat": (2, 1),
    "mkdir": (0, None), "mkdirat": (1, 0),
    "mknod": (0, None), "mknodat": (1, 0),
    "truncate": (0, None),
    "chmod": (0, None), "fchmodat": (1, 0),
    "chown": (0, None), "fchownat": (1, 0), "lchown": (0, None),
    "setxattr": (0, None), "lsetxattr": (0, None),
    "removexattr": (0, None), "lremovexattr": (0, None),
}


def _path_arg_index(syscall_name: str) -> int | None:
    """Return the index of the path argument for a given syscall, or
    None if the syscall has no path argument worth dereferencing.

    The mapping is per-syscall ABI: for `open(path, flags, mode)` it's
    arg 0; for `openat(dirfd, path, flags, mode)` it's arg 1; etc.
    Used by the trace loop to know which arg to feed into
    _read_tracee_string.

    `connect(sockfd, sockaddr, addrlen)` is a sockaddr STRUCT — handled
    by `_decode_sockaddr` below, not by string dereference.
    """
    if syscall_name in ("open",):
        return 0
    if syscall_name in ("openat", "openat2"):
        # openat:  (dirfd, pathname, flags, mode)            → idx 1
        # openat2: (dirfd, pathname, struct open_how *, ...) → idx 1
        # Same path-arg position; differs in how flags/mode are
        # encoded, which we don't decode in audit (would-be-blocked
        # determination only needs dirfd + path).
        return 1
    # Stat-family (observe mode). Path arg position by ABI:
    #   stat(path, statbuf)              → idx 0
    #   lstat(path, statbuf)             → idx 0
    #   access(path, mode)               → idx 0
    #   newfstatat(dirfd, path, ..., flags) → idx 1
    #   faccessat(dirfd, path, mode)     → idx 1
    #   faccessat2(dirfd, path, mode, flags) → idx 1
    if syscall_name in ("stat", "lstat", "access"):
        return 0
    if syscall_name in ("newfstatat", "faccessat", "faccessat2"):
        return 1
    # Filesystem-mutation syscalls: per-syscall (path, dirfd) arg
    # positions live in _MUTATION_PATH_ARGS above.
    mut = _MUTATION_PATH_ARGS.get(syscall_name)
    if mut is not None:
        return mut[0]
    return None


# AT_FDCWD constant (from <fcntl.h>). Value is the same on every Linux
# arch we support — relative-path syscalls with this dirfd are
# resolved against the tracee's current working directory.
_AT_FDCWD = -100


def _resolve_tracee_path(pid: int, path: str, dirfd: int) -> str:
    """Resolve a path argument to an absolute path AS THE TRACEE
    would see it.

    Rules (matching openat(2) semantics):
    - Absolute path: return as-is, lexically normalised.
    - Relative path + AT_FDCWD: resolve via ``/proc/<pid>/cwd``.
    - Relative path + real dirfd: resolve via ``/proc/<pid>/fd/<dirfd>``
      (which symlinks to the directory the fd refers to).

    Failure modes (return the input path unchanged): /proc not
    available, readlink permission denied, stale fd. Better to log
    the un-resolved path than to drop the record entirely — the
    operator can still tell what the target tried even if we couldn't
    pin down where.

    Multi-thread caveat: ``/proc/<pid>/cwd`` is per-task on Linux.
    We use the tid (the tracee's pid as kernel-level thread id) so
    multi-threaded targets that unshare CLONE_FS get correct results.
    The same path also works for single-threaded targets where
    pid == tid for the main thread.

    TOCTOU caveat: by the time we readlink /proc/<pid>/cwd, the
    target may have chdir'd. Best-effort. For audit purposes this is
    acceptable — if the target races us, we under-report rather
    than over-report (same audit-mode promise as elsewhere).

    Mount-namespace assumption: this resolution gives the path as
    the TRACER (parent ns) sees it, not as the tracee's mount-ns
    sees it. This is correct for RAPTOR's standard sandbox layout
    where _spawn.py bind-mounts target/output at their ORIGINAL
    absolute paths inside the pivoted root — the tracee's
    `/etc/hostname` resolves to the same dentry as the parent's
    `/etc/hostname` because /etc is bind-mounted at /etc. Custom
    mount-ns layouts that move target paths to different mount
    points inside the sandbox WOULD see audit-allowlist mismatch.
    Document and constrain at the spawn layer if such layouts are
    ever introduced.
    """
    # Absolute path: just normalize.
    if path.startswith("/"):
        return os.path.normpath(path)

    # Relative path: resolve via /proc.
    if dirfd == _AT_FDCWD:
        proc_link = f"/proc/{pid}/cwd"
    elif dirfd >= 0:
        proc_link = f"/proc/{pid}/fd/{dirfd}"
    else:
        # Negative dirfd that's NOT AT_FDCWD: the tracee passed a bad
        # value; the kernel will EBADF the syscall. Return path as-is.
        return path

    try:
        base = os.readlink(proc_link)
    except OSError:
        # /proc not readable, fd stale, or other races. Best-effort.
        return path

    # Concatenate + normalise. os.path.join handles trailing slashes;
    # os.path.normpath collapses // and resolves .. lexically.
    return os.path.normpath(os.path.join(base, path))


# open(2) flag bits (from <fcntl.h>) — the same on x86_64 / aarch64.
# Only the bits we care about for write-intent detection.
_O_WRONLY = 0o0000001
_O_RDWR = 0o0000002
_O_CREAT = 0o0000100
_O_TRUNC = 0o0001000
_O_APPEND = 0o0002000


def _is_write_intent(flags: int) -> bool:
    """True if `flags` indicate the open is for writing.

    Used by the audit allowlist filter — write opens face a stricter
    Landlock check than read opens, so they're more likely to be
    blocked. We use the broader writable_paths set for write opens
    and the broader readable allowlist for read-only opens.
    """
    if flags & (_O_WRONLY | _O_RDWR):
        return True
    # CREAT/TRUNC/APPEND imply write even with O_RDONLY=0.
    return bool(flags & (_O_CREAT | _O_TRUNC | _O_APPEND))


def _path_in_allowlist(path: str, allowlist: list) -> bool:
    """True if `path` is under any prefix in `allowlist`.

    Prefix match with directory boundary: ``/a/b`` matches
    ``/a`` but ``/abc`` does NOT match ``/a`` (the boundary char
    must be a separator or end-of-string).

    Allowlist must contain ABSOLUTE, NORMALISED paths — caller
    ensures this at config-build time.
    """
    for prefix in allowlist:
        if not prefix:
            continue
        if path == prefix:
            return True
        # Boundary: prefix + "/" matches the prefix's children but
        # not "/abc" matching "/a".
        if path.startswith(prefix.rstrip("/") + "/"):
            return True
    return False


def _suppress_allowlisted_path(abs_path: str, allowlist: list) -> bool:
    """Decide whether a would-be-allowed open record may be DROPPED in
    filtered audit mode.

    The lexical allowlist match alone is not sufficient to suppress:
    ``abs_path`` is the string read from the tracee's memory, only
    lexically normalised. A symlink under an allowlisted/writable
    prefix can alias a file OUTSIDE the allowlist
    (``<writable>/x -> ~/.ssh``): the kernel resolves the real target
    while the lexical match hides the access — no race needed, and the
    suppressed record is exactly the credential_path_touch signal
    triage exists to surface. Only suppress when BOTH the lexical path
    AND its fully symlink-resolved form fall inside the allowlist; any
    resolution failure keeps the record. Over-reporting an allowed
    read is acceptable, a silently suppressed credential read is not.

    Resolution view: ``os.path.realpath`` runs in the TRACER's mount
    view. That matches the tracee's for RAPTOR's layouts — audit mode
    either runs without pivot_root, or the mount-ns backend binds
    target/output at their ORIGINAL absolute paths — the same
    assumption ``_resolve_tracee_path`` documents above. A layout that
    moves paths inside the sandbox would make resolution fail toward
    keeping the record (the alias simply won't match), never toward
    suppressing it.

    Accepted residual (TOCTOU): a sibling tracee thread can rewrite
    the path buffer between our process_vm_readv and PTRACE_CONT, so
    the kernel may consume a different path than the one this decision
    (and the record) saw. Audit mode is log-and-allow; pinning the
    argument the kernel consumes needs a different mechanism
    (seccomp user-notify with argument capture), which this tracer
    deliberately does not attempt. The symlink alias above — reachable
    without any race — is what this helper closes.
    """
    if not _path_in_allowlist(abs_path, allowlist):
        return False
    try:
        real = os.path.realpath(abs_path)
    except OSError:
        return False
    if real != abs_path and not _path_in_allowlist(real, allowlist):
        return False
    return True


def _decode_sockaddr(pid: int, addr: int,
                    addrlen: int) -> tuple | None:
    """Decode a sockaddr struct from the tracee's address space.

    Returns (family_name, port, ip_str) for AF_INET / AF_INET6, or
    None for unsupported families / read failures. The tracer logs
    only the AF_INET/AF_INET6 cases; other families
    (AF_UNIX/PACKET/NETLINK) are blocked by the seccomp blocklist
    on the family argument of socket(), so a connect() to one would
    only happen for an already-open fd of that family — relevant
    audit signal sits at the socket() rule level, not connect().
    """
    if addr == 0 or addrlen < 4:
        return None
    libc = _get_libc()
    if libc is None or not hasattr(libc, "process_vm_readv"):
        return None
    # Pin process_vm_readv's ctypes signature locally — without it
    # the default (restype=c_int, argtypes=None) truncates the
    # 64-bit pointer args (iov_base) to 32 bits, causing the call
    # to either fail or read from a wrong address. The two other
    # callers (_read_tracee_string, _read_tracee_bytes) set this
    # too — but execution order across syscalls isn't guaranteed,
    # so the connect-decode path must do its own setup rather than
    # rely on a side-effect from a previous traced syscall.
    libc.process_vm_readv.restype = ctypes.c_ssize_t
    libc.process_vm_readv.argtypes = [
        ctypes.c_int,                     # pid
        ctypes.POINTER(_Iovec),           # local_iov
        ctypes.c_ulong,                   # liovcnt
        ctypes.POINTER(_Iovec),           # remote_iov
        ctypes.c_ulong,                   # riovcnt
        ctypes.c_ulong,                   # flags
    ]
    # Cap addrlen to the largest we'll decode — sockaddr_in6 is
    # 28 bytes. Don't trust caller-supplied addrlen above that.
    n_to_read = min(addrlen, 28)
    buf = (ctypes.c_uint8 * n_to_read)()
    local = _Iovec(iov_base=ctypes.cast(buf, ctypes.c_void_p).value,
                   iov_len=n_to_read)
    remote = _Iovec(iov_base=addr, iov_len=n_to_read)
    ctypes.set_errno(0)
    got = libc.process_vm_readv(
        pid,
        ctypes.byref(local), 1,
        ctypes.byref(remote), 1,
        0,
    )
    if got < 4:
        return None
    raw = bytes(buf[:got])
    # sa_family is the first 2 bytes (sa_family_t = uint16_t),
    # native byte order on Linux.
    family = struct.unpack_from("<H", raw, 0)[0]
    AF_INET = 2
    AF_INET6 = 10
    if family == AF_INET and got >= 8:
        # struct sockaddr_in: family (2), port (2 BE), addr (4)
        port = struct.unpack_from(">H", raw, 2)[0]
        ip = ".".join(str(b) for b in raw[4:8])
        return ("AF_INET", port, ip)
    if family == AF_INET6 and got >= 28:
        # struct sockaddr_in6: family (2), port (2 BE), flowinfo (4),
        # addr (16), scope_id (4)
        port = struct.unpack_from(">H", raw, 2)[0]
        addr_bytes = raw[8:24]
        # Format as colon-separated 16-bit groups.
        groups = [
            f"{(addr_bytes[i] << 8) | addr_bytes[i+1]:x}"
            for i in range(0, 16, 2)
        ]
        ip = ":".join(groups)
        return ("AF_INET6", port, ip)
    return None


def _ptrace_get_event_msg(pid: int) -> int | None:
    """PTRACE_GETEVENTMSG — fetch the event-specific data from the
    most recent ptrace event on `pid`.

    For PTRACE_EVENT_FORK / VFORK / CLONE, the event message is the
    PID of the newly-created child. Used to track new tracees that
    the kernel auto-attaches via TRACEFORK / TRACEVFORK / TRACECLONE.
    """
    libc = _get_libc()
    if libc is None:
        return None
    msg = ctypes.c_long(0)
    ctypes.set_errno(0)
    rc = libc.ptrace(_PTRACE_GETEVENTMSG, pid, None, ctypes.byref(msg))
    if rc != 0:
        logger.debug("tracer: PTRACE_GETEVENTMSG(%d) failed", pid)
        return None
    return msg.value


def _read_regs(pid: int, arch_info: dict) -> bytes | None:
    """Read the target's user_regs_struct via PTRACE_GETREGSET.

    Returns the raw bytes (caller decodes via _decode_syscall + arch_info)
    or None on error. Uses GETREGSET (not the older GETREGS) because
    GETREGSET is the portable interface — the same call works on x86_64
    and aarch64 with different iovec sizes.

    arch_info is REQUIRED (no implicit fallback to _arch_info()) so
    callers can't silently get whatever the module-level _ARCH happens
    to resolve to. The trace loop passes it explicitly after the
    arch-supported check.
    """
    libc = _get_libc()
    if libc is None:
        return None
    size = arch_info["user_regs_size"]
    buf = (ctypes.c_uint8 * size)()
    iov = _Iovec(iov_base=ctypes.cast(buf, ctypes.c_void_p).value,
                 iov_len=size)
    ctypes.set_errno(0)
    rc = libc.ptrace(_PTRACE_GETREGSET, pid,
                     ctypes.c_void_p(_NT_PRSTATUS),
                     ctypes.byref(iov))
    err = ctypes.get_errno()
    if rc != 0:
        logger.debug("tracer: PTRACE_GETREGSET(%d) failed errno=%d", pid, err)
        return None
    # The kernel updates iov.iov_len to the actual bytes written. If
    # smaller than expected, decoding via fixed offsets would read
    # past the filled region into our zero-init buffer and silently
    # produce false records (e.g. syscall 0 = read on x86_64). Refuse
    # the partial read.
    if iov.iov_len < size:
        logger.debug(
            "tracer: PTRACE_GETREGSET(%s) returned partial regset (%s of %s bytes); refusing decode", pid, iov.iov_len, size
        )
        return None
    return bytes(buf)


def _decode_syscall(regs: bytes, arch_info: dict) -> tuple:
    """Extract (syscall_number, [arg0..arg5]) from a user_regs_struct.

    Arch-agnostic: uses the offsets in arch_info to locate the syscall
    nr and the six syscall-ABI args. All values are uint64. Caller
    interprets pointer args by reading the tracee's memory (deferred
    to a later commit; first version logs raw values).
    """
    nr_off = arch_info["syscall_nr_offset"]
    nr = struct.unpack_from("<Q", regs, nr_off)[0]
    args = [
        struct.unpack_from("<Q", regs, off)[0]
        for off in arch_info["arg_offsets"]
    ]
    return nr, args


def _ptrace_cont(pid: int, signal_num: int = 0) -> bool:
    """PTRACE_CONT — resume the traced process.

    Logs a debug message on failure so a developer chasing "why is
    my target stuck?" can find the issue. Common failure causes:
    tracee already dead (ESRCH — usually benign, the next waitpid
    catches the exit) or the tracee isn't in a ptrace-stop state
    (rare; suggests state corruption).
    """
    libc = _get_libc()
    if libc is None:
        return False
    ctypes.set_errno(0)
    rc = libc.ptrace(_PTRACE_CONT, pid, None,
                     ctypes.c_void_p(signal_num))
    if rc != 0:
        err = ctypes.get_errno()
        logger.debug("tracer: PTRACE_CONT(%d, sig=%d) "
                     "failed errno=%d", pid, signal_num, err)
        return False
    return True


def _ptrace_interrupt(pid: int) -> bool:
    """PTRACE_INTERRUPT — bring a SEIZE'd tracee to a group-stop.

    Required before PTRACE_DETACH on a tracee that hasn't naturally
    hit a stop event (e.g., one we SEIZE'd but didn't drive to a
    SECCOMP/SYSCALL stop). Without an intervening stop, DETACH
    returns ESRCH.
    """
    libc = _get_libc()
    if libc is None:
        return False
    ctypes.set_errno(0)
    rc = libc.ptrace(_PTRACE_INTERRUPT, pid, None, None)
    return rc == 0


def _ptrace_detach(pid: int) -> bool:
    """PTRACE_DETACH — release the traced process cleanly.

    Caller must ensure the tracee is in a ptrace-stop state. For a
    SEIZE'd-but-not-driven tracee that means PTRACE_INTERRUPT followed
    by waitpid for the stop, THEN DETACH.
    """
    libc = _get_libc()
    if libc is None:
        return False
    ctypes.set_errno(0)
    rc = libc.ptrace(_PTRACE_DETACH, pid, None, None)
    return rc == 0


# ----- JSONL record writer -----

def _append_jsonl_line(run_dir: Path, filename: str, line: str) -> bool:
    """Append one complete line, returning False on encoding or I/O failure.

    Borrowed parent descriptors stay open. The standalone fallback owns
    its hardened regular-file descriptor and releases it on every exit.
    Each record uses one append write; incomplete fragments are not retried
    because other appenders may already have written after them.
    """
    try:
        data = line.encode("utf-8")
    except UnicodeError as e:
        logger.debug("tracer: evidence encoding failed: %s", e)
        return False
    owned_fd = None
    success = False
    try:
        fd = _evidence_out_fd
        if fd is None:
            jsonl_path = run_dir / AUDIT_SUBDIR / filename
            jsonl_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            owned_fd = open_hardened_append(jsonl_path, mode=0o600)
            fd = owned_fd
        written = os.write(fd, data)
        success = written == len(data)
        if not success:
            logger.warning(
                "tracer: incomplete evidence append: wrote %s of %s bytes",
                written, len(data),
            )
    except OSError as e:
        logger.debug("tracer: evidence append failed: %s", e)
    finally:
        if owned_fd is not None:
            try:
                os.close(owned_fd)
            except OSError as e:
                # A close error fails an otherwise successful append while
                # leaving any original exception/cancellation authoritative.
                success = False
                logger.debug("tracer: evidence close failed: %s", e)
    return success


def _write_record(run_dir: Path, syscall_name: str, syscall_nr: int,
                  args: list, target_pid: int,
                  path: str | None = None,
                  *,
                  filename: str = _DENIALS_FILENAME,
                  mode_field: str = "audit",
                  nonce: str | None = None) -> bool:
    """Append one denial record to the run's JSONL file.

    Returns True on successful write, False otherwise. Open/write/close
    per record so each line lands atomically (POSIX guarantees writes
    < PIPE_BUF on O_APPEND fds are atomic against concurrent writers).
    Same file/format as core.sandbox.summary.record_denial uses, so the
    summary aggregator picks both up transparently.

    `path`: if provided (non-None), included in the record AND used
    to construct a more useful `cmd` string ("openat /etc/hostname"
    rather than the generic "traced PID N"). The tracer's main loop
    derefs path pointers via process_vm_readv when the syscall has
    one (open/openat); for syscalls without a path argument (or when
    the deref failed), this stays None.

    `filename` / `mode_field`: route records to a different JSONL
    file (e.g., observe mode → `.sandbox-observe.jsonl`) and stamp
    them with a different boolean field (`"observe": True`). Defaults
    preserve audit-mode behaviour. Resolved by the tracer's `trace()`
    once at startup from `audit_filter["observe_mode"]`.
    """
    # Sanitisation pipeline:
    # 1. escape_nonprintable: paths come from the tracee's address
    #    space and may contain control characters (intentional or
    #    not). JSON encoding with ensure_ascii=True escapes control
    #    chars to \uXXXX in the on-disk file, BUT operators using
    #    `jq -r '.path'` would re-decode the escape and feed raw
    #    bytes to their terminal — terminal-injection risk. Escape
    #    BEFORE JSON encoding so the post-decode string is still
    #    escape-safe text.
    # 2. redact_url_secrets_only: scrub URL-embedded credentials.
    #    We use the URL-only variant (not redact_secrets) because
    #    paths are STRUCTURED — Bearer/Basic header patterns
    #    generate false positives on filenames containing those
    #    substrings (e.g., `/tmp/Bearer abc...` is a filename,
    #    not an auth header).
    #
    # Both applied to BOTH path and cmd because cmd embeds path.
    # Lazy imports — keeps tracer subprocess startup cheap.
    try:
        from core.security.log_sanitisation import escape_nonprintable
        from core.security.redaction import redact_url_secrets_only
        if path is not None:
            path = escape_nonprintable(path)
            path = redact_url_secrets_only(path)
        # Re-build cmd AFTER sanitising path so cmd inherits the
        # safe path string (rather than re-sanitising the cmd as
        # a whole, which would double-escape the syscall_name).
        if path is not None:
            cmd = f"<sandbox audit: {syscall_name} {path}>"
        else:
            cmd = f"<sandbox audit: traced PID {target_pid}>"
        # cmd's syscall_name and PID come from RAPTOR-controlled
        # internals (no attacker influence) so we don't need to
        # escape cmd separately.
    except Exception:
        # Best-effort. If sanitisation is broken / unimportable, log
        # the raw values rather than dropping the record. Reconstruct
        # cmd from raw values too — _read_tracee_string already
        # decoded with errors='replace' so utf-8-invalid bytes are
        # �, JSON-safe.
        logger.debug("sanitisation failed in tracer", exc_info=True)
        if path is not None:
            cmd = f"<sandbox audit: {syscall_name} {path}>"
        else:
            cmd = f"<sandbox audit: traced PID {target_pid}>"
    record = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "cmd": cmd,
        "returncode": 0,
        "type": _denial_type(syscall_name),
        # Mode stamp: "audit" for enforcement-shape records,
        # "observe" for profile-extraction records. Field name varies
        # so a reader can tell the two record streams apart.
        mode_field: True,
        "syscall": syscall_name,
        "syscall_nr": syscall_nr,
        # Always include the traced PID as a separate field —
        # operators correlate audit records to subprocesses, and the
        # cmd string omits PID when path is present (cmd shows the
        # path instead, more useful for the common case).
        "target_pid": target_pid,
        # All six syscall ABI args. Useful args differ per syscall —
        # openat puts the path at arg1, connect's addr is at arg1,
        # socket's family is at arg0, etc. Logging all six lets
        # consumers extract the right one per syscall without per-
        # syscall decoding logic in the tracer. Pointer args appear
        # as raw uint64 values; for path syscalls (open/openat) we
        # dereference via process_vm_readv and surface the resolved
        # string in the `path` field — operators get something
        # actionable instead of a raw pointer.
        "args": list(args),
    }
    if path is not None:
        record["path"] = path
    # socket()/ioctl() argument decode: seccomp filters these on
    # specific families / cmd numbers, and consumers (triage's
    # hostile-argument signal, operators reading the JSONL) need the
    # decoded identity, not a raw uint64. No-op for other syscalls.
    record.update(
        escalation_signatures.decode_syscall_args(syscall_name, args))
    # Per-run provenance nonce — added when the parent provides one
    # (observe mode). The parser drops records whose nonce doesn't
    # match the per-run value passed to parse_observe_log, defeating
    # spoofs by a target binary that wrote into the same JSONL.
    if nonce is not None:
        record["nonce"] = nonce
    # Visibility-gap enrichment: some syscalls signal that follow-on
    # operations are invisible to seccomp tracing (notably io_uring,
    # which submits I/O via SQEs in shared memory after this setup
    # call). Surface that explicitly so an operator reading the
    # record knows the audit signal is incomplete for this process.
    note = _VISIBILITY_GAP_NOTES.get(syscall_name)
    if note:
        record["note"] = note
    try:
        line = dumps_artifact(record, indent=None, ensure_ascii=True) + "\n"
    except (TypeError, ValueError) as e:
        logger.debug("tracer: write_record encode failed: %s", e)
        return False
    return _append_jsonl_line(run_dir, filename, line)


def _write_record_dict(run_dir: Path, record: dict,
                       *, filename: str = _DENIALS_FILENAME) -> bool:
    """Append a pre-built record dict to the run's JSONL file.

    Used for AuditBudget markers and the end-of-run summary —
    structures that don't fit the syscall-shaped _write_record
    signature. Same O_NOFOLLOW + O_APPEND atomicity as
    _write_record and core.sandbox.summary.record_denial.

    `filename`: route to a different JSONL file (observe mode →
    `.sandbox-observe.jsonl`). Default preserves audit-mode behaviour.
    """
    try:
        line = dumps_artifact(record, indent=None, ensure_ascii=True) + "\n"
    except (TypeError, ValueError) as e:
        logger.debug("tracer: write_record_dict encode failed: %s", e)
        return False
    return _append_jsonl_line(run_dir, filename, line)


# ----- Event loop -----

def _signal_ready(sync_fd: int | None) -> None:
    """Signal the parent that we're attached and ready to trace.

    The parent writes a "go" byte on the OTHER end of this pipe to
    unblock the child once we acknowledge. Optional — when sync_fd is
    None we skip the handshake (testing path).

    Closes sync_fd via try/finally so the fd doesn't leak if os.write
    raises (disk full, broken pipe, etc.). Without finally, an exception
    in os.write would skip os.close and leave a leaked fd in the tracer
    process for its remaining lifetime.
    """
    if sync_fd is None:
        return
    try:
        try:
            os.write(sync_fd, b"\x01")
        except OSError as e:
            logger.debug("tracer: sync write failed: %s", e)
    finally:
        try:
            os.close(sync_fd)
        except OSError:
            pass


def _idle_wait_for_sigchld(tick_s: float) -> None:
    """Wait up to ``tick_s`` for a child state change; return early
    the instant one arrives.

    Caller contract: SIGCHLD must be BLOCKED (``pthread_sigmask``)
    before the preceding ``waitpid(WNOHANG)`` drain. A tracee state
    change raised between that drain and this call leaves SIGCHLD
    pending, so ``sigtimedwait`` returns immediately — no lost-wakeup
    race, no missed ptrace stop.

    Why this exists (the Landlock-only observe "hang"): the wait loop
    used a plain ``time.sleep(0.05)`` when no event was ready. A
    tracee stopped by SCMP_ACT_TRACE stays FROZEN until the tracer
    wakes and PTRACE_CONTs it, so every traced syscall cost up to one
    full tick — ~20 syscalls/sec. A Python interpreter startup alone
    is ~200 traced syscalls (observed with the since-deleted Python
    pid1-shim wrapper): 10+ seconds of wall clock for
    ``/usr/bin/true``, blowing every caller timeout and presenting as
    "drain never sees pipe EOF". sigtimedwait keeps the bounded-tick
    watchdog behaviour while making event wakeups immediate.

    One pending SIGCHLD may coalesce many child state changes —
    that's fine, the caller re-drains with ``waitpid(WNOHANG)`` until
    it returns "no event" after every wakeup.

    A tick expiry or EINTR is not an error: the caller re-checks its
    watchdog and re-drains. Falls back to a plain sleep if
    sigtimedwait is unavailable (non-Linux — testing paths only; the
    tracer itself is Linux-only).
    """
    sigtimedwait = getattr(signal, "sigtimedwait", None)
    if sigtimedwait is None:
        time.sleep(tick_s)
        return
    try:
        sigtimedwait({signal.SIGCHLD}, tick_s)
    except InterruptedError:
        pass
    except (OSError, ValueError):
        # Defensive: a broken sigtimedwait must degrade to the old
        # fixed-tick poll, never crash the tracer (EXITKILL would
        # take the whole traced tree down with it).
        time.sleep(tick_s)


def trace(target_pid: int, run_dir: Path,
          sync_fd: int | None = None,
          audit_filter: dict | None = None) -> int:
    """Main tracer loop. Returns process exit code.

    1. PTRACE_SEIZE the target with TRACESECCOMP + TRACEEXIT +
       TRACEFORK + TRACEVFORK + TRACECLONE options.
    2. Signal "ready" to the parent (if sync_fd given).
    3. Loop on waitpid(-1) for ptrace events from any tracee:
       - PTRACE_EVENT_SECCOMP: read regs, identify syscall, write
         JSONL record, PTRACE_CONT to resume.
       - PTRACE_EVENT_FORK / VFORK / CLONE: extract new tracee PID
         via PTRACE_GETEVENTMSG, add to traced set. Kernel has
         auto-attached the new child; its SIGSTOP arrives on a
         subsequent waitpid.
       - PTRACE_EVENT_EXIT: tracee is exiting, let it.
       - SIGSTOP from auto-attached new tracee: continue without
         forwarding (else it stays stopped).
       - Other group stops / signals: pass-through via PTRACE_CONT.
    4. Loop terminates when the traced set is empty (all processes
       and threads under the original target have exited).

    Multi-process / multi-thread coverage: TRACEFORK + TRACEVFORK +
    TRACECLONE auto-attach the kernel-side, so a `make -j N` build
    produces audit records for every gcc subprocess, a multi-threaded
    target produces records for every thread, etc. Without these
    options, audit signal would be limited to the root process and
    most of the actual workload would go dark.

    SIGSTOP semantics caveat (O1, very rare): if something external
    sends SIGSTOP to a traced target, the tracer's PTRACE_EVENT_STOP
    handler resumes the target rather than leaving it group-stopped.
    Operators who SIGSTOP a sandbox child to debug would see the
    target keep running. Negligible workflow impact (RAPTOR users
    don't typically SIGSTOP children); preserved here as a known
    behavioural difference vs no-audit mode.

    Exit codes (contract for commit-4 spawn integration):
      0  clean exit (all tracees exited normally or by signal)
      2  unsupported architecture (tracer can't run on this CPU)
      3  PTRACE_SEIZE failed (Yama scope, perms, dead target, etc.)
      4  waitpid failed unexpectedly
    """
    arch_info = _arch_info()
    if arch_info is None:
        logger.error(
            "tracer: unsupported arch %s (supported: %s)", _ARCH, sorted(_ARCH_INFO)
        )
        return 2

    if not _ptrace_seize(target_pid):
        return 3

    _signal_ready(sync_fd)

    # Output routing: observe-mode records go to `.sandbox-observe.jsonl`
    # with a `"observe": True` stamp; audit-mode records go to
    # `.sandbox-denials.jsonl` with `"audit": True`. Resolved once
    # here from the audit-filter config and threaded through to
    # per-record writes + the end-of-run summary so both land in the
    # same file.
    _observe_mode = bool(
        audit_filter.get("observe_mode") if audit_filter else False,
    )
    _filename = _resolve_output_filename(_observe_mode)
    _mode_field = _resolve_record_mode_field(_observe_mode)
    # Per-run provenance nonce — included in every record when the
    # parent generated one (observe mode); None for audit mode (the
    # audit JSONL is only written by us, never by tools, so spoofing
    # isn't a concern there). Read once at startup, threaded down
    # through _handle_waitpid_event to write_record so each record
    # carries it.
    _observe_nonce = (
        audit_filter.get("observe_nonce") if audit_filter else None
    )
    # Held evidence fd inherited from the spawn parent (F11). All
    # appends route through it so a path-level swap of the JSONL
    # cannot redirect tracer output. Validated with fstat before use
    # — a stale/wrong number degrades to the per-record open fallback
    # rather than silently writing into an unrelated fd.
    global _evidence_out_fd
    _ev_fd = (
        audit_filter.get("evidence_fd")
        if isinstance(audit_filter, dict) else None
    )
    if isinstance(_ev_fd, int) and _ev_fd >= 0:
        try:
            os.fstat(_ev_fd)
            _evidence_out_fd = _ev_fd
        except OSError:
            logger.warning(
                "tracer: evidence_fd %d not inherited/valid; falling "
                "back to per-record path appends", _ev_fd,
            )
    # Audit budget — shared with macOS seatbelt LogStreamer via
    # core.sandbox.audit_budget. Token-bucket + per-category +
    # per-PID sub-caps + 1-in-N post-cap sampling; markers and
    # final summary appear in the JSONL alongside data records
    # (see audit_budget.AuditBudget docstring). The budget is read
    # from `audit_filter["audit_budget"]` (passed in via the
    # filter-config JSON _spawn.py wrote at parent-side spawn time)
    # because the tracer subprocess has its own fresh state module
    # and can't inherit the parent's --audit-budget override
    # through state._cli_sandbox_audit_budget directly.
    from . import audit_budget as _audit_budget_mod
    _budget_override = (
        audit_filter.get("audit_budget") if audit_filter else None
    )
    budget = _audit_budget_mod.AuditBudget(global_cap=_budget_override)

    # Live-escalation dedup: syscall names already announced to stderr
    # this run, so a target retrying the same denied syscall doesn't
    # spam the operator's terminal. One banner per distinct
    # escape-primitive syscall per run.
    _escalated_syscalls: set = set()

    # Credential-path pre-budget lane state (see the module-level
    # _CRED_KEEP_MAX_PATHS comment): "announced" dedups the stderr
    # banner per first sighting; "kept" dedups the guaranteed JSONL
    # keep per first FILTER-SURVIVING touch; "overflowed" counts the
    # keep refusals after the keep-lane cap (per refused EVENT — a
    # refused path never enters "kept", so its repeats re-count),
    # with the one-shot in-band marker emitted on the first refusal;
    # "banner_capped" latches the one-shot banner-exhaustion notice.
    _credential_state: dict = {
        "announced": set(), "kept": set(), "overflowed": 0,
        "banner_capped": False,
    }

    # Set of currently-traced PIDs. Starts with the original target;
    # grows when fork/vfork/clone events fire (kernel auto-attaches
    # the new child); shrinks when each tracee exits. Loop terminates
    # when the set is empty.
    traced = {target_pid}

    # Parent-death watchdog. The tracer subprocess has a parent
    # (cve-diff / sandbox spawn / etc.); if that parent dies abnormally,
    # the tracer should exit rather than continue running orphaned. We
    # check `os.getppid()` on an _IDLE_TICK_S wall-clock cadence; if it
    # ever changes / returns 1 (re-parented to init / pid-ns init),
    # bail. A bare blocking `waitpid(-1, 0)` could sit forever waiting
    # for a tracee event that may never come (uninterruptible-sleep
    # tracee), so idle waits are tick-bounded — but event-driven:
    # SIGCHLD is blocked and _idle_wait_for_sigchld wakes immediately
    # on a tracee state change, so a pending SCMP_ACT_TRACE stop never
    # waits for the tick (a sleep-per-event here froze the target to
    # ~20 syscalls/sec and presented as the Landlock-only observe
    # hang; see _idle_wait_for_sigchld).
    initial_ppid = os.getppid()
    next_ppid_check = time.monotonic() + _IDLE_TICK_S
    old_mask = signal.pthread_sigmask(
        signal.SIG_BLOCK, {signal.SIGCHLD},
    )
    try:
        while traced:
            # Watchdog on a wall-clock schedule, not only on idle
            # ticks: a tracee event storm (busy multi-process build)
            # would otherwise starve the parent-liveness check for
            # its whole duration.
            now = time.monotonic()
            if now >= next_ppid_check:
                next_ppid_check = now + _IDLE_TICK_S
                current_ppid = os.getppid()
                if current_ppid != initial_ppid or current_ppid == 1:
                    logger.warning(
                        "tracer: parent died (ppid was %s, now %s); exiting", initial_ppid, current_ppid
                    )
                    return 0

            try:
                # waitpid(-1) catches events from ANY tracee — required for
                # multi-process / multi-thread audit. ptrace re-parents
                # tracees to the tracer for waitpid purposes, so this works
                # even though target_pid wasn't biologically forked by us.
                #
                # Assumption: this tracer process has NO biological children
                # of its own. That's true today (the tracer is invoked as
                # a Python -m subprocess that doesn't fork). If a future
                # change adds bio children to the tracer, waitpid(-1) would
                # also pick up their events and this loop would treat them
                # as tracees (`traced.discard(wpid)` would be silent no-op
                # for the unrelated bio child, but the SIGSTOP-based add
                # in the dispatch below would mistakenly add them to the
                # traced set). Adjust the wait pattern (e.g. switch to
                # waitid with P_PID per known tracee) if that day comes.
                wpid, status = os.waitpid(-1, os.WNOHANG)
            except InterruptedError:
                continue
            except ChildProcessError:
                # All tracees gone — a near-normal exit shape (the
                # ECHILD race vs the traced-set bookkeeping), not a
                # crash: fall through to the post-loop audit_summary
                # write like the set-empties path. Returning here
                # used to skip the summary, so budget_truncated/drop
                # counts silently read as "no drops" for such runs.
                break
            except OSError as e:
                logger.error("tracer: waitpid failed: %s", e)
                return 4

            if wpid == 0:
                # No event ready. Wait for the next SIGCHLD (returns
                # immediately if one is already pending), bounded by
                # the watchdog tick.
                _idle_wait_for_sigchld(_IDLE_TICK_S)
                continue

            _handle_waitpid_event(
                wpid, status, traced, target_pid, arch_info,
                run_dir, budget,
                audit_filter=audit_filter,
                output_filename=_filename,
                mode_field=_mode_field,
                observe_nonce=_observe_nonce,
                escalated_syscalls=_escalated_syscalls,
                credential_state=_credential_state,
            )
    finally:
        # Restore the caller's signal mask — trace() is also invoked
        # in-process by tests; leaking a blocked SIGCHLD out of this
        # frame would be a side effect they didn't sign up for. The
        # production tracer process exits right after anyway.
        signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)

    # End-of-run summary record so the sandbox-summary aggregator
    # has total/dropped counts even when the run didn't hit any cap.
    # Stamp the nonce on the summary too so the parser can attribute
    # it to this run (and reject one spoofed by a target binary that
    # wrote a fake summary into the JSONL claiming budget_truncated=True).
    try:
        _summary = budget.summary_record()
        # Record-fidelity caveat, stamped in-band: tracee argument
        # buffers are read from userspace memory at the TRACE stop
        # and can be rewritten by sibling threads before the kernel
        # consumes them (accepted residual — module docstring).
        # Downstream readers of the summary see the contract without
        # having to know tracer internals.
        _summary["record_fidelity"] = "best_effort"
        if _observe_nonce is not None:
            _summary["nonce"] = _observe_nonce
        _write_record_dict(run_dir, _summary, filename=_filename)
    except OSError:
        # Best-effort. Don't crash the tracer on a transient FS
        # error during summary append.
        logger.debug("tracer: summary record append failed",
                     exc_info=True)
    return 0


def _handle_waitpid_event(
    wpid: int, status: int,
    traced: set, target_pid: int,
    arch_info: dict, run_dir: Path,
    budget: audit_budget.AuditBudget,
    *,
    audit_filter: dict | None = None,
    output_filename: str = _DENIALS_FILENAME,
    mode_field: str = "audit",
    observe_nonce: str | None = None,
    escalated_syscalls: set | None = None,
    credential_state: dict | None = None,
    # Injection points so tests can substitute synthetic helpers
    # without forking real children. Defaults are the production
    # implementations; tests pass mocks.
    ptrace_cont=None,
    read_regs=None,
    decode_syscall=None,
    read_tracee_string=None,
    read_tracee_bytes=None,
    get_event_msg=None,
    write_record=None,
    resolve_path=None,
    decode_sockaddr=None,
) -> None:
    """Handle one waitpid event.

    Mutates `traced` in place: removes exited PIDs, adds new tracees
    on FORK/VFORK/CLONE events. The wait loop calls this once per
    waitpid result; refactored out as a separate function purely so
    tests can construct synthetic status values + mock the ptrace
    helpers, exercising every branch without needing real ptrace.

    Status encoding (Linux waitpid):
    - exited: WIFEXITED, low byte 0
    - signalled: WIFSIGNALED, low byte = signal
    - stopped: WIFSTOPPED, status = (event << 16) | (sig << 8) | 0x7f
      - event=0 means a plain signal-stop (e.g., SIGSTOP from new tracee)
      - event=PTRACE_EVENT_SECCOMP|FORK|VFORK|CLONE|EXIT → ptrace event
    """
    # Resolve helpers — default to module-level production impls.
    if ptrace_cont is None:
        ptrace_cont = _ptrace_cont
    if read_regs is None:
        read_regs = _read_regs
    if decode_syscall is None:
        decode_syscall = _decode_syscall
    if read_tracee_string is None:
        read_tracee_string = _read_tracee_string
    if read_tracee_bytes is None:
        read_tracee_bytes = _read_tracee_bytes
    if get_event_msg is None:
        get_event_msg = _ptrace_get_event_msg
    if write_record is None:
        write_record = _write_record
    if resolve_path is None:
        resolve_path = _resolve_tracee_path
    if decode_sockaddr is None:
        decode_sockaddr = _decode_sockaddr

    syscall_table = arch_info["syscall_table"]

    if os.WIFEXITED(status) or os.WIFSIGNALED(status):
        # This tracee exited; remove from set. Loop ends when
        # `traced` is empty (all tracees gone).
        traced.discard(wpid)
        return

    if not os.WIFSTOPPED(status):
        return

    sig = os.WSTOPSIG(status)
    # Ptrace event codes are encoded in the upper 16 bits of status
    # when SIGTRAP is the stop signal: status >> 16 yields the event.
    event = (status >> 16) & 0xffff

    if event == _PTRACE_EVENT_SECCOMP:
        # SECCOMP_RET_TRACE event: read syscall, decide whether to log.
        # Budget enforcement is moved INSIDE this branch and runs
        # AFTER syscall identification — we need the syscall name to
        # evaluate per-category caps. The legacy fixed-cap approach
        # has been replaced by core.sandbox.audit_budget.AuditBudget
        # (token-bucket + per-category + per-PID + sampling).
        regs = read_regs(wpid, arch_info)
        if regs is not None:
            nr, args = decode_syscall(regs, arch_info)
            name = syscall_table.get(nr, f"unknown_{nr}")

            # Default: log every event (audit-verbose / no filter).
            # The filter logic below short-circuits to drop legitimate
            # events when audit_filter is configured for filtered
            # mode (i.e., the `audit` profile).
            #
            # TOCTOU residual (accepted — see the module docstring's
            # record-fidelity section): the string/struct reads below
            # and the KEEP/suppress decision they feed race sibling
            # threads in the tracee, which can rewrite the buffer
            # before the kernel consumes it. Records are best-effort;
            # enforcement is NOT decided here (kernel-argument ERRNO
            # rules + the execute-on-behalf connect supervisor are
            # TOCTOU-free by construction).
            should_log = True
            path = None
            path_idx = _path_arg_index(name)
            if path_idx is not None:
                path = read_tracee_string(wpid, args[path_idx])

            # PATH ENRICHMENT — runs in BOTH verbose and filtered modes.
            # Pre-fix this work was inside the filtered-only branch, so
            # observe-mode (verbose=True) records lacked the
            # absolute-path resolution for openat AND lacked the
            # decoded sockaddr for connect — observe profiles missed
            # the data the parser needs to populate paths_read /
            # connect_targets. Hoisting the data extraction out;
            # filtering (allowlist / allowed_ports) stays gated on
            # filter-mode below.
            abs_path: str | None = None
            write_intent: bool = False
            sock: tuple | None = None
            if name in ("openat", "open", "openat2") and path is not None:
                # Resolve path argument to an absolute string the
                # parser can match against context-map records.
                # openat / openat2 dirfd lives at args[0]; for open()
                # there is no dirfd, treat as AT_FDCWD.
                dirfd = (args[0] if name in ("openat", "openat2")
                         else _AT_FDCWD)
                # Treat dirfd as signed — kernel passes AT_FDCWD as
                # -100 which arrives as a very large unsigned in our
                # regs.
                if dirfd > 0x7fffffffffffffff:
                    dirfd = dirfd - (1 << 64)
                abs_path = resolve_path(wpid, path, dirfd)
                # Flag location differs by syscall:
                #   open(path, flags, mode)            → args[1]
                #   openat(dirfd, path, flags, mode)   → args[2]
                #   openat2(dirfd, path, &how, size)   → deref args[2]
                #     `struct open_how` { __u64 flags; __u64 mode;
                #                        __u64 resolve; }
                #     so flags = first 8 bytes of *args[2].
                if name == "openat2":
                    # Best-effort struct read. If process_vm_readv
                    # fails (bad pointer, stale memory), default to
                    # write_intent=True so we don't silently miss
                    # writes — over-reporting reads is acceptable,
                    # missing writes is not.
                    how_bytes = read_tracee_bytes(wpid, args[2], 8)
                    if how_bytes is not None and len(how_bytes) == 8:
                        import struct as _struct
                        flags = _struct.unpack("<Q", how_bytes)[0]
                    else:
                        flags = _O_WRONLY  # safe default
                else:
                    flags_idx = 2 if name == "openat" else 1
                    flags = args[flags_idx]
                write_intent = _is_write_intent(flags)
                # Use the absolute path on the record — relative
                # paths are ambiguous to a parser / operator.
                path = abs_path
            elif name in _MUTATION_PATH_ARGS and path is not None:
                # Filesystem-mutation syscalls: resolve the mutated
                # path against its governing dirfd (per-syscall arg
                # positions in _MUTATION_PATH_ARGS). All mutations
                # carry write intent — there is no read-only unlink —
                # so the filter below checks writable_paths.
                _p_idx, dirfd_idx = _MUTATION_PATH_ARGS[name]
                dirfd = (args[dirfd_idx] if dirfd_idx is not None
                         else _AT_FDCWD)
                # Signed dirfd — same AT_FDCWD wrap handling as the
                # open-family branch above.
                if dirfd > 0x7fffffffffffffff:
                    dirfd = dirfd - (1 << 64)
                abs_path = resolve_path(wpid, path, dirfd)
                write_intent = True
                path = abs_path
            elif name == "connect":
                # Decode sockaddr at args[1], length at args[2]. The
                # decoded ip:port goes into `path` so the parser's
                # connect-path regex (ip:port (FAMILY)) populates
                # ObserveProfile.connect_targets.
                sock = decode_sockaddr(wpid, args[1], args[2])
                if sock is not None:
                    family, port, ip = sock
                    path = f"{ip}:{port} ({family})"

            # CREDENTIAL-PATH PRE-BUDGET LANE — evaluated BEFORE the
            # allowlist filter and BEFORE budget.evaluate, macOS
            # parity (seatbelt_audit._maybe_escalate_credential_path
            # fires ahead of its budget too). Without this, a target
            # that flooded the file-open bucket (cap 500, no post-cap
            # sampling) could then open ~/.ssh/id_rsa with no live
            # AND no durable record on Linux. Two independent
            # per-path dedups, both bounded at _CRED_KEEP_MAX_PATHS
            # distinct paths (attacker-minted credential-lookalike
            # names must not make the lane itself a flood channel):
            #
            #   * "announced" — the immediate stderr banner fires on
            #     the first SIGHTING of each path, filter outcome
            #     irrespective (live-signal parity with macOS, which
            #     banners on allow-verdict records too);
            #   * "kept" — the guaranteed JSONL keep at the budget
            #     site below is consumed only by the first touch
            #     that actually SURVIVES the filter. A filter-
            #     suppressed sighting (e.g. an in-allowlist read)
            #     must not burn the path's durable-record guarantee
            #     for a later out-of-policy touch.
            #
            # Keep-lane exhaustion emits one in-band marker
            # (credential_keep_cap_exceeded), never silent. Matching
            # is shared with triage's credential_path_touch signal
            # via escalation_signatures.is_credential_path, so live
            # banner and post-hoc signal agree by construction.
            _is_cred = False
            if (credential_state is not None
                    and abs_path is not None
                    # Short-circuit the string match once BOTH dedups
                    # have seen the path — the common repeat case.
                    and (abs_path not in credential_state["announced"]
                         or abs_path not in credential_state["kept"])
                    and escalation_signatures.is_credential_path(
                        abs_path)):
                _is_cred = True
                if abs_path not in credential_state["announced"]:
                    if (len(credential_state["announced"])
                            < _CRED_KEEP_MAX_PATHS):
                        credential_state["announced"].add(abs_path)
                        if not audit_budget.live_escalation_disabled():
                            _announce_credential_path_touch(
                                abs_path, wpid)
                    elif not credential_state["banner_capped"]:
                        # Banner-lane exhaustion is announced once —
                        # the live-signal half of the lane must not
                        # degrade silently either.
                        credential_state["banner_capped"] = True
                        if not audit_budget.live_escalation_disabled():
                            _announce_credential_banner_capped()

            # `isinstance` guard before `audit_filter.get(...)`.
            # Pre-fix the `audit_filter is not None` test accepted
            # any truthy value — a caller (or a stale config-load
            # path) passing a string, list, or other non-dict would
            # crash with `AttributeError: 'X' has no attribute
            # 'get'` on the very next line. Treat non-dict as
            # "audit_filter not configured" and fall through to
            # the unfiltered branch.
            if (audit_filter is not None
                and isinstance(audit_filter, dict)
                and not audit_filter.get("verbose")):
                # Filtered mode: drop events that would have been
                # ALLOWED under enforcement. The signal then becomes
                # "what would have been blocked" — the operator's
                # actual question.
                # Mutation syscalls flow through the same allowlist
                # check with write_intent=True: a mutation inside
                # writable_paths would have been allowed under
                # enforcement, so filtered mode drops it; a mutation
                # OUTSIDE writable_paths is kept — this includes the
                # metadata ops (chmod/chown/xattr) Landlock's ABI gap
                # leaves unenforced, which is exactly the signal the
                # operator needs the audit tier to surface.
                if (name in ("openat", "open", "openat2")
                        or name in _MUTATION_PATH_ARGS) and abs_path is not None:
                    # When read_allowlist is None, Landlock is in
                    # restrict_reads=False mode (allows all reads).
                    # Reads can never be would-blocked, so we drop
                    # them unconditionally and only filter writes
                    # against writable_paths.
                    if (not write_intent
                            and audit_filter.get("read_allowlist") is None):
                        should_log = False
                    else:
                        # .get with [] default — defensive against
                        # malformed/partial configs. Empty list →
                        # _path_in_allowlist always False → record
                        # kept.
                        allowlist = (
                            audit_filter.get("writable_paths") or []
                            if write_intent
                            else audit_filter.get("read_allowlist") or []
                        )
                        # Symlink-aware: a lexical match alone must
                        # not drop the record — see
                        # _suppress_allowlisted_path.
                        if _suppress_allowlisted_path(abs_path,
                                                      allowlist):
                            should_log = False
                elif name == "connect" and sock is not None:
                    family, port, ip = sock
                    allowed_ports = audit_filter.get(
                        "allowed_tcp_ports", [])
                    if port in allowed_ports:
                        should_log = False
                # For seccomp blocklist syscalls that still reach the
                # tracer we don't filter — they're rare and ALWAYS
                # would-be-blocked under enforcement, so the audit
                # signal is exactly what the operator wants. Note the
                # escape-primitive subset (ptrace, process_vm_*,
                # keyring, bpf, userfaultfd, io_uring_* — see
                # seccomp._AUDIT_HARD_DENY_SYSCALLS), the blocked tty
                # ioctls, AND the socket()-argument rules (blocked
                # families, SOCK_RAW, the proxy-mode UDP block) never
                # arrive here: those keep SCMP_ACT_ERRNO even in
                # audit mode, so the child sees EPERM instead of the
                # tracer seeing an event. This resume-unconditionally
                # path therefore only ever grants observe-class
                # syscalls (open/connect/stat trace extras), never a
                # boundary rule.

            if should_log:
                # socket()/ioctl() are blocked on specific argument
                # values; only the hostile subset (tty-hijack ioctls,
                # AF_PACKET / SOCK_RAW) escalates — a plain AF_UNIX
                # denial is ordinary tool noise. The decoded label
                # (e.g. "ioctl(TIOCSTI)") doubles as the dedup key so
                # each primitive announces once per run. (Since the
                # socket/ioctl argument rules moved to hard-deny under
                # audit mode, these events no longer reach the tracer
                # from our own filter; the branch is kept for
                # robustness against filters built by older versions
                # of this module within the same run layout.)
                _esc_name = (
                    escalation_signatures.hostile_arg_label(name, args)
                    if name in ("socket", "ioctl")
                    else (name if name in _LIVE_ESCALATE_SYSCALLS
                          else None)
                )
                if (_esc_name is not None
                        and escalated_syscalls is not None
                        and _esc_name not in escalated_syscalls
                        and not audit_budget.live_escalation_disabled()):
                    escalated_syscalls.add(_esc_name)
                    _announce_escape_primitive(_esc_name, wpid)

                _cred_keep = False
                # `credential_state is not None` is implied by
                # _is_cred; repeated here so the narrowing is
                # type-checkable rather than an invariant comment.
                if (_is_cred and credential_state is not None
                        and abs_path not in credential_state["kept"]):
                    if (len(credential_state["kept"])
                            < _CRED_KEEP_MAX_PATHS):
                        credential_state["kept"].add(abs_path)
                        _cred_keep = True
                    else:
                        credential_state["overflowed"] += 1
                        if credential_state["overflowed"] == 1:
                            _cred_marker = {
                                "ts": datetime.now(timezone.utc)
                                              .isoformat(),
                                "type":
                                    "credential_keep_cap_exceeded",
                                "audit": True,
                                "cap": _CRED_KEEP_MAX_PATHS,
                                "note": (
                                    f"Credential-path guaranteed-"
                                    f"keep lane reached its "
                                    f"distinct-path cap "
                                    f"({_CRED_KEEP_MAX_PATHS}); "
                                    f"further credential-looking "
                                    f"paths flow through the normal "
                                    f"audit budget (keep no longer "
                                    f"guaranteed)."),
                            }
                            if observe_nonce is not None:
                                _cred_marker["nonce"] = observe_nonce
                            _write_record_dict(
                                run_dir, _cred_marker,
                                filename=output_filename)
                if _cred_keep:
                    # Guaranteed keep, decided BEFORE the budget: the
                    # first logged touch of each distinct credential-
                    # looking path is never refused by a flooded
                    # bucket, and never consumes budget the target
                    # could exhaust first. Bounded by the lane cap.
                    decision, marker = audit_budget.KEEP, None
                else:
                    decision, marker = budget.evaluate(name, wpid)
                if marker is not None:
                    # Stamp the per-run nonce like the data records
                    # and end-of-run summary — a nonce-validating
                    # parser must be able to attribute the in-band
                    # markers to this run rather than drop them.
                    if observe_nonce is not None:
                        marker["nonce"] = observe_nonce
                    _write_record_dict(run_dir, marker,
                                       filename=output_filename)
                if decision == audit_budget.KEEP:
                    write_record(run_dir, name, nr, args, wpid,
                                 path=path,
                                 filename=output_filename,
                                 mode_field=mode_field,
                                 nonce=observe_nonce)
                # First-time global-cap exhaustion: emit a one-time
                # stderr line. Restores the operator-visible cue
                # the legacy tracer printed ("hit per-run record
                # cap ..."). Per-category and per-PID drops show
                # up as in-band JSONL markers AND in audit_summary
                # at end-of-run, so they don't need stderr noise;
                # only the global cap (which truncates audit
                # entirely) gets the stderr ping.
                if budget.pop_global_cap_notice():
                    # Guarded like every other live stderr banner in
                    # this module: fd 2 can be closed/broken (parent
                    # died mid-run, daemonised invocation) and an
                    # OSError here would crash the tracer out of its
                    # event loop — PTRACE_O_EXITKILL then SIGKILLs
                    # every tracee mid-workload. The notice is
                    # best-effort; audit_summary carries the totals.
                    try:
                        os.write(2, (
                            f"RAPTOR tracer: audit-record global cap "
                            f"({budget.global_cap}) reached; further "
                            f"events dropped (sub-caps still apply; "
                            f"sampling continues for high-volume "
                            f"categories). End-of-run audit_summary "
                            f"record has totals.\n"
                        ).encode("ascii", errors="replace"))
                    except OSError:
                        pass
        # Continue regardless — audit mode allows the syscall.
        ptrace_cont(wpid, 0)
        return

    if event in _NEW_TRACEE_EVENTS:
        # fork/vfork/clone — the tracee created a new process or
        # thread. Get its PID and add to the traced set. The new
        # child has been kernel-auto-attached (PTRACE_O_TRACE*
        # options ensured this) and will hit a SIGSTOP that we'll
        # see on a subsequent waitpid; until then we just record
        # its existence.
        new_pid = get_event_msg(wpid)
        if new_pid is not None and new_pid > 0:
            traced.add(new_pid)
        ptrace_cont(wpid, 0)
        return

    if event == _PTRACE_EVENT_EXIT:
        # Tracee is about to exit; let it.
        ptrace_cont(wpid, 0)
        return

    # SIGSTOP from a newly-auto-attached tracee: kernel paused the
    # new child as part of TRACEFORK/CLONE delivery. Resume it
    # without forwarding the SIGSTOP (otherwise the child would
    # stay stopped). All other unrelated signals are passed
    # through to preserve original signal semantics.
    #
    # The kernel always delivers the parent's PTRACE_EVENT_FORK /
    # VFORK / CLONE BEFORE the child's auto-attached SIGSTOP, so by
    # the time we see the child's SIGSTOP it should already be in
    # `traced` from the FORK-event branch above. Pre-fix this branch
    # also did `traced.add(wpid)` "defensively" against a missed
    # GETEVENTMSG, but that masked real GETEVENTMSG bugs (we'd never
    # know the FORK path was failing) AND would silently grow the
    # traced set with any SIGSTOP'd pid that wpid != target_pid even
    # if the FORK event was never seen. Trust the kernel ordering;
    # if the FORK path fails, surface it via the missing-from-traced
    # signal rather than papering over it.
    if sig == signal.SIGSTOP and wpid != target_pid:
        ptrace_cont(wpid, 0)
    else:
        ptrace_cont(wpid, sig if sig != signal.SIGTRAP else 0)
    return


def _cli_main(argv: list | None = None) -> int:
    """CLI entry point:
    ``python -m core.sandbox.tracer <pid> <run_dir> [<sync_fd> [<config_path>]]``

    Validates inputs at startup so a typo in the operator's invocation
    fails fast with a clear message, rather than attaching to the
    target and discovering per-event that records can't be written.

    config_path: optional path to a JSON file containing the audit
    filter config. Required for the `audit` profile (filtered mode);
    omitted for `audit-verbose` (every traced syscall logged).
    Schema: {
        "verbose": bool,
        "writable_paths": [str, ...],   # write-intent allowlist
        "read_allowlist": [str, ...],   # read-intent allowlist
        "allowed_tcp_ports": [int, ...],
        "audit_budget": int | None,     # parent's --audit-budget override
        "observe_mode": bool,           # flips output filename + mode stamp
        "observe_nonce": str | None,    # per-run provenance secret
        "evidence_fd": int,             # inherited evidence-file fd (F11)
    }
    The dict is passed unmerged to trace(), which reads the last four
    keys directly (see the writer in _spawn.py for per-key rationale).

    Exit codes:
      0  clean (target exited)
      1  invalid arguments (bad pid, missing/unwritable run_dir)
      2  usage error / unsupported arch (also returned by trace())
      3  PTRACE_SEIZE failed (returned by trace())
      4  waitpid failed (returned by trace())
    """
    args = argv if argv is not None else sys.argv[1:]
    if len(args) not in (2, 3, 4):
        sys.stderr.write(
            "Usage: python -m core.sandbox.tracer "
            "<pid> <run_dir> [<sync_fd> [<config_path>]]\n"
        )
        return 2
    try:
        pid = int(args[0])
        run_dir = Path(args[1])
        sync_fd = int(args[2]) if len(args) >= 3 else None
        config_path = args[3] if len(args) == 4 else None
    except ValueError:
        sys.stderr.write("error: <pid> and <sync_fd> must be integers\n")
        return 2

    # L2: reject non-positive PIDs at parse time. PID 0 means "current
    # process group" in some contexts and is a footgun; negative PIDs
    # are never valid as process targets.
    if pid <= 0:
        sys.stderr.write(f"error: <pid> must be positive (got {pid})\n")
        return 1
    if sync_fd is not None and sync_fd < 0:
        sys.stderr.write(
            f"error: <sync_fd> must be non-negative (got {sync_fd})\n"
        )
        return 1

    # L1: validate run_dir is writable BEFORE attaching to the target.
    # If we can't write, every per-event record_write would fail
    # silently; better to abort cleanly here.
    if not run_dir.is_dir():
        sys.stderr.write(f"error: {run_dir} is not a directory\n")
        return 1
    if not os.access(run_dir, os.W_OK):
        sys.stderr.write(f"error: {run_dir} is not writable by this user\n")
        return 1

    # Optional audit-filter config. If config_path was given, parse it
    # and pass to trace(); else the tracer runs in unfiltered (verbose)
    # mode by default — every traced syscall produces a record. The
    # presence/absence of config_path is the audit-mode selector at the
    # CLI layer; the spawn parent decides which profile passes which.
    audit_filter = None
    if config_path is not None:
        try:
            with open(config_path, encoding="utf-8") as f:
                audit_filter = json.load(f)
        except OSError as e:
            sys.stderr.write(
                f"error: cannot read audit config {config_path}: {e}\n"
            )
            return 1
        except ValueError as e:
            sys.stderr.write(
                f"error: invalid JSON in audit config {config_path}: {e}\n"
            )
            return 1
        # Parsed — release the config's backing store immediately.
        #
        # Anonymous-fd shape (/proc/self/fd/N, /dev/fd/N): close the
        # inherited fd NOW, before signalling ready and before the
        # target is unblocked, so the /proc/<tracer-pid>/fd/N
        # reflection of the (nonce-carrying) config disappears before
        # any untrusted code runs. Belt-and-braces with the
        # PR_SET_DUMPABLE=0 above.
        _cfg_fd = parse_fd_path(config_path)
        if _cfg_fd is not None:
            with contextlib.suppress(OSError):
                os.close(_cfg_fd)
        # Legacy tempfile shape — remove it HERE rather than relying
        # only on the spawn parent's cleanup paths: a SIGKILL'd parent
        # never reaches its finally blocks and the config strands in
        # the temp dir. Best-effort, and only for the parent-minted
        # mkstemp shape — an operator passing their own config file
        # keeps it.
        elif os.path.basename(config_path).startswith("raptor-audit-cfg-"):
            with contextlib.suppress(OSError):
                os.unlink(config_path)

    return trace(pid, run_dir, sync_fd, audit_filter)


def _set_non_dumpable() -> None:
    """PR_SET_DUMPABLE=0 for THIS process, best-effort.

    Blocks same-UID processes (the sandboxed target on namespace-less
    backends) from traversing /proc/<tracer-pid>/fd and reaching the
    inherited config fd (which briefly holds the observe nonce) or
    the held evidence fd — /proc fd traversal requires
    ptrace_may_access, which fails on a non-dumpable target.

    Called ONLY from the ``python -m core.sandbox.tracer`` process
    entry: the flag is process-global, and callers that drive
    _cli_main in-process (tests) must not have their own process made
    non-dumpable (it breaks newuidmap-based user-ns setup, among
    other things).
    """
    if not sys.platform.startswith("linux"):
        return
    libc = _get_libc()
    if libc is not None and hasattr(libc, "prctl"):
        with contextlib.suppress(OSError, ctypes.ArgumentError):
            libc.prctl(4, 0, 0, 0, 0)  # PR_SET_DUMPABLE = 4


if __name__ == "__main__":
    _libc_fallback = "libc.so.6"
    _set_non_dumpable()
    raise SystemExit(_cli_main())
