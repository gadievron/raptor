"""Fork-based sandbox-spawn helper.

Provides `run_sandboxed()` — a subprocess.run() replacement that supports
the ordering subprocess.Popen(preexec_fn=...) cannot: uid_map setup via
`newuidmap` (requires cooperation between parent and child), mount
operations (must run before Landlock install), and then Landlock/seccomp
install inside the child — all before the final execvp.

Why this exists:
    subprocess.Popen with preexec_fn runs preexec in a forked child that
    has already lost access to the parent's newuidmap invocation path,
    and runs Landlock BEFORE any mount ops. Kernel 6.15+ Landlock blocks
    mount topology changes once restrict_self has been called, so the
    legacy shell-script mount flow fails when mount-ns activates.

    The newuidmap helper (setuid-root, ships in the `uidmap` package) is
    the correct way to set up a user-ns with root-mapping under
    unprivileged operation. But newuidmap writes happen FROM THE PARENT
    against the child's /proc/<pid>/uid_map — requiring a synchronisation
    pipe between parent and child.

Flow:

    parent                              child (os.fork'd)
    ------                              -----------------
    1. os.pipe() × 2 (sync + stdout/stderr capture)
    2. os.fork() ─────────────────────▶ 3. os.unshare(USER|NS|IPC|[NET])
    4. wait for child 'ready'          5. write 'ready' to sync pipe
    6. newuidmap / newgidmap           7. wait for parent 'go'
    8. write 'go' to sync pipe ──────▶ 9. setup_mount_ns()  (ctypes mount)
                                       10. os.unshare(NEWPID); os.fork()
                                       11.  grandchild: fresh /proc mount
                                       12.  grandchild: landlock_restrict_self()
                                       13.  grandchild: install seccomp filter
                                       14.  grandchild: execvp(cmd)
    15. waitpid(child), collect output

    Landlock/seccomp install in the GRANDCHILD, after the pid-ns
    unshare and the fresh /proc mount: a landlocked process is denied
    every mount(2) topology change (ruleset-independent), so the
    historical child-side install order broke the fresh-proc remount
    on every Landlock host and left the host-pid procfs bind visible
    to the target. The setup child (death-pipe watcher) stays
    unrestricted; the exec'ing process carries both layers.

Graceful degrade:
    - If newuidmap is missing or fails: skip mount-ns, fall back to the
      existing subprocess+preexec Landlock-only path. Caller checks
      `mount_ns_available()` before invoking.
    - If any single mount op in setup_mount_ns fails: raise; caller's
      fallback takes over.
    - If Landlock/seccomp install fails in child: abort child via
      os._exit(126); parent observes and returns non-zero.
"""

from __future__ import annotations

import array
import contextlib
import errno
import logging
import os
import platform
import resource
import shutil
# Import at module scope for post-fork go-pipe waits, where importing can
# allocate or acquire inherited locks. The alias keeps those waits separate
# from parent-side output-capture readiness.
import select as _select_mod
import signal
import socket as _socket_mod
import subprocess
import sys
import threading
import time
import traceback
import warnings
from collections.abc import Callable, Iterable, Sequence
from functools import partial
from pathlib import Path
from typing import TYPE_CHECKING, Any, NoReturn

from core.startup.air_gap import in_sandboxed_child as _in_sandboxed_child

from . import _pathpin, state
from ._attestation import decode_attestation_bytes as _decode_attestation
from ._attestation import record_pidns_attestation as _record_pidns_attestation
from ._capture import record_truncation as _record_truncation
from ._exec_signals import restore_exec_signals
from ._stdio import preserve_output_sources as _preserve_output_sources
from ._stdio import preserve_stdin_source as _preserve_stdin_source
from ._retirement import retire_parent_resources as _retire_parent_resources
from ._pipe_poll import readable_fds as _readable_fds
from ._tracer_launch import prepare_tracer_launch
from ._pathpin import canonical_bind_path as _canonical_bind_path
from ._pathpin import is_per_process_procfs as _is_per_process_procfs
from ._fd_sweep import close_fds_except as _close_fds_except
from ._fd_sweep import require_plain_data_descriptor as _require_plain_data_descriptor
from ._fork_safe_warn import warn_post_fork
from . import _helper_proof
from ._unix_scope import UnixScopeSupervisor as _UnixScopeSupervisor
from .landlock import _make_landlock_preexec
from ._carried_mounts import mounts_were_hidden
from .mount_ns import ExtraRoBindError as _ExtraRoBindError
from .mount_ns import _ESTALE as _PIN_TAMPER_ERRNO
from .mount_ns import HiddenConfigError as _HiddenConfigError
from .mount_ns import (
    _SYSTEM_RO_DIRS, cover_config, drop_mount_capabilities, setup_mount_ns,
)
from .probes import _find_sandbox_binary
from .seccomp import _make_seccomp_preexec

if TYPE_CHECKING:
    # Persona referenced by run_sandboxed's signature only; lazily
    # imported in the child branch to keep module-load cost the same
    # for callers that never engage fingerprint sanitisation.
    from .fingerprint import Persona

logger = logging.getLogger(__name__)

# Python 3.12+ warns on every os.fork() in a multi-threaded process.
# All four fork sites in this module honour the fork-safety contract
# (module docstring): the child runs only ctypes syscalls, fd plumbing
# and execvp — no Python objects, no GIL acquisition, no malloc-arena
# access — so the deadlock the warning guards against cannot arise.
# The filter must live at module level: per-fork
# ``warnings.catch_warnings()`` blocks mutate the process-global
# filter list and race when sandboxes spawn concurrently — one
# thread's restore re-exposes another thread's fork mid-flight, which
# is exactly how the warning kept escaping into CI output.
warnings.filterwarnings(
    "ignore", category=DeprecationWarning,
    message=r".*use of fork\(\) may lead to deadlocks in the child.*",
)

if sys.platform == "linux" and not hasattr(os, "unshare"):
    msg = (
        f"RAPTOR sandbox requires Python 3.12+ (os.unshare); "
        f"running {sys.version.split()[0]}"
    )
    raise RuntimeError(msg)

# CLONE flags from <linux/sched.h>. Python 3.12 exposes os.CLONE_* with the
# same values — we prefer the stdlib names when available so any future
# kernel-ABI churn surfaces via Python's own headers rather than our
# hardcoded copy. Requires Python 3.12+ (already enforced by the
# os.unshare() call below, which was also new in 3.12).
CLONE_NEWNS   = getattr(os, "CLONE_NEWNS",   0x00020000)
CLONE_NEWUTS  = getattr(os, "CLONE_NEWUTS",  0x04000000)
CLONE_NEWIPC  = getattr(os, "CLONE_NEWIPC",  0x08000000)
CLONE_NEWUSER = getattr(os, "CLONE_NEWUSER", 0x10000000)
CLONE_NEWPID  = getattr(os, "CLONE_NEWPID",  0x20000000)
CLONE_NEWCGROUP = getattr(os, "CLONE_NEWCGROUP", 0x02000000)
CLONE_NEWNET  = getattr(os, "CLONE_NEWNET",  0x40000000)


# ---------------------------------------------------------------------------
# Death-pipe write-end registry: cross-spawn fd hygiene.
#
# Every live parent-held death-pipe write end in THIS process is
# registered here — _spawn's per-call pipe and context.py's reaper-cell
# pipe alike. os.pipe() fds are close-on-exec, but fork(2) copies the
# whole fd table regardless: a never-exec'ing fork child (the
# intermediate watcher below, and the plain-lane sweeper it mirrors)
# forked while another spawn is in flight inherits a copy of that
# SIBLING's death_w. The sibling's watcher then never reads EOF while
# this child lives — concurrent spawns mutually pin each other's
# orphan-teardown signal, and a hard-killed orchestrator leaves the
# whole cohort running to completion. The registry lets the forked
# child close every death-pipe write end it inherited (its own owning
# parent keeps the only surviving copy), restoring the "parent dies →
# EOF" contract under concurrency.
#
# Consistency contract: registration (pipe creation), unregistration
# (close), and the intermediate fork all happen under _DEATH_W_LOCK.
# That makes the child's fork-time snapshot of _LIVE_DEATH_W exactly
# match its inherited fd table — no window where an fd is open but
# unregistered (the child would skip it) or closed-and-reused but
# still registered (the child would close an unrelated fd of the same
# number). The forked child reads the snapshot WITHOUT the lock: it is
# single-threaded, and the forking thread's `with` block releases the
# inherited lock before the child branch runs.
# ---------------------------------------------------------------------------

_DEATH_W_LOCK = threading.Lock()
_LIVE_DEATH_W: set[int] = set()


def _close_setup_fds(*fds: int | None) -> None:
    """Attempt every unadopted pipe end without replacing an active error."""
    def close_one(fd: int) -> None:
        with contextlib.suppress(OSError):
            os.close(fd)

    _retire_parent_resources(*(partial(close_one, fd) for fd in fds if fd is not None))



def _redirect_devnull(destination: int, flags: int) -> None:
    """Install devnull on a standard descriptor without closing that sink."""
    descriptor = os.open("/dev/null", flags)
    if descriptor == destination:
        os.set_inheritable(descriptor, True)
        return
    try:
        os.dup2(descriptor, destination)
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise
    os.close(descriptor)


def _open_capture_pipes() -> tuple[int, int, int, int]:
    """(out_r, out_w, err_r, err_w) for output capture.

    Split out so tests can simulate sibling write-end retention (a
    concurrent spawn's intermediate transiently holds inherited
    copies) — see ``_POST_EXIT_DRAIN_SECONDS``.
    """
    out_r = out_w = err_r = err_w = None
    try:
        out_r, out_w = os.pipe()
        err_r, err_w = os.pipe()
        return out_r, out_w, err_r, err_w
    except BaseException:
        _close_setup_fds(out_r, out_w, err_r, err_w)
        raise


def open_death_pipe() -> tuple[int, int]:
    """``os.pipe()`` for a death pipe, registering the write end.

    Creation and registration are atomic w.r.t. the intermediate fork
    (same lock), so a concurrently-forked child either never inherits
    the fd or sees it registered and closes its copy.
    """
    with _DEATH_W_LOCK:
        death_r, death_w = os.pipe()
        try:
            _LIVE_DEATH_W.add(death_w)
            return death_r, death_w
        except BaseException:
            # Roll back under the same lock used by sibling forks:
            # no closed descriptor number may remain registered.
            _LIVE_DEATH_W.discard(death_w)
            _close_setup_fds(death_r, death_w)
            raise


def close_death_w(fd: int) -> bool:
    """Close and unregister a registered death-pipe write end.

    Returns False (and closes nothing) when *fd* is not registered:
    every close of a death_w routes through here, so an unregistered
    number means it was already closed — and possibly reused for an
    unrelated fd — making this idempotent against the double-close
    paths (timeout teardown then the outer ``finally``, in either
    order).
    """
    with _DEATH_W_LOCK:
        if fd not in _LIVE_DEATH_W:
            return False
        _LIVE_DEATH_W.discard(fd)
        try:
            os.close(fd)
        except OSError:
            pass
        return True


def _close_inherited_death_w_post_fork() -> None:
    """Forked-child side: close EVERY registered death-pipe write end.

    Post-fork safe (os.close + iteration over an inherited set — no
    locks, no allocation beyond the list). Includes this spawn's own
    death_w: the child watches death_r only, and the owning parent's
    copy is the one that must be the last to close.

    Clears the inherited registry afterwards: the entries describe
    the PARENT's fd table, and in this child every one is now closed
    — a stale entry re-consulted later (its number possibly reused by
    a child-side fd) would close an unrelated descriptor.
    """
    for _dw in list(_LIVE_DEATH_W):
        try:
            os.close(_dw)
        except OSError:
            pass
    _LIVE_DEATH_W.clear()


def _after_fork_child_cleanup(
    _sweep: Callable[[], object] = _close_inherited_death_w_post_fork,
    _exit: Callable[[int], NoReturn] = os._exit,
) -> None:
    """Stop a child if its inherited-writer sweep raises."""
    # Retain both callables before fork, preserving registration ownership.
    try:
        _sweep()
    except BaseException:
        # Python ignores at-fork callback exceptions and otherwise resumes
        # the child. Do not continue with uncertain inherited pipe ownership.
        # The captured _exit needs no imports, locks or logging.
        _exit(126)


# Structural closure: run the sweep in EVERY child forked by this
# process — os.fork(), os.forkpty(), and multiprocessing's fork start
# method all route through the at-fork hooks. Without this, the
# contract held only at fork sites that opted in (the intermediate
# below, plus preexec's sweeper via its wholesale fd sweep): every
# other never-exec'ing fork — probe children, the Landlock-audit
# lane's target/tracer children until their own sweeps, fork-context
# pool workers for their whole lifetime — inherited registered
# death_w copies and pinned the cohort-teardown EOF for its window,
# and any NEW fork site silently re-opened the class. exec'ing
# children were never affected (os.pipe fds are CLOEXEC): subprocess
# children run these hooks too when a preexec_fn forces the Python
# fork path — harmless there, the sweep just precedes the exec's
# CLOEXEC clear — and plain fork_exec children skip the hooks but
# always exec.
#
# Deliberately NO `before=_DEATH_W_LOCK.acquire` /
# `after_in_*=release` pair (both directions weighed): holding the
# lock across every fork would extend the exact-snapshot guarantee
# to all forks, but _spawn's own intermediate fork below runs UNDER
# _DEATH_W_LOCK — a before-hook acquiring that non-reentrant Lock on
# the already-holding thread self-deadlocks at the fork, wedging
# every sandboxed spawn instantly. Unlocked, the sweep is still
# reuse-safe (close_death_w unregisters BEFORE closing and
# open_death_pipe registers AFTER creating, both under the lock, so
# a stale set entry can never name a reused fd); the residual is a
# microseconds-wide window on both edges — a just-created
# not-yet-registered death_w, and symmetrically a just-unregistered
# not-yet-closed one inside close_death_w — that the sweep misses,
# the transient pre-fix behaviour. _spawn's own fork below keeps
# fork-under-lock for the exact snapshot at the cohort-owning site.
os.register_at_fork(after_in_child=_after_fork_child_cleanup)


def _scrub_env_image_values(names: Iterable[bytes]) -> None:
    """Zero the VALUES of the named variables in this process's
    execve-time environment image (``mm->env_start..env_end``).

    ``fork()`` copies the parent's environ image verbatim and
    ``/proc/<pid>/environ`` serves exactly that region — so every
    un-exec'd process in the spawn chain re-publishes the invoking
    orchestrator's FULL environment (session credential included) to
    any reader the kernel's ptrace gate admits. That gate is the
    ``PTRACE_MODE_READ`` check, and for a dumpable same-cred target
    (an un-exec'd spawn-chain fork is both) it passes for every
    same-uid reader at every Yama scope: Yama's ``ptrace_scope``
    hooks only ATTACH-class access (``/proc/<pid>/mem``,
    ``PTRACE_ATTACH``/``SEIZE``), never environ reads — verified on
    a live scope-1 kernel, where a same-uid non-descendant environ
    read succeeds while ``/proc/<pid>/mem`` on the same pid is
    denied. Where a sandboxed reader IS denied on such a target,
    the denial is this sandbox's own Landlock ptrace scoping
    (out-of-domain target), never host Yama hardening: on any lane
    where host procfs is visible and no such domain intervenes
    (skip_pid_ns, operator-accepted degrades) the image is one
    ``/proc`` read away from the target.

    Values are zeroed in place; names survive, so ``getenv()`` of a
    scrubbed name returns the empty string and everything else is
    untouched. Best-effort by design: on any failure the image stays
    as-is — the fresh-procfs contract is the primary defense, this is
    depth for the shapes that retain host procfs.
    """
    try:
        import ctypes
        with open("/proc/self/stat", "rb") as _f:
            _fields = _f.read().rsplit(b") ", 1)[1].split()
        # proc(5): env_start / env_end are stat fields 50 / 51
        # (1-indexed); after splitting off "pid (comm) " the state
        # field is index 0, so 50 -> 47 and 51 -> 48.
        env_start, env_end = int(_fields[47]), int(_fields[48])
        if env_start <= 0 or env_end <= env_start:
            return
        _size = env_end - env_start
        _buf = ctypes.string_at(env_start, _size)
        for _name in names:
            _probe = _name + b"="
            _off = 0
            while True:
                _i = _buf.find(_probe, _off)
                if _i < 0:
                    break
                if _i == 0 or _buf[_i - 1] == 0:
                    _end = _buf.find(b"\0", _i)
                    if _end < 0:
                        _end = _size
                    _vstart = _i + len(_probe)
                    if _end > _vstart:
                        ctypes.memset(env_start + _vstart, 0,
                                      _end - _vstart)
                _off = _i + 1
    except Exception:  # noqa: BLE001 — dying-child-adjacent, never raise
        return


def _pipe_readable_until(fd: int, deadline: float) -> bool:
    """Bound a post-fork pipe wait using only already-imported modules."""
    poller = _select_mod.poll()
    poller.register(fd, _select_mod.POLLIN)
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        try:
            if poller.poll(int(remaining * 1000) + 1):
                return True
        except InterruptedError:
            continue


def _ipc_ns_identity() -> tuple[int, int]:
    """This process's IPC namespace. Raises OSError when unreadable."""
    st = os.stat("/proc/self/ns/ipc")
    return st.st_dev, st.st_ino


def _require_private_ipc_ns(caller_ipc_ns: tuple[int, int]) -> None:
    """Refuse unless this child has left ``caller_ipc_ns``.

    System V ids and keys are resolved in the current IPC namespace only,
    so this is what keeps an admitted shmat() away from host segments.
    """
    if _ipc_ns_identity() == caller_ipc_ns:
        msg = ("private System V shared memory needs an IPC namespace "
               "separate from the caller's")
        raise RuntimeError(msg)


def _write_setup_status(fd: int, category: bytes, reason: str = "") -> None:
    """Fork-safe write of a typed setup-failure status to the exec-status
    pipe.

    ``category`` is a single byte identifying WHICH step failed:
        b'M' mount-ns   b'L' Landlock   b'S' seccomp
        b'U' unshare (pid-ns)           b'X' target exec
        b'P' bind-source pin violation (a bind source stopped
             resolving to its validation-time inode — tamper signal;
             the caller must fail loud, never degrade)
        b'F' fresh-procfs mount failed under require_fresh_procfs
             (host-procfs visibility refused for an untrusted
             target — fail loud, operator override via
             RAPTOR_ALLOW_DEGRADED_UNTRUSTED=1)
        b'C' fail-closed child setup abort (unusable caller cwd=
             inside the pivoted root; a caller-named readable path
             that failed its ro bind; a mandatory hardening rlimit
             that could not apply) — fail loud, no degrade path.
             EVERY fail-closed child exit must write its byte first:
             a bare os._exit reads as EOF-no-byte, and the parent
             would have returned the aborted setup as a genuine
             target result. The parent default-DENIES categories it
             does not recognise.
        b'G' POSITIVE exec confirmation — written immediately before
             execvpe, the last child-side instruction that can fail
             silently having passed. Only ``G`` followed by EOF (or
             by an exec-failure ``X`` payload) reads as "the target
             ran": bare EOF used to mean "execed", so an INVOLUNTARY
             pre-exec child death that no fail-closed site could
             report — SIGKILL/OOM mid-setup — fabricated a genuine-
             looking CompletedProcess carrying the setup child's
             wait status. The parser maps missing confirmation to the
             synthetic category '!' (typed refusal in the parent,
             never a result — with one parent-side exemption: a
             signal death after the live pid was delivered to an
             exec_pid_callback is the caller's own documented kill
             channel, kept as a CompletedProcess; see the
             classification block above the result construction).
    ``reason`` is a short diagnostic. The whole payload is one ``os.write``
    well under PIPE_BUF (4096) so it lands atomically. Runs in a dying
    child after fork — must not raise and must not touch the Python logger
    (not fork-safe), so swallow everything.
    """
    # Broad by design: fork-safe last-chance status write in a dying
    # child (see docstring) — any propagation here would run the
    # parent's stack in the child.
    with contextlib.suppress(BaseException):
        if category == b"G":
            # The confirmation is a bare prefix: any reason bytes
            # would be misparsed as the next payload's category by
            # the parent's 'G:'-strip (only exec-failure writers
            # legitimately follow it).
            reason = ""
        payload = category + b":" + reason.encode("utf-8", "replace")[:512]
        os.write(fd, payload)


def _parse_setup_status(raw: bytes):
    """Parse the exec-status pipe contents the child wrote.

    Returns ``None`` only for the POSITIVE exec confirmation (``G``
    then EOF ⇒ the target execed; genuine result). A ``G`` followed
    by more bytes is an exec-failure report written after the
    confirmation (the ``X`` payloads) and parses as that payload.
    Everything else is ``(category, reason)`` — including EMPTY input:
    EOF without the confirmation byte means the child died during
    setup without reaching any reporting site (SIGKILL/OOM mid-setup),
    mapped to the synthetic category ``'!'`` so the parent refuses
    typed instead of returning the setup child's wait status as a
    fabricated target result. Kept standalone for unit-testing the
    contract.
    """
    if raw.startswith(b"G:"):
        raw = raw[2:]
        if not raw:
            return None
    if not raw:
        return (
            "!",
            "child terminated during sandbox setup without reporting "
            "(no exec confirmation on the status pipe — involuntary "
            "death: external SIGKILL, OOM kill, or a hard cap)",
        )
    return (
        chr(raw[0]),
        raw[2:].decode("utf-8", "replace") if len(raw) > 2 else "",
    )


def _drain_status_pipe(status_r: int, parent_fds: set, *, _observation=None):
    """Read and close the parent status pipe, retaining descriptive termination.

    Return the legacy verdict. Optional parent observation cannot replace it.
    Neither a prefix nor would-block independently proves target execution.

    MUST be called on EVERY parent exit path (including timeout/exception) so
    status_r never leaks — an fd leak here exhausts the table over a long
    scan and breaks all subsequent sandboxing. NON-BLOCKING is load-bearing
    under concurrency: a sibling thread's fork can transiently inherit our
    status_w (it's CLOEXEC, so closed at the sibling's exec, but held open
    until then), which would keep EOF from arriving — we must not block on
    it. Any real status from OUR child was written before it was reaped
    (above), so it is already buffered and a non-blocking read sees it; a
    sibling cannot inject data (it never writes our status_w).
    """
    raw = b""
    termination = "bound-reached"
    read_failed = False
    try:
        while len(raw) < 1024:
            try:
                chunk = os.read(status_r, 256)
            except BlockingIOError:
                termination = "would-block"
                break  # no (more) data — EOF-equivalent for our purposes
            if not chunk:
                termination = "read-eof"
                break
            raw += chunk
    except OSError as e:
        read_failed = True
        termination = "read-error"
        # An unreadable status pipe is NOT the same thing as EOF: EOF
        # means the write end closed cleanly (normally: the target
        # exec'd and CLOEXEC reaped status_w), while a read error means
        # we simply cannot know what the child reported. Keep whatever
        # bytes arrived before the error (a complete category byte is
        # the first byte, so a partial read still names the failed
        # step) and say so out loud — a silently-swallowed drain error
        # used to make a reported setup failure indistinguishable from
        # a clean exec, and consumers treated the resulting None as
        # proof the target ran.
        logger.warning(
            "sandbox: exec-status pipe drain failed (%s) — setup "
            "status %s for this run",
            e,
            "truncated" if raw else "unknown",
        )
    finally:
        parent_fds.discard(status_r)
        try:
            os.close(status_r)
        except OSError:
            pass
    parsed = _parse_setup_status(raw)
    if read_failed and (parsed is None or parsed[0] == "!"):
        # A damaged channel cannot prove execution or pre-exec death. Even
        # G: may hide a following X report; an empty read proves neither.
        parsed = ("!", "exec-status pipe read failed; "
                  "target execution status is unknown")
    if _observation is not None:
        try:
            _observation.append((parsed, termination, len(raw), raw.startswith(b"G:")))
        except Exception:
            pass  # Optional metadata does not change the legacy verdict.
    return parsed





def _should_warn_proc_mount_failure(proc_rc: int, libc_loaded: bool,
                                    expected_unavailable: bool) -> bool:
    """Decide whether the grandchild's fresh-proc-mount failure warrants
    a per-spawn stderr warning on the accepted-degrade lane.

    The parent-side probe (``check_pidns_fresh_proc_available``) makes
    the STATIC host condition — "the kernel refuses a fresh procfs
    remount in a nested user-ns" — a once-per-process WARNING plus a
    per-run ``pidns_proc_mount_unavailable`` posture stamp, so
    repeating it from every spawn is pure noise that buries real
    signals. Suppression is keyed to that EXACT probed condition:

    - mount attempted (libc loaded) and failed, probe predicted it →
      suppress (already logged once + stamped per run).
    - mount failed but the probe said this host CAN remount → warn:
      this is a genuinely different, unexpected degradation.
    - libc itself failed to load (mount never attempted) → warn: a
      different failure condition the probe never vouched for.
    - mount succeeded → nothing to warn about.

    Never consulted on the ``require_fresh_procfs`` contract lane —
    a contract violation fails the run loudly regardless of what the
    probe predicted.
    """
    if proc_rc == 0:
        return False
    if not libc_loaded:
        return True
    return not expected_unavailable


def _pidns_proc_mount_expectation(skip_pid_ns: bool) -> bool:
    """Parent-side (pre-fork): return True when the cached host probe
    says the grandchild's fresh procfs remount will fail.

    First time the condition is seen in this process, log ONCE at
    WARNING with the posture consequence; every later spawn logs at
    DEBUG only. The per-run posture is stamped separately by
    context.py (``sandbox_info["pidns_proc_mount_unavailable"]``) so
    forensic readers never depend on log dedup for the degradation
    record.
    """
    if skip_pid_ns or sys.platform != "linux":
        return False
    from .probes import check_pidns_fresh_proc_available
    if check_pidns_fresh_proc_available():
        return False
    if state.warn_once("_pidns_proc_mount_unavailable_warned"):
        logger.warning(
            "Sandbox: this host refuses a fresh procfs mount inside a "
            "nested user+pid namespace (common under containers with a "
            "masked host /proc) — /proc/<ns-pid> lookups will ENOENT "
            "for ptrace-family tools (gdb) inside sandboxed children, "
            "and the host-pid procfs listing surface stays visible on "
            "runs that accept the degrade. Logged once per process; "
            "affected runs are stamped pidns_proc_mount_unavailable "
            "in sandbox_info."
        )
    else:
        logger.debug(
            "Sandbox: fresh procfs remount unavailable for this spawn "
            "(static host condition, warned once earlier; run is "
            "stamped pidns_proc_mount_unavailable)."
        )
    return True


# Path to the raptor-gidmap-allow helper — same checkout-relative
# resolution as the coord-launcher.  When built and granted CAP_SETGID
# this binary writes gid_map WITHOUT denying setgroups, letting targets
# that call setgroups(2) during init (sudo, su, login) start normally.
GIDMAP_ALLOW_PATH = (
    Path(__file__).resolve().parent / "helpers" / "raptor-gidmap-allow"
)


def _gidmap_allow_available() -> str | None:
    """Return the path to raptor-gidmap-allow if built and capable.

    Probes once per process (cached in ``state._gidmap_allow_cache``).
    Returns the resolved path string if the binary exists and ``getcap``
    confirms ``cap_setgid``, else ``None``.
    """
    with state._cache_lock:
        if state._gidmap_allow_cache is not None:
            return state._gidmap_allow_cache or None
        result: str | bool = False
        try:
            if GIDMAP_ALLOW_PATH.is_file():
                # Trusted dirs only — getcap runs in the UNSANDBOXED
                # parent, and its output gates whether we exec the
                # helper; a PATH-resolved stub could vouch for (or
                # veto) anything. See probes._find_sandbox_binary.
                getcap = _find_sandbox_binary("getcap")
                if getcap:
                    r = subprocess.run(
                        [getcap, str(GIDMAP_ALLOW_PATH)],
                        capture_output=True, text=True, timeout=2,
                        check=False,
                    )
                    if "cap_setgid" in r.stdout:
                        result = str(GIDMAP_ALLOW_PATH)
        except (OSError, subprocess.SubprocessError):
            # Capability probe is best-effort; a probe failure
            # (unreadable path, missing/hung getcap) means "helper
            # unavailable", cached as False.
            pass
        state._gidmap_allow_cache = result  # type: ignore[assignment]
        return result or None  # type: ignore[return-value]


def mount_ns_available() -> bool:
    """Return True if the full mount-ns+newuidmap path is usable here.

    Gates on:
      - newuidmap + newgidmap binaries present
      - `newuidmap --help` is actually executable (catches permission
        weirdness / broken installs before we start spawning children)

    Unprivileged-user-ns + AppArmor sysctl is NOT re-checked here — the
    caller's `check_mount_available()` already gates on the sysctl, and
    run_sandboxed()'s own failure paths fall back cleanly if the child's
    unshare() returns EPERM at run time. A second fork-based probe here
    would double the startup cost on every cold sandbox() call.

    Takes `state._cache_lock` to match every other probe in the module;
    without it, concurrent first-calls (sandbox() from the main thread
    interacting with the asyncio proxy's thread) could double-probe and
    flap the cache between True and False.
    """
    with state._cache_lock:
        if state._mount_ns_available_cache is not None:
            return state._mount_ns_available_cache
        # Trusted-dirs resolution, never the inherited PATH: this is
        # the binary the parent will EXECUTE (unsandboxed) at step 6.
        # See probes._find_sandbox_binary.
        newuidmap = _find_sandbox_binary("newuidmap")
        newgidmap = _find_sandbox_binary("newgidmap")
        if not newuidmap or not newgidmap:
            state._mount_ns_available_cache = False  # type: ignore[assignment]
            return False
        try:
            import subprocess as _sp

            # `env=` to a stripped environment so the probe doesn't
            # inherit the parent's full env. Same rationale as the
            # adjacent sandbox probes: LD_PRELOAD / LD_LIBRARY_PATH
            # apply to setuid binaries (newuidmap is setuid root on
            # most distros) only via the ld-secure list, but other
            # env vars the binary inspects can still be operator-
            # controlled. Keep the probe consistent with the rest
            # of the sandbox-probe layer's env-hygiene posture.
            from core.config import RaptorConfig
            r = _sp.run(
                [newuidmap, "--help"],
                capture_output=True, timeout=2, check=False,
                env=RaptorConfig.get_safe_env(),
            )
            _ = r.returncode  # binary is callable
        except Exception:  # noqa: BLE001
            state._mount_ns_available_cache = False  # type: ignore[assignment]
            return False
        state._mount_ns_available_cache = True  # type: ignore[assignment]
        return True


def _idmap_denied_in_self_owned_userns(stderr: str) -> bool:
    """Diagnostic-only detector for the nested-userns id-map refusal.

    True when a newuidmap/newgidmap EPERM happened while THIS process
    runs inside a user namespace owned by its own (non-root) uid —
    i.e. pid 1 is our own init, not the root-owned system init
    (rootless container, pid-namespaced test runner). There the
    subuid/subgid range is unmapped in the writer's namespace, so the
    kernel refuses range map writes no matter what /etc/subuid or the
    setuid helpers say — "fix the host" advice would mislead. Never
    changes behaviour: the caller only appends explanatory text.
    """
    if "Operation not permitted" not in stderr or os.getuid() == 0:
        return False
    import array
    import fcntl
    ns_get_owner_uid = 0xB704  # _IO(0xb7, 0x4) — linux/nsfs.h
    try:
        fd = os.open("/proc/1/ns/user", os.O_RDONLY)
    except OSError:
        # Cannot even open pid 1's ns/user: the normal unprivileged
        # posture on a real host — not the nested case.
        return False
    try:
        owner = array.array("I", [0])
        fcntl.ioctl(fd, ns_get_owner_uid, owner, True)
    except OSError:
        return False
    finally:
        os.close(fd)
    return owner[0] == os.getuid()


def _run_newuidmap(child_pid: int, binary: str, mapping_lines: Sequence[str]) -> None:
    """Invoke newuidmap or newgidmap with the given mapping lines.

    `mapping_lines` is a flat list of strings passed as positional args:
        [inside_id_0, outside_id_0, count_0, inside_id_1, outside_id_1, count_1, ...]
    Example for `0 <host_uid> 1`:  ["0", "1000", "1"]
    """
    cmd = [binary, str(child_pid)] + list(mapping_lines)
    # Same env-hygiene as the probe above. newuidmap/newgidmap are
    # setuid root on most distros; the dynamic loader's secure-mode
    # filter strips LD_PRELOAD etc. for those automatically, but
    # belt-and-braces the env hygiene anyway.
    from core.config import RaptorConfig
    r = subprocess.run(
        cmd, capture_output=True, text=True, timeout=5, check=False,
        env=RaptorConfig.get_safe_env(),
    )
    if r.returncode != 0:
        msg = (
            f"{binary} for child {child_pid} failed "
            f"(rc={r.returncode}, stderr={r.stderr.strip()!r})"
        )
        if _idmap_denied_in_self_owned_userns(r.stderr):
            msg += (
                " — this process is inside an unprivileged nested "
                "user namespace (pid 1's user namespace is owned by "
                "this uid), where subuid/subgid-range maps cannot be "
                "written: the range is unmapped here, so the kernel "
                "refuses the write regardless of host configuration"
            )
        raise RuntimeError(msg)


def _map_own_ids_unprivileged(child_pid: int, inside_id: int) -> None:
    """Map only the caller's own IDs, using the kernel's unprivileged path.

    The caller holds this live child at the pre-exec handshake. Pin its proc
    directory once. No subordinate ranges or privileged helper are involved;
    the kernel authorises each write. Denying setgroups is mandatory here.
    """
    uid, gid = os.getuid(), os.getgid()
    if uid == 0 or inside_id not in (0, 1000):
        raise ValueError("Own-ID mapping requires a non-root caller and a supported namespace ID")
    proc_fd = os.open(f"/proc/{child_pid}", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        for name, value in (("uid_map", f"{inside_id} {uid} 1\n"),
                            ("setgroups", "deny\n"),
                            ("gid_map", f"{inside_id} {gid} 1\n")):
            fd = os.open(name, os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=proc_fd)
            try:
                payload = value.encode("ascii")
                if os.write(fd, payload) != len(payload):
                    raise OSError("Short own-ID map write")
            finally:
                os.close(fd)
    finally:
        os.close(proc_fd)



def _require_key_mapping_identity() -> None:
    """Protected launches admit only the caller's unprivileged single IDs.

    This is numeric identity validation, not account/NSS discovery. Protected
    profiles cannot require mutable supplementary groups: the kernel own-ID
    path denies setgroups. Existing supplementary groups are not claimed to
    have been erased by this check or by the namespace mapping.
    """
    uid, gid = os.getuid(), os.getgid()
    if uid == 0 or uid != os.geteuid() or gid != os.getegid():
        from ._private_view import refusal_of_root
        raise refusal_of_root(
            "protected keys require non-root matching real/effective mapping identities")


def _map_key_ids_unprivileged(child_pid: int, inside_id: int) -> None:
    """Never discover/run a privileged helper for protected-key mapping.

    A failed or partial map is terminal; no helper fallback can retry it.
    Namespace ID 1000 is the existing protected-key child identity.
    """
    from .errors import SandboxSetupError

    _require_key_mapping_identity()
    if inside_id != 1000:
        raise SandboxSetupError("protected-key namespace identity is unsupported")
    _map_own_ids_unprivileged(child_pid, inside_id)


def _mirror_signal_exit(
    signum: int, prctl: Callable[[int, int, int, int, int], int] | None,
) -> NoReturn:
    """Mirror a target signal without core-dumping the trusted watcher.

    Linux piped core collectors ignore RLIMIT_CORE. This process still has
    the trusted parent's address space, and never execs again: clear its
    dumpability before re-raising the target's signal. The callable is
    resolved in the parent so this final child path imports nothing.
    """
    suppressed = False
    if prctl is not None:
        try:
            suppressed = prctl(4, 0, 0, 0, 0) == 0  # PR_SET_DUMPABLE, disabled
        except Exception:  # noqa: BLE001 — retain the original signal on a dying child
            pass
    if not suppressed:
        warn_post_fork(
            b"sandbox: trusted watcher could not disable core collection before signal exit\n")
    try:
        signal.signal(signum, signal.SIG_DFL)
    except (OSError, ValueError):
        pass
    os.kill(os.getpid(), signum)
    os._exit(128 + signum)


def _set_rlimits(limits: dict, status_fd: "int | None" = None) -> None:
    """Apply rlimits in the child. Mirrors preexec.py's _set_limits but
    designed to run before mount ops / Landlock / seccomp.

    Each rlimit applies independently — a single failure no longer
    aborts the rest. Failures surface via fork-safe stderr warning so
    operators can spot when a documented cap silently became a no-op.
    One deliberate exception: RLIMIT_CORE is fail-closed — if
    suppressing coredumps fails, the child reports category 'C' on
    ``status_fd`` (the exec-status pipe — a bare exit would read as
    "target execed" in the parent), warns, and os._exit(99)s rather
    than continuing (see the inline rationale).
    """
    from .preexec import _DEFAULT_LIMITS, _apply_stack_limit
    try:
        _apply_stack_limit(limits.get("stack_mb", _DEFAULT_LIMITS["stack_mb"]))
    except (ValueError, OSError) as exc:
        if status_fd is not None:
            _write_setup_status(status_fd, b"C", "requested stack limit could not apply: " + str(exc))
        warn_post_fork(b"sandbox: requested stack limit could not apply; refusing exec\n")
        os._exit(99)
    mem = limits.get("memory_mb", _DEFAULT_LIMITS["memory_mb"])
    file_mb = limits.get("max_file_mb", _DEFAULT_LIMITS["max_file_mb"])
    cpu = limits.get("cpu_seconds", _DEFAULT_LIMITS["cpu_seconds"])
    nofile = limits.get("nofile", _DEFAULT_LIMITS.get("nofile", 0))
    mem_bytes = mem * 1024 * 1024
    file_bytes = file_mb * 1024 * 1024
    if mem > 0:
        try:
            resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
        except (ValueError, OSError):
            warn_post_fork(b"sandbox: _set_rlimits RLIMIT_AS setrlimit failed -- memory cap not applied\n")
    if file_mb > 0:
        try:
            # An inherited protective cap may be stricter than our default.
            # Never raise either inherited limit, even if this process has
            # enough privilege to do so. Finite zero is a real cap.
            inherited_soft, inherited_hard = resource.getrlimit(resource.RLIMIT_FSIZE)
            for inherited in (inherited_soft, inherited_hard):
                if inherited != resource.RLIM_INFINITY:
                    file_bytes = min(file_bytes, inherited)
            resource.setrlimit(resource.RLIMIT_FSIZE, (file_bytes, file_bytes))
        except (ValueError, OSError):
            warn_post_fork(b"sandbox: _set_rlimits RLIMIT_FSIZE setrlimit failed -- file-size cap not applied\n")
    if cpu > 0:
        try:
            resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 1))
        except (ValueError, OSError):
            warn_post_fork(b"sandbox: _set_rlimits RLIMIT_CPU setrlimit failed -- cpu cap not applied\n")
    if nofile > 0:
        try:
            # Clamp to the inherited hard limit — raising it needs
            # CAP_SYS_RESOURCE (host caps, not user-ns caps).
            _, _hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            _eff = (nofile if _hard == resource.RLIM_INFINITY
                    else min(nofile, _hard))
            resource.setrlimit(resource.RLIMIT_NOFILE, (_eff, _eff))
        except (ValueError, OSError):
            warn_post_fork(b"sandbox: _set_rlimits RLIMIT_NOFILE setrlimit failed -- fd-exhaustion bound not applied\n")
    # RLIMIT_CORE is unconditional for ordinary core files. Linux piped
    # collectors can ignore it; trusted signal mirroring also disables
    # dumpability in _mirror_signal_exit. Without RLIMIT_CORE=0 the kernel
    # may write a core
    # dump containing the full address-space (including secrets the
    # process read under Landlock's permissive default read policy).
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError) as exc:
        _errno = getattr(exc, "errno", 0) or 0
        if status_fd is not None:
            _write_setup_status(
                status_fd, b"C",
                f"RLIMIT_CORE setrlimit failed (errno={_errno}) — "
                f"coredump suppression is mandatory")
        try:
            os.write(2, b"sandbox: _spawn: RLIMIT_CORE setrlimit failed "
                     b"(errno=%d), exiting\n" % _errno)
        except OSError:
            pass
        os._exit(99)


_CHILD_CLEANUP_TIMEOUT_S = 5.0
# How long a timed-out launch may take, after its teardown, to be seen gone.
_TIMEOUT_PROOF_S = 10.0


def _kill_and_reap(pid: int) -> bool | None:
    """SIGKILL `pid` AND its descendants, then reap. Best-effort — if
    the child already exited (ProcessLookupError) or was reaped
    elsewhere (ChildProcessError), we just return.

    Returns True if this call reaped it, False if it is still our unreaped
    child, and None if it was not ours to wait for: its number may be in use
    again.

    Cleanup waits share a bounded monotonic deadline, including when
    signaling is unavailable. The caller must be the sole reaper until
    this function returns,
    including against other threads and SIGCHLD handlers. WNOWAIT observes
    ownership; it is not a lock against another waitpid(). Suppressing
    ESRCH cannot protect against signalling a successfully recycled PID.
    Production callers own these directly forked children exclusively.

    Crucially this also kills the child's PROCESS GROUP, not just the
    direct child PID. Children spawned via ``start_new_session=True``
    become session leaders, and their descendants (think: codeql Java
    spawning python_tracer.py + multiprocessing forkserver workers)
    live in the same session group as the leader. ``os.kill(pid, …)``
    and ``pidfd_send_signal(pidfd, …)`` only target the leader; the
    descendants get reparented to init and run forever as orphans.
    Pre-fix this produced wedged codeql trees that accumulated CPU
    time for weeks. ``os.killpg(pgid, …)`` sends the signal to every
    process whose PGID matches the leader's — which is what we want.

    The pidfd path is kept as a defence-in-depth FIRST send (kills the
    leader's thread group reliably even if the leader has changed its
    PGID via setpgid). The killpg send follows to cover any descendants
    that stayed in the original group. Both raise ProcessLookupError
    silently — by the time the second call fires the first may have
    swept the leader; that's fine.
    """
    if type(pid) is not int or not 0 < pid <= 0x7fffffff:
        return None
    deadline = time.monotonic() + _CHILD_CLEANUP_TIMEOUT_S

    def owns_child() -> bool:
        # WNOWAIT preserves even a terminal leader until group cleanup.
        while True:
            try:
                os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                return True
            except InterruptedError:
                if time.monotonic() >= deadline:
                    logger.warning("sandbox: child %d ownership check timed out", pid)
                    return False
            except OSError as exc:
                if (not isinstance(exc, (ChildProcessError, ProcessLookupError))
                        and exc.errno not in (errno.ECHILD, errno.ESRCH)):
                    logger.warning("sandbox: child %d ownership check failed: %s", pid, exc)
                return False

    if not owns_child():
        return None
    pidfd_open = getattr(os, "pidfd_open", None)
    pidfd_send_signal = getattr(signal, "pidfd_send_signal", None)
    # Capture the PGID FIRST — before any signal fires. If the leader
    # has been reaped elsewhere already, ``getpgid`` raises
    # ProcessLookupError and we skip the killpg cleanly; if the
    # leader called ``setpgid()`` to migrate to a different group, we
    # get the actual current PGID rather than assuming it equals
    # ``pid``. Both cases are why we CAN'T fall back to
    # ``os.killpg(pid, ...)`` after the pidfd/kill send lands: by
    # then the PID may have been reused by an unrelated process, and
    # ``killpg`` would signal whichever group that new process
    # happens to lead.
    try:
        pgid = os.getpgid(pid)
    except OSError as exc:
        pgid = None
        if exc.errno != errno.ESRCH:
            logger.warning("sandbox: child %d group lookup failed: %s", pid, exc)
    needs_pid_signal = True
    if pidfd_open is not None and pidfd_send_signal is not None:
        pidfd = -1
        try:
            try:
                pidfd = pidfd_open(pid)
            except (ProcessLookupError, OSError):
                pidfd = -1
            if pidfd >= 0:
                try:
                    pidfd_send_signal(pidfd, signal.SIGKILL)
                    needs_pid_signal = False
                except (AttributeError, OSError) as exc:
                    needs_pid_signal = getattr(exc, "errno", None) != errno.ESRCH
        finally:
            if pidfd >= 0:
                try:
                    os.close(pidfd)
                except OSError:
                    pass
    if needs_pid_signal:
        if not owns_child():
            return None
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError as exc:
            if exc.errno != errno.ESRCH:
                logger.warning("sandbox: child %d kill failed: %s", pid, exc)
    # Belt-and-braces: kill the whole process group so descendants
    # (codeql java → index.py → python_tracer.py → forkserver workers)
    # don't get orphaned to init. Uses the PGID captured pre-signal
    # above so we never target a group led by a PID-reuse victim.
    #
    # Confused-deputy guard: with the supported start_new_session=
    # False escape hatch (or a helper forked into the caller's own
    # group, e.g. a hung tracer) the captured PGID can be RAPTOR'S
    # OWN — an unconditional killpg would SIGKILL the orchestrator
    # and every unrelated same-group process on a timeout the target
    # itself provoked. Never signal our own group; the direct
    # pid/pidfd kill above already handled the leader, which is all
    # that exists in that shape.
    own_pgid = None
    if pgid is not None:
        try:
            own_pgid = os.getpgrp()
        except OSError as exc:
            logger.warning("sandbox: own group lookup failed; skipping group signal: %s", exc)
    if pgid is not None and own_pgid is not None and pgid != own_pgid:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
    while True:
        try:
            waited, status = os.waitpid(pid, os.WNOHANG)
        except InterruptedError:
            pass
        except OSError as exc:
            if not isinstance(exc, ChildProcessError) and exc.errno != errno.ECHILD:
                logger.warning("sandbox: child %d reap failed: %s", pid, exc)
            return None
        else:
            if waited == pid and (os.WIFEXITED(status) or os.WIFSIGNALED(status)):
                return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            logger.warning("sandbox: child %d did not reap within cleanup budget", pid)
            return False
        time.sleep(min(0.01, remaining))


def _teardown_target(child_pid: int, death_w: int, parent_fds: set,
                     grace_s: float = 1.0) -> bool | None:
    """Timeout/exception teardown for the intermediate child and the
    sandboxed target it forked.

    ``_kill_and_reap(child_pid)`` alone has a kill-escape on this
    path: it SIGKILLs the intermediate — which holds the death-pipe
    watcher (the ``select`` loop on ``death_r``) — and then killpg's
    the intermediate's process group. A hostile target that called
    ``setsid()``/``setpgid()`` has LEFT that group, carries no
    PR_SET_PDEATHSIG, and ``death_w`` used to close only in the outer
    ``finally`` — after the watcher was already dead — so nothing
    signalled the target and it outlived the run teardown with its
    write grants (output dir, /tmp) still live.

    Close ``death_w`` FIRST, while the watcher is still alive: the
    intermediate's select loop reads EOF and SIGKILLs the grandchild
    BY PID — session/process-group escapes don't help, and in the
    pid-ns case killing the namespace's init collapses every process
    inside it, including double-forked stragglers. Give the watcher a
    short grace window to do that sweep (it polls every 50 ms and
    ``_exit(137)``s when done), then fall back to the usual
    ``_kill_and_reap`` for every remaining case: watcher already past
    its loop, wedged intermediate, pre-exec failures where no
    grandchild exists yet, or an already-reaped child.

    Observe exit without reaping: the zombie pins the numeric PID/PGID
    until the final sweep. If another owner already reaped it, do not
    signal cached numbers, which may now belong to unrelated processes.

    Returns what :func:`_kill_and_reap` says about the intermediate child.
    """
    reaped = None

    def kill_and_reap():
        nonlocal reaped
        reaped = _kill_and_reap(child_pid)

    def graceful_stop():
        if death_w in parent_fds:
            parent_fds.discard(death_w)
            close_death_w(death_w)
            deadline = time.monotonic() + grace_s
            while time.monotonic() < deadline:
                try:
                    status = os.waitid(os.P_PID, child_pid,
                                       os.WEXITED | os.WNOHANG | os.WNOWAIT)
                except InterruptedError:
                    continue
                except (ChildProcessError, ProcessLookupError):
                    return
                except OSError as exc:
                    logger.warning("sandbox: graceful child wait failed; forcing cleanup: %s", exc)
                    break
                if status is not None:
                    break
                time.sleep(0.01)
    _retire_parent_resources(graceful_stop, kill_and_reap)
    return reaped


def _proxy_worker_remains() -> bool:
    """A worker that read a target's bytes is left, or ran unconfined.

    Ask only once the launch's own processes are gone, so that none of them
    can send the next worker anything.
    """
    module = sys.modules.get("core.sandbox.parser_jail")
    return module is not None and not module.retire_worker(idle=False)


def _setup_confirmed(setup_status, observation) -> bool:
    """The setup child reported that the target execed, and nothing after it."""
    return (setup_status is None and observation is not None
            and observation[0] is None and observation[1] == "read-eof"
            and observation[3] is True)


def _supervisor_gone(child_pid: int, reaped: bool | None, deadline: float) -> bool:
    """Whether our own setup child is reaped, waiting for it until *deadline*.

    *reaped* is what the teardown reported. Only a child that is still ours is
    waited for. Any other number may by now be a child of another thread.
    """
    if reaped is not False:
        return reaped is True
    while True:
        try:
            if os.waitpid(child_pid, os.WNOHANG)[0] == child_pid:
                return True
        except InterruptedError:
            pass
        except ChildProcessError:
            return False  # Something else took its status.
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.01)


def _reap_tracer(tracer_pid: int, timeout_s: float = 2.0) -> None:
    """Wait for the audit-mode tracer subprocess to exit, then reap it.

    The tracer's main loop terminates when its `traced` set goes empty
    (all tracees have exited), which happens shortly after the target
    child reaches the parent's waitpid. Allow up to `timeout_s` for
    natural exit; SIGKILL + reap if it hangs (shouldn't happen in
    practice — PTRACE_O_EXITKILL has already cleared any orphaned
    tracees, leaving the tracer with nothing to wait for).
    """
    # time.monotonic() — wall clock (time.time()) can jump backward
    # under NTP/manual `date` adjustments, leaving the deadline never
    # expiring (or expiring instantly). monotonic is guaranteed
    # non-decreasing.
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            pid, _ = os.waitpid(tracer_pid, os.WNOHANG)
        except InterruptedError:
            continue
        except ChildProcessError:
            return  # already reaped by someone else
        except OSError as exc:
            logger.warning("sandbox: tracer wait failed; forcing cleanup: %s", exc)
            break
        if pid != 0:
            return
        time.sleep(0.02)
    # Tracer didn't exit; force.
    _kill_and_reap(tracer_pid)


def _sweep_stale_audit_configs(max_age_s: float = 3600.0) -> None:
    """Remove stale raptor-audit-cfg-* tempfiles in /tmp owned by
    the current UID — LEGACY-ORPHAN cleanup only.

    Current spawns never mint these files: the audit config is an
    anonymous memfd (_evidence_mod.anonymous_fd) passed to the tracer
    as /proc/self/fd/N, so there is nothing on disk to leak. Files
    matching the pattern are orphans from runs of older versions
    (whose mkstemp'd configs leaked when both processes were
    SIGKILL'd mid-audit). Accumulation was slow but real on
    long-lived dev machines; the sweep stays until those hosts have
    cycled their tempdirs.

    Runs on EVERY engaged-audit spawn. Safe even against a
    same-host process still running an OLD version because of the
    ``max_age_s`` floor: that version's live configs existed only for
    the seconds between mkstemp and the tracer parsing (then
    deleting) them — an hour-old file is unambiguously an orphan.
    (The floor also fixed a latent race in the previous
    once-per-process form, which could delete a concurrent process's
    just-minted config.) Same-UID-only — never touch other operators'
    files. Best-effort: any unlink failure is silently ignored (file
    may have been cleaned up by another process, or ownership
    changed).
    """
    import glob
    import tempfile as _tempfile
    import time as _time
    my_uid = os.getuid()
    now = _time.time()
    # Sweep ``$TMPDIR`` when set, not the hardcoded ``/tmp``. On macOS
    # ``tempfile`` defaults to a per-UID ``/var/folders/...`` path; on
    # space-constrained Linux dev boxes ``TMPDIR=/data/tmp``. Pre-fix
    # the hardcoded ``/tmp`` glob silently never matched the actual
    # tempfile location on those systems, so stale audit-config files
    # accumulated under ``$TMPDIR`` indefinitely.
    tmp_root = _tempfile.gettempdir()
    for path in glob.glob(f"{tmp_root}/raptor-audit-cfg-*.json"):
        try:
            st = os.lstat(path)
            if st.st_uid != my_uid:
                continue
            if now - st.st_mtime < max_age_s:
                continue  # possibly a concurrent spawn's live config
            os.unlink(path)
        except OSError:
            continue


def _cleanup_stub(root_dir: str) -> None:
    """Remove a sandbox-root stub without following raced directory links.

    The parent is unrestricted: a confined sibling sharing the temporary
    tree must not be able to steer its cleanup through a symlink. A manual
    os.walk(followlinks=False) does not pin ancestors of subsequent unlinks.
    Use only the stdlib's descriptor-based rmtree; on platforms without
    that implementation, leave non-empty stubs rather than risk host files.
    """
    try:
        os.rmdir(root_dir)
        return
    except OSError:
        pass
    if getattr(shutil.rmtree, "avoids_symlink_attacks", False):
        shutil.rmtree(root_dir, ignore_errors=True)



def _pin_one_source(key: str) -> int:
    """Pin one canonical bind-source path as an O_PATH fd.

    Work subdirs minted by ``core.sandbox.work_dir`` carry a recorded
    verification identity. For those keys the walk follows the
    verification-time resolved path (NOT a fresh ``realpath``, which
    would follow a symlink swapped in after the helper returned), and
    the pinned inode must BE the verified one — a mismatch raises the
    bind-pin tamper errno so the caller's required-pin handling fails
    the spawn closed instead of binding a replacement. Unregistered
    paths keep the realpath-immediately-before-walk contract
    (``core.sandbox._pathpin`` module docstring).
    """
    from ._pathpin import open_pinned, PythonRuntimeAlias
    from .work_dir import verified_subdir_identity

    if isinstance(key, PythonRuntimeAlias):
        return key.open_source()

    identity = verified_subdir_identity(key)
    if identity is None:
        return open_pinned(os.path.realpath(key))
    walk_path, want_dev, want_ino = identity
    fd = open_pinned(walk_path)
    try:
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) != (want_dev, want_ino):
            raise OSError(
                _PIN_TAMPER_ERRNO,
                f"bind source {key!r} no longer resolves to its "
                f"verified work-subdir inode (dev/ino "
                f"{st.st_dev}/{st.st_ino} != recorded "
                f"{want_dev}/{want_ino}); refusing to pin the "
                f"replacement",
            )
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    return fd


def _pin_bind_sources(
    target: str | None,
    output: str | None,
    rootfs: str | None,
    readable_paths: Iterable[str] | None,
    writable_extra_paths: Iterable[str] | None = None,
) -> dict[str, int]:
    """Validation-time O_PATH pins for every mount-ns bind SOURCE.

    Runs in the PARENT, before the fork. Each returned fd names the
    inode the bind source resolved to at this moment — the same moment
    the caller's validation saw it — via a symlink-refusing component
    walk (``open_pinned``; benign pre-existing symlinks resolve at the
    ``realpath`` step, a symlink appearing mid-walk refuses with
    ELOOP). The fds survive the fork into the mount-ns child, which
    refuses each bind unless the source still resolves to the
    validation-pinned inode (identity check against the held fd —
    see ``mount_ns._bind_pinned_source``; the fd cannot be mounted
    directly because mount(2) rejects bind sources on a
    foreign-mount-namespace vfsmount). This closes the
    pre-planted-symlink steering class for the entire
    validation→mount window (fork, newuidmap handshake, mount setup),
    not just the mount-time walk's own microseconds: a post-validation
    swap can only fail the spawn loudly, never redirect a bind. The
    held fd also keeps the validation-time inode allocated, so its
    (st_dev, st_ino) identity cannot be recycled by a replacement.

    Keys are ``canonical_bind_path`` of the caller path — abspath
    plus leading-double-slash collapse, matching the child-side
    canonicalisation in ``setup_mount_ns`` (a ``//``-spelled path
    must find its pin under the same key the child looks up). ``target`` /
    ``output`` / ``rootfs`` pins are REQUIRED — a failure to pin (the
    path vanished, or a component swapped to a symlink mid-walk)
    raises the corresponding OSError, before any fork happens; the
    caller (``run_sandboxed``) converts it to SandboxSetupError so it
    can never ride the environmental degrade ladder into a fallback
    tier the planted path would steer.
    ``readable_paths`` entries that cannot be pinned are SKIPPED, and
    the child then refuses to bind them at all (matching the previous
    "not a dir or file → skip" behaviour, minus the late
    re-resolution). Entries under a per-process procfs magic link
    (``/proc/self/*``, ``/proc/thread-self/*``) are never pinned:
    their identity is per-reader by construction, so a pin taken here
    could never match any child's walk, and the child serves them
    through the /proc mount instead of a bind.

    Fds carry O_CLOEXEC: they survive every fork in the spawn chain
    but never leak across an exec (newuidmap, tracer, target). The
    caller must close them — parent-side right after the fork,
    child-side after ``setup_mount_ns`` returns; every returned fd is
    closed here on failure, so no fd leaks when this raises.
    """
    readable_paths = tuple(readable_paths or ())
    aliases = _pathpin.python_runtime_aliases(readable_paths)
    fds: dict[str, int] = {}
    try:
        # writable_extra_paths (out-of-view writable grants carried
        # into the view as read-write binds) join the REQUIRED class:
        # a write-bind whose source cannot be pinned is exactly the
        # steering surface the required posture exists for.
        for req in (target, output, rootfs,
                    *(writable_extra_paths or ())):
            if not req:
                continue
            key = _canonical_bind_path(req)
            if isinstance(req, _pathpin.PythonRuntimeAlias) or key in aliases:
                raise OSError(errno.EINVAL, "automatic Python runtime bindings cannot be writable sources")
            if key in fds:
                continue
            fds[key] = _pin_one_source(key)
        for extra in (readable_paths or ()):
            if not extra:
                continue
            key = (_canonical_bind_path(extra.alias)
                   if isinstance(extra, _pathpin.PythonRuntimeAlias) else _canonical_bind_path(extra))
            if key in fds:
                continue
            if _is_per_process_procfs(key):
                # Per-reader procfs magic-link paths: the child never
                # binds these (setup_mount_ns skips them — procfs
                # serves them per-reader already), and a pin taken
                # here would name THIS process's file, an identity no
                # other process's walk can reproduce. Nothing to pin.
                continue
            try:
                fds[key] = _pin_one_source(aliases.get(key, key))
            except OSError as _pin_exc:
                if key in aliases or _pin_exc.errno == _PIN_TAMPER_ERRNO:
                    # A registered work-subdir identity mismatch is a
                    # tamper signal, never a skippable "path absent on
                    # this host" shape — fail the spawn closed.
                    raise
                # Non-pinnable readable path (typically: does not
                # exist on this host — /lib64 on non-multilib, an
                # optional tool dir). The child skips unpinned
                # extra_ro_paths entries outright.
                continue
        return fds
    except BaseException:
        for fd in fds.values():
            with contextlib.suppress(BaseException):
                os.close(fd)
        raise


def _subid_range(path: str, user: str, numeric_id: str) -> tuple[int, int] | None:
    """First /etc/subuid|/etc/subgid entry for the user (matched by name
    or numeric id), as ``(start, count)``. None when absent/unreadable —
    the caller degrades to the single-id mapping with a warning.

    Count is capped at 65535: the consumer maps the range at child id
    1 with id 0 taken by the mapped host id, so 65535 keeps the whole
    child id space within the conventional 2^16 container range. The
    consumer clamps to the same value (belt-and-braces); the producer
    previously capped one higher (65536), a silent off-by-one between
    the two sites. Raising either cap buys nothing (no image
    entrypoint needs ids above the 2^16 convention) while a lower one
    breaks images that chown to high ids — change both together or
    neither.
    """
    try:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            parts = line.strip().split(":")
            if len(parts) == 3 and parts[0] in (user, numeric_id):
                return int(parts[1]), min(int(parts[2]), 65535)
    except (OSError, ValueError):
        return None
    return None


def _mount_lane_temp_env(env: dict, *, writable_paths: list,
                         target: str | None, output: str | None,
                         rootfs: str | None) -> dict:
    """Point temp variables the mount tree does not serve at ``/tmp``.

    A host TMPDIR outside ``/tmp`` is not bind-mounted, so a child that
    inherits the variable is steered to a directory that does not exist
    after pivot_root and every tempfile-using tool fails. The child's
    private tmpfs is at ``/tmp``. Values under ``/tmp`` stay (mount setup
    re-creates them), as do values inside a writable path that survives
    :func:`_drop_host_tmpdir_grants`. No host path is granted here.
    """
    served = ["/tmp", *_drop_host_tmpdir_grants(
        list(writable_paths), target=target, output=output, rootfs=rootfs)]
    served = [os.path.realpath(path) for path in served]
    stale = {}
    for name in ("TMPDIR", "TEMP", "TMP"):
        value = env.get(name)
        if not value:
            continue
        real = os.path.realpath(value)
        if not any(real == path or real.startswith(path.rstrip("/") + "/")
                   for path in served):
            stale[name] = "/tmp"
    return {**env, **stale} if stale else env


def _drop_host_tmpdir_grants(
    writable: list[str],
    target: str | None,
    output: str | None,
    rootfs: str | None,
) -> list[str]:
    """Filter a host-custom TMPDIR grant out of a mount-tree spawn's
    writable set.

    The context's writable baseline carries ``tempfile.gettempdir()``.
    When the host TMPDIR is customised (per-session scratch dirs,
    build-farm scratch mounts), that path exists only on the HOST
    filesystem: the mount-tree child pivots onto a fresh tmpfs at
    /tmp, so the post-pivot Landlock grant-open fails and the child
    emits ``sandbox: Landlock writable path could not be opened`` on
    stderr. That line lands in the PAYLOAD's captured stderr, where
    consumers reading a tool's diagnostics (PoC-compile evidence,
    build-failure summaries) misattribute it as the tool failing.

    Dropping the entry costs nothing on this lane: the baseline adds
    ``/tmp`` alongside the custom-tmpdir grant, and the child's temp
    env is served inside the tmpfs for the shapes that matter —
    branded TMPDIR values are rewritten out of the target-bound env,
    unbranded /tmp-rooted ones are re-created inside the private /tmp
    (mount_ns step 7b), and an UNBRANDED TMPDIR outside /tmp is
    re-pointed at the private /tmp by ``_mount_lane_temp_env``.
    Entries that are also the bind-mounted target/output/
    rootfs are kept — those exist post-pivot by construction, and
    removing them would revoke a caller-requested write surface. The
    LITERAL ``/tmp`` entry is always kept: on hosts where /tmp itself
    is a symlink, its realpath equals the host-tmpdir realpath, but
    the entry names the per-sandbox tmpfs and dropping it would
    revoke the child's /tmp.
    """
    import tempfile
    host_tmp = os.path.realpath(tempfile.gettempdir())
    if host_tmp == "/tmp":
        return writable
    bound = {os.path.abspath(p) for p in (target, output, rootfs) if p}

    def _keep(path: str) -> bool:
        abspath = os.path.abspath(path)
        if abspath == "/tmp" or abspath in bound:
            return True
        return os.path.realpath(path) != host_tmp

    return [p for p in writable if _keep(p)]


def _anchor_grants_to_bind_view(
    grant_paths: list,
    target: str | None,
    output: str | None,
    rootfs: str | None,
    readable_paths: Iterable[str] | None,
    *,
    kind: str,
) -> tuple[list, list[str]]:
    """Re-anchor Landlock rule paths for a MOUNT-TREE spawn — whose
    rule opens happen POST-pivot inside the bind view — and plan the
    deliberate view extension for legitimate out-of-view grants.

    Returns ``(rule_paths, carry_rw_paths)``: the rule list to hand
    Landlock, and the out-of-view WRITABLE grant roots the spawn must
    bind read-write into the view (pinned like every other bind
    source) so the grant is honoured on the mount lane instead of
    dying at the rule open.

    Three shapes where the parent-side host-view ``realpath`` names a
    tree the mount view does not carry, all previously surfacing as a
    buried "Landlock ... path could not be opened" child warning
    followed by EACCES at first use:

    * a grant naming a bind target through a symlink spelling (an
      ``output=`` that is a symlink): the view serves the pinned
      inode AT THE BIND PATH, while the host realpath resolves to the
      symlink's destination — absent from the view. Grants matching a
      bind target (by canonical bind path, or by realpath — the
      resolved spelling of the same source) become
      :class:`~._pathpin.ViewAnchoredPath` entries: the child opens
      the bind path post-pivot, symlink-free by construction (the
      bind machinery refuses symlink components), and the rule lands
      on the validated inode.
    * a WRITABLE grant naming an existing host directory or regular
      file outside every view tree. This is a LEGITIMATE cross-lane
      shape — callers build one writable list for every lane, and
      entries like a shared log directory are live policy on the
      host-view (mountless / Landlock-only) lanes — so the view is
      extended DELIBERATELY: the root joins ``carry_rw_paths`` (bound
      read-write at its own path, source-pinned) and its rule anchors
      to the bind. Refusing these at assembly aborted runs whose
      grants were honoured after a benign lane demotion, and at BASE
      the grant was silently dead on the mount lane.
    * a grant the view can never carry — out-of-view AND nothing to
      bind (the path does not exist, or is neither a directory nor a
      regular file): no lane could ever honour it, so refuse at spawn
      assembly with a named error instead of a bare use-time EACCES.

    Readable grants never populate ``carry_rw_paths``: every readable
    entry is already its own read-only bind target and anchors to
    itself. Rootfs mode skips the carry/refusal arms: the image tree
    is the root and its top-level entries are all legitimately
    grantable — only the bind-target anchoring applies there.
    Deliberate residual, kept: a grant naming a path UNDER a
    symlink-spelled bind target keeps its host-view realpath rule
    (in-view only when the spellings agree); anchoring subpaths would
    need per-component translation the bind set does not describe.
    """
    anchor_map: dict[str, str] = {}
    for bind_path in (target, output, rootfs,
                      *(readable_paths or ())):
        if not bind_path:
            continue
        canonical = _canonical_bind_path(bind_path)
        anchor_map.setdefault(canonical, canonical)
        anchor_map.setdefault(os.path.realpath(canonical), canonical)
    from .mount_ns import _SYSTEM_RO_DIRS
    view_trees = [
        "/tmp", "/run", "/dev", "/sys", "/proc",
        *(f"/{d}" for d in _SYSTEM_RO_DIRS),
        *anchor_map,
    ]

    def _under(path: str, root: str) -> bool:
        return path == root or path.startswith(root.rstrip("/") + "/")

    anchored: list = []
    carry_rw: list[str] = []
    for entry in grant_paths:
        if isinstance(entry, _pathpin.ViewAnchoredPath):
            anchored.append(entry)
            continue
        if isinstance(entry, _pathpin.ExecutableFile) and kind == "readable":
            # Its own bind shows the checked file at the name it is started by.
            anchored.append(_pathpin.ViewAnchoredProgram(
                _canonical_bind_path(entry.alias)))
            continue
        canonical = _canonical_bind_path(str(entry))
        bind_target = anchor_map.get(canonical)
        if bind_target is None:
            bind_target = anchor_map.get(os.path.realpath(canonical))
        if bind_target is not None:
            anchored.append(_pathpin.ViewAnchoredPath(bind_target))
            continue
        if rootfs is not None:
            anchored.append(entry)
            continue
        realpath = os.path.realpath(canonical)
        in_view = any(_under(canonical, tree) or _under(realpath, tree)
                      for tree in view_trees)
        # /tmp itself is the private tmpfs baseline, not a host bind.
        # An explicit writable host descendant exists there only if an
        # actual bind already covers it. Otherwise carry that exact grant
        # as RW below; assuming it exists in the fresh tmpfs loses the
        # source tree (notably CodeQL builds of /tmp-resident projects).
        # Keep read-only target/readable binds authoritative: a writable
        # subpath of one must not turn into a new RW override mount.
        if (kind == "writable"
                and (canonical.startswith("/tmp/") or realpath.startswith("/tmp/"))
                and (os.path.isdir(canonical) or os.path.isfile(canonical))
                and not any(_under(canonical, tree) or _under(realpath, tree)
                            for tree in anchor_map)):
            in_view = False
        if in_view:
            anchored.append(entry)
            continue
        if kind == "writable":
            import stat as _stat
            try:
                grant_mode = os.stat(realpath).st_mode
            except OSError:
                grant_mode = None
            if grant_mode is not None and (
                    _stat.S_ISDIR(grant_mode) or _stat.S_ISREG(grant_mode)):
                # Legitimate out-of-view writable root: carry it into
                # the view as a pinned read-write bind (dedup — the
                # same root can arrive via several spellings) and
                # anchor its rule to the bind.
                if canonical not in carry_rw:
                    carry_rw.append(canonical)
                anchored.append(_pathpin.ViewAnchoredPath(canonical))
                continue
        from .errors import SandboxSetupError
        raise SandboxSetupError(
            f"sandbox {kind} grant {str(entry)!r} resolves outside "
            f"the mount view and cannot be carried into it (the path "
            f"is missing, or is neither a directory nor a regular "
            f"file) — no lane could ever honour this grant (the "
            f"child would fail its rule open and every access would "
            f"EACCES at use time).",
            "create the directory before the call, pass the path as "
            "output= or readable_paths= (bind-mounted into the "
            "view), relocate it under the run's output directory or "
            "/tmp, or pass skip_mount_ns=True if host-view grants "
            "are intended for this call.",
        )
    return anchored, carry_rw


def _pidns_sweep_found_processes() -> bool:
    """Probe whether anything beyond the reaped target remains in the
    pid namespace, without signals or /proc.

    Runs in the pid-ns init AFTER the supervised target was reaped, so
    any remaining process is foreign by definition (e.g. a
    ``clone(CLONE_UNTRACED)`` child that escaped a tracer's follow-fork
    kill sweep).  The probe must work under the TARGET's own seccomp +
    Landlock posture — both were installed before the pid-1 split, so
    this init shares them: broadcast ``kill(-1)`` is EPERM-denied by
    the sandbox's own filter (seccomp.py broadcast-signal deny) and
    /proc may be read-denied.  ``wait(2)`` needs neither: every process
    left in the namespace sits in a tree rooted — live or zombie — at a
    child of this init (its original parent chain ends at the dead
    target, so the root reparented here), which makes one
    ``waitpid(-1, WNOHANG)`` a complete census.  ECHILD proves the
    namespace empty, and nothing can fork afterwards (no process exists
    to fork); any other outcome — a reaped zombie orphan or a live
    child (pid 0) — is a foreign process.

    No kill is needed for cleanup: this init exits right after the
    verdict, and the kernel SIGKILLs every remaining namespace process
    when its init dies.

    Returns True when any foreign process existed (or the probe could
    not prove emptiness) — callers must treat True as untrusted.
    """
    while True:
        try:
            pid_, _status = os.waitpid(-1, os.WNOHANG)
        except InterruptedError:
            continue
        except ChildProcessError:
            return False  # no children at all: namespace empty
        except OSError:
            return True  # cannot prove quiescence — never attest clean
        del pid_  # >0 reaped a zombie orphan; ==0 a live child remains
        return True


#: Raw-wait-status frame bound (bytes). A genuine frame is ``b"W" +
#: ASCII digits + b"\n"``; the C wait-status domain is ``[0, 2**32)``,
#: at most 10 digits, so 12 bytes bound every frame the trusted init
#: can emit. Why not higher: no genuine frame is ever longer, and any
#: slack is pure headroom for same-uid injected bytes to hide in. Why
#: not lower: ``2**32 - 1`` needs all 10 digits plus the two frame
#: bytes.
_WSTAT_FRAME_MAX_BYTES = 12


def _encode_wstat_frame(status: int) -> bytes:
    """Encode a raw kernel wait status as one framed line.

    The frame shape (single ``W``-prefixed, newline-terminated line,
    written exactly once after the target was reaped) is what makes the
    channel injection-surviving: the write end is same-uid reachable
    via ``/proc/1/fd/N``, and any bytes a target injects land AHEAD of
    the genuine frame, so the reader sees a stream that is not exactly
    one well-formed frame and refuses it (falling back to the 128+sig
    exit mirror) instead of trusting a forged status.
    """
    return b"W%d\n" % status


def _decode_wstat_frame(buf: bytes) -> int | None:
    """Decode a drained wait-status stream; None unless it is EXACTLY
    one canonical frame.

    Refusal-biased by design (see ``_encode_wstat_frame``): leading or
    trailing bytes, a second frame, leading zeros, non-digits, or an
    out-of-domain value all decode to None — injection can only turn a
    kernel-grade status into a refusal, never into a forged status.
    """
    if not 3 <= len(buf) <= _WSTAT_FRAME_MAX_BYTES:
        return None
    if buf[:1] != b"W" or buf[-1:] != b"\n":
        return None
    digits = buf[1:-1]
    if not digits.isdigit():  # bytes.isdigit(): ASCII digits only
        return None
    if digits[:1] == b"0" and digits != b"0":
        return None  # non-canonical (the init never writes leading zeros)
    parsed = int(digits)
    # Bound to the C wait-status domain: an oversized integer would
    # OverflowError inside the WIFSIGNALED macro at the consumer.
    if parsed >= 2 ** 32:
        return None
    return parsed


def _write_wstat_frame(wstat_w: int, status: int) -> None:
    """Report the target's raw wait status from the in-ns init.

    Non-blocking: a target that pre-filled the pipe buffer through the
    ``/proc/1/fd`` re-open route makes this write fail (the reader then
    refuses the malformed stream) instead of wedging the init — and
    with it the whole run — in a blocking write until the outer
    timeout. The frame is far below PIPE_BUF, so a non-blocking pipe
    write is all-or-nothing: no partial-frame ambiguity.
    """
    with contextlib.suppress(OSError):
        os.set_blocking(wstat_w, False)
    with contextlib.suppress(OSError):
        os.write(wstat_w, _encode_wstat_frame(status))
    with contextlib.suppress(OSError):
        os.close(wstat_w)


def _read_wstat_frame(wstat_r: int) -> tuple[int | None, bool]:
    """Drain the raw-wait-status pipe to EOF and decode one frame.

    Returns ``(status, saw_bytes)``. ``status`` is None unless the
    whole stream was exactly one canonical frame — injected bytes
    (which always precede the genuine frame, written only after the
    target was reaped) or an overflowed stream yield ``(None, True)``
    so the caller can warn about possible tampering before falling
    back to the forgeable 128+sig exit mirror. Closes ``wstat_r``.
    The drain terminates: every write end died with the namespace.
    """
    buf = b""
    saw_bytes = False
    overflowed = False
    with contextlib.suppress(OSError):
        while True:
            chunk = os.read(wstat_r, 4096)
            if not chunk:
                break
            saw_bytes = True
            if not overflowed:
                buf += chunk
                if len(buf) > _WSTAT_FRAME_MAX_BYTES:
                    overflowed = True  # keep draining, stop storing
                    buf = b""
    with contextlib.suppress(OSError):
        os.close(wstat_r)
    if overflowed:
        return None, True
    return _decode_wstat_frame(buf), saw_bytes


def _conclude_attestation(attest_w: int, foreign: bool) -> None:
    """Sweep the namespace, then write the single verdict byte.

    Ordering is the integrity argument: the CLEAN byte is written only
    after ``_pidns_sweep_found_processes`` proved the namespace empty,
    so no target process can still be alive to drain it (a same-uid
    target CAN reopen this fd — even a read side of the write end — via
    ``/proc/1/fd/N``; Yama ptrace_scope ≥ 1 blocks a descendant from
    ptrace-attaching to this ancestor init, and Landlock does not apply
    here since the init shares the target's post-setup domain).  Bytes
    injected EARLIER make the stream != one clean byte, which the
    reader refuses.  A FOREIGN byte may still race live survivors, but
    draining or garbling it only shifts the verdict to unattested —
    both refuse.  The write is non-blocking: a target that pre-filled
    the pipe buffer merely turns the verdict into garbage (refusal), it
    cannot block this init.
    """
    foreign = _pidns_sweep_found_processes() or foreign
    with contextlib.suppress(OSError):
        os.set_blocking(attest_w, False)
    with contextlib.suppress(OSError):
        os.write(attest_w, b"F" if foreign else b"A")
    with contextlib.suppress(OSError):
        os.close(attest_w)


# Hold the builtin C traceback getter before any transport can fail. Foreign
# exception metadata is not consulted until every owned retirement was tried.
_NATIVE_RETIREMENT_TRACEBACK = BaseException.__dict__["__traceback__"].__get__


def _finish_native_retirement_transport(primary, faults, terminal_type, *, unavailable=False):
    def protected(error):
        return (error is not None and
                (not isinstance(error, Exception)
                 or (terminal_type is not None and isinstance(error, terminal_type))))

    selected = primary
    for error in faults:
        if selected is None or (protected(error) and not protected(selected)):
            selected = error
    if selected is not None:
        if unavailable and not protected(selected):
            return selected  # Negative transport outcome, never permission.
        trace = _NATIVE_RETIREMENT_TRACEBACK(selected, BaseException)
        raise BaseException.with_traceback(selected, trace)
    return None


def _send_native_init_retirement_fd(sock, terminal_type=None, *, death_ready=True):
    """Export genuine PID1's handle, or report optional proof unavailable.

    R then C orders successful parent attachment before any target fork.
    Ordinary proof faults preserve the original guarded execution; protected
    faults propagate only after this helper retires its own descriptors.
    """
    primary = None
    faults = []
    fd = None
    sent = False
    try:
        sock.settimeout(15.0)
        if os.getpid() != 1 or not death_ready:
            raise OSError("native init lifetime proof is unavailable")
        fd = os.pidfd_open(os.getpid(), 0)
        rights = array.array("i", [fd])
        if sock.sendmsg([b"N1"], [(_socket_mod.SOL_SOCKET,
                                  _socket_mod.SCM_RIGHTS, rights)]) != 2:
            raise OSError("native init lifetime handle was not transferred")
        sent = True
    except BaseException as error:
        primary = error
    if fd is not None:
        owned_fd, fd = fd, None
        try:
            os.close(owned_fd)
        except BaseException as error:
            faults.append(error)
    # No protected error is selected until both owned FD and channel closes
    # have been attempted. Ordinary failure sends U1 instead of claiming C.
    try:
        if primary is not None or faults:
            sock.send(b"U1")
        elif sent:
            if sock.recv(2) != b"R":
                raise OSError("native init lifetime attachment is unavailable")
            if sock.send(b"C") != 1:
                raise OSError("native init lifetime confirmation is unavailable")
    except BaseException as error:
        faults.append(error)
    control_close_failed = False
    try:
        sock.close()
    except BaseException as error:
        control_close_failed = True
        faults.append(error)
    # C establishes protocol ordering, not successful final local retirement.
    # An actual owned-channel close fault must reach the original child setup
    # failure path; it cannot be ignored as optional acquisition unavailable.
    return _finish_native_retirement_transport(
        primary, faults, terminal_type, unavailable=not control_close_failed)


def _receive_native_init_retirement_fd(sock, owner, terminal_type=None):
    """Attach one private-channel FD; ordinary unavailable is negative DATA."""
    received = []
    primary = None
    faults = []
    try:
        sock.settimeout(15.0)
        rights = array.array("i")
        msg, ancillary, flags, _address = sock.recvmsg(
            8, _socket_mod.CMSG_SPACE(rights.itemsize),
            getattr(_socket_mod, "MSG_CMSG_CLOEXEC", 0))
        for level, kind, data in ancillary:
            if level == _socket_mod.SOL_SOCKET and kind == _socket_mod.SCM_RIGHTS:
                values = array.array("i")
                values.frombytes(data[:len(data) - len(data) % values.itemsize])
                received.extend(values)
        if (msg != b"N1" or flags & (_socket_mod.MSG_TRUNC | _socket_mod.MSG_CTRUNC)
                or len(received) != 1):
            raise OSError("native init lifetime channel is unavailable")
        fd = received[0]
        os.set_inheritable(fd, False)
        owner.attach_namespace_init_fd(fd)  # owns FD ONLY after successful return
        received.clear()
        if sock.send(b"R") != 1 or sock.recv(2) != b"C":
            raise OSError("native init lifetime confirmation is unavailable")
    except BaseException as error:
        primary = error
    while received:
        fd = received.pop()
        try:
            os.close(fd)
        except BaseException as error:
            faults.append(error)
    try:
        sock.close()
    except BaseException as error:
        faults.append(error)
    return _finish_native_retirement_transport(
        primary, faults, terminal_type, unavailable=True)


def _pid1_split_for_waiter(
    wstat_w: int | None = None, attest_w: int | None = None
) -> None:
    """Fork so the exec target becomes PID 2 of the pid-ns; PID 1 (this
    process) stays as a minimal in-process init that reaps children and
    mirrors the target's exit.

    Rationale: a target running as pid-ns PID 1 has kill(2)-delivered
    signals silently filtered by the kernel (abort(), raise(SIGFPE),
    self-kill test harnesses) — solved in-process because a wrapper
    interpreter isn't guaranteed to exist inside a foreign image
    rootfs. PID 1 cannot re-raise the death signal on itself (same
    filter), so a signalled target is mirrored as exit ``128 +
    signum`` — the convention ``observe._interpret_result`` already
    decodes. SIGTERM / SIGINT / SIGHUP / SIGQUIT arriving at PID 1
    are forwarded to the target; orphans are reaped and their
    statuses discarded.

    ``wstat_w``: write end of the raw-wait-status side channel to the
    setup child. The 128+sig mirror is TARGET-FORGEABLE at the exit-
    code layer (``exit(139)`` is indistinguishable from a real
    SIGSEGV), so this trusted init also reports the kernel's raw
    ``waitpid`` status for the target out-of-band; the setup child
    re-raises a genuinely-signalled status on itself, preserving the
    parent's WIFSIGNALED view (rc < 0, mechanical evidence grade) that
    the target-as-PID-1 layout used to provide for fault signals.
    This fd is held open by this init (pid-ns PID 1) for the target's
    whole life, and like every fd in this init's table it IS reachable
    by a same-uid target via ``/proc/1/fd/N`` — the procfs fd re-open
    is gated by PTRACE_MODE_READ (dumpability), not the Yama attach
    scope. Two defenses make that reachability non-forging: the caller
    clears this init's dumpability before the split (closing the
    ``/proc/1/fd`` route outright where prctl works), and the status
    travels as a single canonical frame (``_encode_wstat_frame``)
    written non-blocking only AFTER the target was reaped — injected
    bytes always precede the genuine frame, so the reader
    (``_read_wstat_frame``) sees a malformed stream and refuses,
    falling back to the forgeable 128+sig mirror; a pre-filled pipe
    fails the non-blocking write instead of wedging this init. Forgery
    can only degrade the evidence grade, never mint a kernel-grade
    status.

    ``attest_w``: write end of the pid-ns quiescence attestation pipe
    (see ``core.sandbox._attestation``). When set, this init tracks
    whether any process beyond the directly-supervised target ever
    surfaced — an orphan reap here, or a live pid found by the
    post-exit kill sweep — and writes exactly one verdict byte before
    reporting the wait status. Like the wstat pipe, this fd is
    reachable by the same-uid target via ``/proc/1/fd/N`` (absent the
    dumpability clear), so the channel is designed to survive
    injection: forgery can only turn the verdict into a refusal,
    never into trust.

    Returns in the CHILD (the exec path). The PID 1 side never returns
    (``os._exit``).
    """
    forward_r, forward_w = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(forward_w)
        try:
            ready = os.read(forward_r, 1)
        except OSError:
            os._exit(126)
        os.close(forward_r)
        if ready != b"R":
            os._exit(126)
        # Exec path: drop the side-channel write ends immediately so
        # EOF semantics never depend on the pre-exec fd sweep.
        if wstat_w is not None:
            with contextlib.suppress(OSError):
                os.close(wstat_w)
        if attest_w is not None:
            with contextlib.suppress(OSError):
                os.close(attest_w)
        return  # exec path continues as PID 2

    # Only the target owns caller capabilities. Retaining either end of an
    # RPC pipe here can prevent the target from seeing EOF or keep its reply
    # pipe open after it dies. Retain only the side channels and
    # the startup gate, which is closed as soon as the forwarders are armed.
    os.close(forward_r)
    _close_fds_except(
        fd for fd in (wstat_w, attest_w, forward_w) if fd is not None
    )

    def _forward(signum, _frame, _child=child) -> None:
        with contextlib.suppress(OSError):
            os.kill(_child, signum)

    for _sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP, signal.SIGQUIT):
        signal.signal(_sig, _forward)
    # Keep C behind the gate until PID 1 can forward an immediate TERM.
    os.write(forward_w, b"R")
    os.close(forward_w)

    foreign_seen = False

    def _report_and_exit(status: int, code: int) -> None:
        # Attest BEFORE the wstat write: the setup child unblocks on the
        # wstat bytes, so the verdict byte must already be buffered (and
        # the namespace already swept empty) by then.
        if attest_w is not None:
            _conclude_attestation(attest_w, foreign_seen)
        if wstat_w is not None:
            _write_wstat_frame(wstat_w, status)
        os._exit(code)

    while True:
        try:
            pid_, status = os.wait()
        except InterruptedError:
            continue
        except ChildProcessError:
            # No children left and the target's status never surfaced —
            # anomalous; exit without an attestation byte (reads as
            # unattested, which consumers must refuse).
            os._exit(0)
        if pid_ != child:
            # Reap orphans; only the target's status mirrors. For
            # attestation the reap itself is the finding: an orphan
            # reparented here means a process OUTSIDE the supervised
            # tree existed. Conservative by design — a legitimately
            # multi-process target that orphans a child reads as
            # foreign too, and its artifact-derived evidence degrades
            # to posture-unknown rather than being trusted.
            foreign_seen = True
            continue
        if os.WIFEXITED(status):
            _report_and_exit(status, os.WEXITSTATUS(status))
        if os.WIFSIGNALED(status):
            _report_and_exit(status, 128 + os.WTERMSIG(status))
        # stopped/continued — keep waiting


# Per-stream capture ceiling: the child's RLIMIT_FSIZE/AS bound its
# FILES, not its pipe writes — a hostile target streaming gigabytes to
# stdout ballooned the TRUSTED PARENT's memory well inside any timeout.
# Past the cap the stream is drained and DISCARDED (the child never
# blocks) and a truncation marker is appended so consumers can tell.
# Module-level and read at call time so the ceiling-behavior tests can
# exercise it without shipping tens of real megabytes per run.
_CAPTURE_CAP = 64 * 1024 * 1024

#: Post-exit capture drain window (seconds). Once OUR child has been
#: reaped, the only writers left on the out/err pipes are descendants
#: it deliberately backgrounded — or, far more commonly, sibling
#: sandbox intermediates transiently retaining inherited write-end
#: copies: under concurrency an instant `echo` run's return was pinned
#: to a sibling's full lifetime (~12s observed), and a shorter caller
#: timeout then raised TimeoutExpired for a target that had already
#: exited 0. Trade-off, both directions: too short loses output a
#: just-exited child's backgrounded descendant flushes moments later;
#: too long re-couples every return (and the timeout verdict) to
#: unrelated siblings' lifetimes. 0.5s covers real descendant flush
#: latency while keeping the sibling coupling human-imperceptible.
_POST_EXIT_DRAIN_SECONDS = 0.5

#: Deadline for the parent's step-4 wait on the child's 'R' ready
#: byte. A healthy child writes it within milliseconds of unshare(2),
#: so the deadline never fires on the good path; it bounds only the
#: EOF-on-death signal, which a sibling spawn's transiently-inherited
#: p_ready_w copy can withhold for that sibling's full lifetime (the
#: same cross-spawn pin class as _POST_EXIT_DRAIN_SECONDS and the
#: t_ready_r/pid_r waits — 15s matches those waits' deadline).
_P_READY_DEADLINE_S = 15.0


def _prepare_exec_fds(pass_fds, status_w, key_exclusions=(), *, original_owner_check=None):
    """Preserve only audited caller capabilities and the CLOEXEC status pipe."""
    if key_exclusions or original_owner_check is not None:
        # Final installed streams, including backend-created duplicates.
        # This runs after all dup2 plumbing and before exec's positive marker.
        # The identities were captured by original parent custody before fork.
        for descriptor in (0, 1, 2, *pass_fds):
            info = os.fstat(descriptor)
            if (info.st_dev, info.st_ino, info.st_mode & 0o170000) in key_exclusions:
                raise OSError(13, "exec descriptor exposes protected key custody")
            if original_owner_check is not None:
                original_owner_check(descriptor)
            if key_exclusions:
                _require_plain_data_descriptor(descriptor)
    if status_w in pass_fds:
        raise ValueError("caller descriptors overlap the sandbox status pipe")
    _close_fds_except({status_w, *pass_fds})
    # Post-fork: these CLOEXEC changes do not affect the parent fd table.
    for descriptor in pass_fds:
        os.set_inheritable(descriptor, True)
    # Never make status_w inheritable: EOF after the positive setup
    # marker proves exec succeeded, rather than letting the target spoof it.
    os.set_inheritable(status_w, False)


def _append_capture_chunk(chunks: list[bytes], kept: int, chunk: bytes,
                          cap: int) -> tuple[int, bool]:
    """Keep only remaining capture room and report discarded bytes immediately."""
    piece = chunk[:max(0, cap - kept)]
    if piece:
        chunks.append(piece)
    return kept + len(piece), len(piece) < len(chunk)


def _prepare_execution_handoff(owner, cmd, env, cwd, *, strict_env):
    """Parent-only capture for the supported explicit-input scope.

    Direct strict filtering and env=None still execute their legacy child
    branches. Unsupported shapes leave observation unavailable, without
    changing the execution lane or manufacturing an effective-context claim.
    """
    if owner is None or strict_env or env is None:
        return None
    from core.audit.prepared_execution_attempt import ExecutionInputOwner
    from core.audit.prepared_execution_inputs import InputsUnavailable
    if type(owner) is not ExecutionInputOwner:
        return None
    try:
        reference = owner.reserve(
            cmd, env, cwd, max_args=4096, max_env=4096,
            max_item_bytes=1024 * 1024, max_total_bytes=4 * 1024 * 1024,
        )
        return owner.handoff_for_dispatch(reference)
    except InputsUnavailable:
        return None


def _make_key_exec_capability_drop(libc):
    """Prepare real Linux capability calls in the parent, never after fork."""
    from .errors import SandboxSetupError
    if libc is None:
        raise SandboxSetupError("key-protected exec capability support is unavailable")
    import ctypes

    class Header(ctypes.Structure):
        _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int32)]

    class Data(ctypes.Structure):
        _fields_ = [("effective", ctypes.c_uint32),
                    ("permitted", ctypes.c_uint32),
                    ("inheritable", ctypes.c_uint32)]

    try:
        capset, capget, prctl = libc.capset, libc.capget, libc.prctl
        signature = [ctypes.POINTER(Header), ctypes.POINTER(Data)]
        capset.argtypes = capget.argtypes = signature
        capset.restype = capget.restype = ctypes.c_int
    except (AttributeError, TypeError) as error:
        raise SandboxSetupError("key-protected exec capability API is unavailable") from error
    byref, get_errno = ctypes.byref, ctypes.get_errno
    values = Data * 2

    def install():
        # Landlock must already have installed the irreversible exec privilege
        # floor. No syscall result or prepared-policy label substitutes for it.
        if prctl(39, 0, 0, 0, 0) != 1:  # PR_GET_NO_NEW_PRIVS
            raise OSError(errno.EPERM, "key-protected exec needs no-new-privileges")
        header = Header(0x20080522, 0)  # Linux capability ABI v3, this thread.
        empty = values()
        if capset(byref(header), empty) != 0:
            raise OSError(get_errno(), "key-protected exec capability drop failed")
        if prctl(47, 4, 0, 0, 0) != 0:  # PR_CAP_AMBIENT_CLEAR_ALL
            raise OSError(get_errno(), "key-protected exec ambient clear failed")
        observed = values()
        if (capget(byref(header), observed) != 0 or header.version != 0x20080522
                or any(item.effective or item.permitted or item.inheritable for item in observed)):
            raise OSError(errno.EPERM, "key-protected exec capability state is uncertain")
    return install


from core.security._journal_native_route import (
    bind_original_linux_native_body as _guard_original_key_launch,
    enter_original_linux_native_body as _enter_original_linux_native_body,
)


def _prepare_native_cwd(cwd: str | None, *, rootfs: str | None) -> str | None:
    """Keep image cwd in its image view; resolve only non-image relative cwd."""
    if rootfs is None and cwd is not None:
        _cwd_path = os.fsdecode(cwd)
        if _cwd_path and not os.path.isabs(_cwd_path):
            cwd = os.path.join(os.getcwd(), _cwd_path)

    return cwd


def _validate_native_pass_fds(pass_fds: Sequence[int]) -> tuple[int, ...]:
    """Validate supplied descriptors before the launcher allocates its pipes."""
    pass_fds = tuple(sorted(set(pass_fds)))
    for descriptor in pass_fds:
        if not isinstance(descriptor, int) or descriptor < 0:
            raise ValueError("pass_fds must contain nonnegative descriptors")
        os.fstat(descriptor)
    return pass_fds


class _NativeUnixScopeHandoffUnavailable(RuntimeError):
    """Negative handoff outcome, never native retirement authority."""


def _retire_scope_after_setup(retire, setup_status, record_failure):
    try:
        return retire()
    except _NativeUnixScopeHandoffUnavailable as error:
        # Only the original status pipe's explicit setup refusal can retain
        # its result over this synthetic absent-handoff outcome. Unknown
        # execution, real receiver/worker faults and excess owners still raise.
        if (type(error) is not _NativeUnixScopeHandoffUnavailable
                or type(setup_status) is not tuple or len(setup_status) != 2
                or setup_status[0] not in ("M", "L", "S", "U", "X", "P", "F", "C")):
            raise
        record_failure(error)


class _NativeUnixScopeRegistry(list):
    """Retain the actual receiver and supervisors until their cleanup finishes."""

    def __init__(self):
        super().__init__()
        self._lock = threading.Lock()
        self._stopping = False
        self._faults: list[BaseException] = []
        self.receiver: threading.Thread | None = None
        self.receiver_ready = threading.Event()

    def record_failure(self, error: BaseException) -> None:
        with self._lock:
            self._faults.append(error)

    def append(self, supervisor) -> None:
        with self._lock:
            super().append(supervisor)
            stopping = self._stopping
        self.receiver_ready.set()
        # A late handoff belongs to this registry as well. Closing before
        # serve_forever prevents a receiver-registration race with retirement.
        if stopping:
            supervisor.close()

    def retire(self, parent_socket, child_socket, terminal_type) -> None:
        deadline = time.monotonic() + _CHILD_CLEANUP_TIMEOUT_S
        faults: list[BaseException] = []

        def attempt(callback):
            try:
                callback()
            except BaseException as error:
                faults.append(error)

        # The target can exit before the receiver gets scheduled. Let its
        # already-sent handoff register before stopping, under this same
        # cleanup deadline. This event describes a local owner, not a proof.
        receiver = self.receiver
        if receiver is not None and receiver.ident is not None:
            attempt(lambda: self.receiver_ready.wait(
                max(0.0, deadline - time.monotonic())))
        with self._lock:
            self._stopping = True
            supervisors = tuple(self)
        # Wake recvmsg before waiting for its actual owning thread. Endpoint
        # close is attempted even when shutdown or a supervisor close fails.
        if parent_socket is not None:
            def shutdown():
                try:
                    parent_socket.shutdown(_socket_mod.SHUT_RDWR)
                except OSError as error:
                    if error.errno not in (errno.EBADF, errno.ENOTCONN):
                        raise
            attempt(shutdown)
        for supervisor in supervisors:
            attempt(supervisor.close)
        for endpoint in (parent_socket, child_socket):
            if endpoint is not None:
                attempt(endpoint.close)
        receiver = self.receiver
        if receiver is not None:
            if receiver.ident is not None:
                attempt(lambda: receiver.join(max(0.0, deadline - time.monotonic())))
                if receiver.is_alive():
                    faults.append(TimeoutError("unix-scope receiver did not retire"))
            else:
                faults.append(RuntimeError("unix-scope receiver did not start"))
        # Joining seals registration. A late constructor closed by append is
        # included here, and every supervisor must retire its own workers.
        with self._lock:
            supervisors = tuple(self)
        for supervisor in supervisors:
            attempt(lambda supervisor=supervisor: supervisor.retire_native(deadline))
        if parent_socket is not None and len(supervisors) != 1:
            error_type = (_NativeUnixScopeHandoffUnavailable if not supervisors
                          else RuntimeError)
            faults.append(error_type("unix-scope receiver handoff is incomplete"))
        with self._lock:
            self._faults.extend(faults)
            faults = list(self._faults)
        _finish_native_retirement_transport(None, faults, terminal_type)


def _retire_parent_scope_endpoints(supervisors, parent_socket, child_socket, close_socket) -> None:
    """Retire supplied scope endpoints without acquiring execution authority."""
    callbacks = [supervisor.close for supervisor in supervisors]
    if parent_socket is not None:
        def shutdown_scope_socket():
            with contextlib.suppress(OSError):
                parent_socket.shutdown(_socket_mod.SHUT_RDWR)
        callbacks.extend((shutdown_scope_socket,
                          lambda: close_socket(parent_socket)))
    if child_socket is not None:
        callbacks.append(lambda: close_socket(child_socket))
    _retire_parent_resources(*callbacks, primary_error=None)


def _collect_parent_result(
    *,
    SandboxSetupError: type[BaseException],
    cmd: Sequence[str],
    child_pid: int,
    timeout: float | None,
    text: bool,
    pidns_attest: bool,
    _capture_any: bool,
    _capture_stdout: bool,
    _capture_stderr: bool,
    _capture_cap: int,
    out_r,
    err_r,
    status_r: int,
    att_r: int | None,
    death_w: int,
    tracer_pid: int | None,
    _exec_pid_delivered: bool,
    _execution_handoff,
    _parent_fds: set[int],
    _root_dir: str,
    _native_retirement_owner,
    _native_retirement_faults: list[BaseException],
    _close_parent_fd,
    retire_scope_endpoints,
    _retire_audit_config,
    _retire_evidence,
    _close_leftover,
    _fail_native_retirement,
) -> subprocess.CompletedProcess:
    """Collect an already-started child and retire only supplied parent owners.

    This component does not enter native execution, establish key custody, or
    authorize retirement. The guarded launcher supplies its actual owners.
    """
    # Step 15: collect output and wait. Everything from here down runs
    # under a try/finally so a TimeoutExpired (or any other unexpected
    # exception) still cleans up the mkdtemp stub — otherwise every
    # sandboxed command that exceeds `timeout` would leak a
    # .raptor-sbx-* dir under /tmp.
    stdout_buf = b"" if _capture_any else None
    stderr_buf = b"" if _capture_any else None
    _truncated = {1: False, 2: False}
    _own_timeout: subprocess.TimeoutExpired | None = None
    _supervisor_reaped: bool | None = None  # As the teardown reported it.

    def _timeout_with_capture_facts() -> subprocess.TimeoutExpired:
        """Timeout carrying the capture owner's truncation facts.

        Consumers triaging the partial output off the exception get
        the same out-of-band clip flags as a success result — clipped
        data must never present as complete (the in-band marker is
        display-only and target-forgeable).
        """
        nonlocal _own_timeout
        exc = subprocess.TimeoutExpired(
            list(cmd), timeout,  # type: ignore[arg-type]
            output=stdout_buf if _capture_stdout else None,
            stderr=stderr_buf if _capture_stderr else None,
        )
        _record_truncation(exc, stdout=_truncated[1], stderr=_truncated[2])
        _own_timeout = exc
        return exc

    # Raw wait-status once the capture loop's exit poll reaps the
    # child (None = not yet reaped there).
    child_status = None
    wait_origin = "not-observed"
    # time.monotonic() for deadline math — see _reap_tracer() above for the
    # NTP/wall-clock-jump rationale; same hazard applies here.
    # `is not None`, NOT truthiness: timeout=0 means "zero budget
    # remaining — immediate deadline", while a falsy check turned it
    # into NO deadline (unbounded run) exactly when the caller asked
    # for none at all.
    deadline = (time.monotonic() + timeout) if timeout is not None else None
    # Exec-status verdict — populated in the finally so the pipe is read and
    # status_r reclaimed on EVERY exit path (success, timeout, exception).
    setup_status = None
    status_observation = None
    # Attestation channel bytes, drained in the finally alongside the
    # status pipe (att_r is reclaimed on every exit path).
    _attest_data = b""
    collection_error: BaseException | None = None
    try:
        if _capture_any:
            fds = [out_r, err_r]
            # Exit/drain decoupling: waiting for plain pipe EOF couples
            # this run's return to every retained sibling write-end
            # copy (see _POST_EXIT_DRAIN_SECONDS). Reap-poll the child
            # inside the loop; once it has exited, drain what is
            # readable for a BOUNDED window and stop — and never call
            # an exited-0 target a timeout.
            #
            # List-accumulate + join, not `bytes +=`: CPython bytes
            # has no in-place resize, so each append near the capture
            # cap costs a full-buffer memcpy — quadratic in total,
            # and the byte PACING is attacker-chosen (fill fast to
            # near-cap, then dribble 1-byte writes; each wakes
            # select() and forced tens of milliseconds of
            # trusted-parent copy work, total bounded only by
            # cap²/chunk). Same idiom as the audit lane's
            # _drain_pipes_until_eof. `_materialize` folds the
            # pending chunks into stdout_buf/stderr_buf at every loop
            # exit (including the in-loop TimeoutExpired raises and
            # the finally, so no path observes a stale buffer).
            stdout_chunks: list[bytes] = []
            stderr_chunks: list[bytes] = []
            out_len = err_len = 0

            def _materialize() -> None:
                nonlocal stdout_buf, stderr_buf
                if stdout_chunks:
                    stdout_buf += b"".join(stdout_chunks)  # type: ignore[operator]
                    stdout_chunks.clear()
                if stderr_chunks:
                    stderr_buf += b"".join(stderr_chunks)  # type: ignore[operator]
                    stderr_chunks.clear()

            drain_deadline = None
            _capture_error: BaseException | None = None
            try:
                while fds:
                    if child_status is None:
                        try:
                            pid_, st = os.waitpid(child_pid, os.WNOHANG)
                        except ChildProcessError:
                            wait_origin = "capture-poll-echild"
                            # Already reaped elsewhere — status lost;
                            # same SIGKILL synthesis as the wait below.
                            logger.warning(
                                "waitpid: child %d already reaped "
                                "(ECHILD); exit status unknown",
                                child_pid,
                            )
                            child_status = 9
                        else:
                            if pid_ != 0:
                                wait_origin = "capture-poll-waitpid"
                                child_status = st
                        if child_status is not None:
                            drain_deadline = (
                                time.monotonic() + _POST_EXIT_DRAIN_SECONDS
                            )
                    now = time.monotonic()
                    remaining = ((deadline - now)
                                 if deadline is not None else None)
                    if remaining is not None and remaining <= 0:
                        if child_status is not None:
                            # The target already exited — the deadline
                            # expiring during the post-exit drain must
                            # not misfire TimeoutExpired.
                            break
                        # Death-pipe EOF BEFORE killing the
                        # intermediate — see _teardown_target: a
                        # setsid()'d target escapes the killpg sweep
                        # and only the (still-alive) watcher can
                        # reach it by pid.
                        _supervisor_reaped = _teardown_target(child_pid, death_w, _parent_fds)
                        _materialize()
                        # In-band markers on this early exit too — the
                        # post-loop append below is skipped by the
                        # raise, and a clipped stream must carry the
                        # same display annotation on every path.
                        if _truncated[1]:
                            stdout_buf += (  # type: ignore[operator]
                                b"\n[sandbox: stdout capture truncated "
                                b"at %d bytes]\n" % _capture_cap
                            )
                        if _truncated[2]:
                            stderr_buf += (  # type: ignore[operator]
                                b"\n[sandbox: stderr capture truncated "
                                b"at %d bytes]\n" % _capture_cap
                            )
                        raise _timeout_with_capture_facts()
                    waits = []
                    if remaining is not None:
                        waits.append(remaining)
                    if drain_deadline is not None:
                        drain_left = drain_deadline - now
                        if drain_left <= 0:
                            break
                        waits.append(drain_left)
                    else:
                        # Reap-poll cadence while the child is alive
                        # (same order as the waitpid poll loop below).
                        waits.append(0.05)
                    _capture_ready_fds = _readable_fds(fds, min(waits))
                    for _capture_fd in _capture_ready_fds:
                        chunk = os.read(_capture_fd, 65536)
                        if not chunk:
                            _close_parent_fd(_capture_fd)
                            fds.remove(_capture_fd)
                        elif _capture_fd == out_r:
                            out_len, discarded = _append_capture_chunk(
                                stdout_chunks, out_len, chunk, _capture_cap,
                            )
                            _truncated[1] |= discarded
                        else:
                            err_len, discarded = _append_capture_chunk(
                                stderr_chunks, err_len, chunk, _capture_cap,
                            )
                            _truncated[2] |= discarded
                _materialize()
                if _truncated[1]:
                    stdout_buf += (  # type: ignore[operator]
                        b"\n[sandbox: stdout capture truncated "
                        b"at %d bytes]\n" % _capture_cap
                    )
                if _truncated[2]:
                    stderr_buf += (  # type: ignore[operator]
                        b"\n[sandbox: stderr capture truncated "
                        b"at %d bytes]\n" % _capture_cap
                    )
            except BaseException as error:
                _capture_error = error
                raise
            finally:
                def close_capture_fd(fd: int) -> None:
                    with contextlib.suppress(OSError):
                        _close_parent_fd(fd)

                # Fold retained data and retire every remaining owner without
                # replacing the capture failure with a cleanup interruption.
                _retire_parent_resources(
                    _materialize,
                    *(lambda fd=fd: close_capture_fd(fd) for fd in tuple(fds)),
                    primary_error=_capture_error,
                )

        try:
            # waitpid with a remaining timeout window. `is not None`,
            # not truthiness — a deadline that already computed to a
            # falsy float is not a thing, but keep the check shape
            # identical to the deadline construction above (timeout=0
            # must reach the bounded branch).
            if child_status is not None:
                # Already reaped by the capture loop's exit poll.
                status = child_status
            elif deadline is not None:
                while True:
                    pid_, status = os.waitpid(child_pid, os.WNOHANG)
                    if pid_ != 0:
                        wait_origin = "final-poll-waitpid"
                        break
                    if time.monotonic() > deadline:
                        # Death-pipe EOF first — same setsid-escape
                        # rationale as the capture_output branch above.
                        _supervisor_reaped = _teardown_target(child_pid, death_w, _parent_fds)
                        raise _timeout_with_capture_facts()
                    time.sleep(0.01)
            else:
                _, status = os.waitpid(child_pid, 0)
                wait_origin = "final-blocking-waitpid"
        except ChildProcessError:
            wait_origin = "final-wait-echild"
            # Child already reaped (ECHILD) — real exit status lost.
            # Synthesise SIGKILL (raw wait-status 9) so downstream
            # returncode is -9, not 0 (false success).
            logger.warning("waitpid: child %d already reaped (ECHILD); "
                           "exit status unknown", child_pid)
            status = 9
    except BaseException as error:
        collection_error = error
        if error is not _own_timeout:
            _fail_native_retirement(error)
        # Else the clean-up below decides: the target was killed, and that
        # its processes are gone can be proven as after an ordinary end.
        raise
    finally:
        def retire_status():
            nonlocal setup_status, status_observation
            try:
                observations = []
            except Exception:
                observations = None
            setup_status = _drain_status_pipe(
                status_r, _parent_fds, _observation=observations,
            )
            status_observation = observations[0] if observations else None

        def retire_attestation():
            nonlocal _attest_data
            if att_r is None:
                return
            # Non-blocking bounded drain, never an EOF wait: a sibling
            # fork's inherited copy of att_w (or a target's /proc/1/fd
            # re-open) could pin the write side open indefinitely. By
            # this point the setup child has been reaped — the in-ns
            # init exited before it — so the verdict byte, if any, is
            # already buffered. The 64KiB+slack cap exceeds the pipe's
            # default capacity: everything buffered is collected, so a
            # flood-then-verdict stream can't be clipped back down to a
            # lone clean byte.
            chunks: list[bytes] = []
            total = 0
            try:
                os.set_blocking(att_r, False)
                while total <= 65536 + 4096:
                    try:
                        chunk = os.read(att_r, 65536)
                    except BlockingIOError:
                        break
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
            except OSError:
                # Unreadable channel — leave whatever was collected;
                # anything but exactly b"A" decodes fail-closed.
                pass
            finally:
                _close_parent_fd(att_r)
            _attest_data = b"".join(chunks)

        def record_absent_scope(error):
            nonlocal _native_retirement_owner
            # This path retains a negative result rather than re-raising its
            # synthetic transport error. Real owner-recording faults must
            # therefore propagate directly, including protected exceptions.
            if _native_retirement_owner is not None:
                _native_retirement_owner.fail_native_cleanup(error)
                # The actual owner consumed its negative native record. Drop
                # only this collector reference: never retire it twice or
                # attempt completion after a reported setup refusal.
                _native_retirement_owner = None

        def certify_timeout(error):
            # The same facts as for an ordinary end below. A teardown step
            # that failed left a note instead of raising.
            unproven = None
            try:
                deadline = time.monotonic() + _TIMEOUT_PROOF_S
                if (_native_retirement_faults or getattr(error, "__notes__", None)
                        or not _setup_confirmed(setup_status, status_observation)
                        or not _native_retirement_owner.end_and_wait(_TIMEOUT_PROOF_S)
                        or not _supervisor_gone(child_pid, _supervisor_reaped, deadline)
                        or _proxy_worker_remains()):
                    unproven = SandboxSetupError(
                        "end of the timed-out launch could not be certified")
                else:
                    _native_retirement_owner.complete_native_cleanup(timed_out=error)
            except Exception as fault:  # noqa: BLE001 — costs the proof, not the time-out
                unproven = fault
            if unproven is not None:
                _native_retirement_owner.fail_native_cleanup(unproven)

        callbacks = [retire_status, retire_attestation,
                     lambda: _close_parent_fd(death_w),
                     lambda: _retire_scope_after_setup(
                         retire_scope_endpoints, setup_status, record_absent_scope)]
        if tracer_pid is not None:
            callbacks.append(lambda: _reap_tracer(tracer_pid))
        # The tracer must finish before evidence verification. Every remaining
        # owner still retires if status, supervisor or tracer cleanup fails.
        callbacks.extend((_retire_audit_config, _retire_evidence, _close_leftover,
                          lambda: _cleanup_stub(_root_dir)))
        try:
            _retire_parent_resources(*callbacks, primary_error=collection_error)
            if (_own_timeout is not None and collection_error is _own_timeout
                    and _native_retirement_owner is not None):
                certify_timeout(_own_timeout)
        except BaseException as error:
            _fail_native_retirement(error)
            raise

    if os.WIFEXITED(status):
        returncode = os.WEXITSTATUS(status)
    elif os.WIFSIGNALED(status):
        returncode = -os.WTERMSIG(status)
    else:
        returncode = -1

    # setup_status was drained from the exec-status pipe in the finally above
    # (on every exit path). A failure category (M/L/S/U/X/P/F/C) ⇒ the child
    # reported a setup failure; None ⇒ the 'G' exec confirmation arrived and
    # the target actually execed, so the returncode/output are a genuine
    # result; '!' ⇒ EOF with NO confirmation — the child died mid-setup
    # without reaching any reporting site (SIGKILL/OOM), and the wait status
    # below belongs to the setup child, not the target. Unspoofable:
    # status_w is close-on-exec, gone before the target runs.
    #
    # Caller-initiated-kill exemption: once the live grandchild pid was
    # DELIVERED to an exec_pid_callback, the documented contract is that
    # the callback may terminate the child at any point ("SIGKILL is
    # fine; the normal reap flow handles the rest") — and the delivery
    # deliberately happens while setup may still be in flight ("the
    # callback may be invoked slightly before the target's execve
    # completes"). A SIGNAL death with no exec confirmation after that
    # delivery is therefore the caller's own kill exercising its
    # documented channel, not an involuntary external death: keep the
    # caller-visible CompletedProcess contract (rc=-N, the pre-'G'
    # behaviour) instead of the '!' refusal. Keyed on the delivery flag
    # — parent-owned state — never on timing. Residual (documented): a
    # genuinely external SIGKILL landing in that window on a
    # callback-bearing run is indistinguishable from the caller's kill
    # and reads as one; scoped to runs that opted into the observation
    # hook, whose callers own termination for the run by contract. A
    # pre-exec death by NORMAL exit (rc >= 0) stays '!' even with the
    # flag: nothing exits cleanly between fork and exec without writing
    # a byte, so that shape is never the callback's kill.
    caller_kill_exemption_applied = False
    if (setup_status is not None and setup_status[0] == "!"
            and _exec_pid_delivered and returncode < 0):
        caller_kill_exemption_applied = True
        setup_status = None
    stdout_out = stderr_out = None
    if _capture_stdout:
        stdout_out = stdout_buf.decode("utf-8", errors="replace") if text else stdout_buf  # type: ignore[union-attr]
        if isinstance(stdout_out, str):
            stdout_out = stdout_out.replace("\r\n", "\n").replace("\r", "\n")
    if _capture_stderr:
        stderr_out = stderr_buf.decode("utf-8", errors="replace") if text else stderr_buf  # type: ignore[union-attr]
        if isinstance(stderr_out, str):
            stderr_out = stderr_out.replace("\r\n", "\n").replace("\r", "\n")

    cp = subprocess.CompletedProcess(
        args=list(cmd),
        returncode=returncode,
        stdout=stdout_out,
        stderr=stderr_out,
    )
    # Authoritative setup-failure signal for context.py's decision table
    # (degrade on M/X, fail loud on L/S/U). None ⇒ target execed.
    cp._setup_status = setup_status  # type: ignore[attr-defined]
    try:
        if _execution_handoff is not None:
            cp._execution_input_handoff = _execution_handoff  # type: ignore[attr-defined]
        # Descriptive parent observations only; no attempt or target-context seal.
        cp._setup_status_observation = status_observation  # type: ignore[attr-defined]
        cp._wait_origin = wait_origin  # type: ignore[attr-defined]
        cp._exec_pid_delivered = _exec_pid_delivered  # type: ignore[attr-defined]
        cp._caller_kill_exemption_applied = caller_kill_exemption_applied  # type: ignore[attr-defined]
    except Exception:
        # No private result receipt can be issued without its owned handoff.
        with contextlib.suppress(Exception):
            delattr(cp, "_execution_input_handoff")
    if not text and _capture_any:
        # The parent can decode the retained prefix using its selected codec
        # before formatting loss, without interpreting target-printed markers.
        cp._capture_encoding_limits = (_capture_cap, _truncated[1], _truncated[2])  # type: ignore[attr-defined]
    if _capture_any:
        # Out-of-band transport fact for trusted consumers: the appended
        # in-band marker is display-only — target output can imitate its
        # final-line shape (e.g. an ELF symbol name echoed by nm), so no
        # decision may be parsed from the data stream.
        _record_truncation(cp, stdout=_truncated[1], stderr=_truncated[2])
    if pidns_attest:
        # Recorded even when the pipe never existed (skip_pid_ns lane):
        # the empty stream decodes to unattested, so consumers refuse
        # rather than mistake lane selection for a clean namespace.
        _record_pidns_attestation(cp, _decode_attestation(_attest_data))
    if _native_retirement_owner is not None:
        if ("echild" in wait_origin or _native_retirement_faults
                or caller_kill_exemption_applied
                or not _setup_confirmed(setup_status, status_observation)
                or wait_origin not in ("capture-poll-waitpid", "final-poll-waitpid",
                                       "final-blocking-waitpid")
                or not _native_retirement_owner.helpers_retired()
                or _proxy_worker_remains()):
            _native_retirement_owner.fail_native_cleanup(
                SandboxSetupError("native original cleanup could not be certified"))
        else:
            # The original owner independently requires its retained init
            # pidfd POLLIN and exact epoch identity. This call alone is not
            # authority, nor is the CompletedProcess returned below.
            try:
                _native_retirement_owner.complete_native_cleanup()
            except BaseException as error:
                _fail_native_retirement(error)
                raise
    return cp


def _allocate_sandbox_root() -> str:
    import tempfile as _tempfile
    return _tempfile.mkdtemp(prefix=".raptor-sbx-")


@_guard_original_key_launch
def run_sandboxed(
    cmd: Sequence[str],
    *,
    target: str | None,
    output: str | None,
    block_network: bool,
    nproc_limit: int,
    limits: dict,
    writable_paths: Iterable[str],
    readable_paths: Iterable[str] | None,
    allowed_tcp_ports: Iterable[int] | None,
    seccomp_profile: str | None,
    seccomp_block_udp: bool,
    env: dict | None,
    cwd: str | None,
    timeout: float | None,
    capture_output: bool = True,
    text: bool = True,
    stdin=None,
    stdout=None,
    stderr=None,
    pass_fds: Sequence[int] = (),
    start_new_session: bool = True,
    restore_signals: bool = True,
    audit_mode: bool = False,
    audit_run_dir: str | None = None,
    audit_required: bool = False,
    audit_verbose: bool = False,
    observe_mode: bool = False,
    observe_nonce: str | None = None,
    restrict_reads: bool = False,
    strict_env: bool = False,
    persona: Persona | None = None,
    inherit_netns: bool = False,
    etc_overlay: dict | None = None,
    stage_files: dict[str, bytes] | None = None,
    stage_dirs: Sequence[str] | None = None,
    skip_pid_ns: bool = False,
    skip_mount_ns: bool = False,
    require_fresh_procfs: bool = False,
    key_private_procfs: bool = False,
    pidns_attest: bool = False,
    private_sysv_shm: bool = False,
    landlock_required: bool = True,
    proxy_unix_socket: str | None = None,
    proxy_forwarder_port: int | None = None,
    extra_unix_bridges: Sequence[tuple[int, str]] | None = None,
    exec_pid_callback: Callable[[int], None] | None = None,
    child_pid_callback: Callable[[int], None] | None = None,
    execution_committed_callback: Callable[[], None] | None = None,
    rootfs: str | None = None,
    max_capture_bytes: int | None = None,
    job_controller=None,
    _execution_input_owner=None,
) -> subprocess.CompletedProcess:
    """Run `cmd` inside a fully-isolated sandbox.

    stage_files / stage_dirs: forwarded verbatim to
    ``mount_ns.setup_mount_ns`` (see its docstring for validation and
    failure contracts) — files/empty dirs materialised in the private
    tmpfs root pre-pivot, so they exist at their in-sandbox paths
    without any host-path bind (nothing about their origin appears in
    the child's mountinfo). Mount-ns lane only; the mountless and
    skip_mount_ns lanes have no private root to stage into and ignore
    both.

    private_sysv_shm: admit private System V shared memory (see
    seccomp._SECCOMP_PRIVATE_SYSV_SHM) for a restricted-reads child. The
    child proves it left the caller's IPC namespace before it can exec;
    without that proof the launch aborts (status byte 'C').

    pidns_attest: opt-in pid-ns quiescence attestation. The in-ns init
    reports over a private pipe whether any process beyond the
    directly-supervised target ever existed in the namespace; the
    verdict lands out-of-band on the result (read it with
    ``core.sandbox.pidns_attestation``). Requires the pid-ns lane —
    with ``skip_pid_ns`` (or any non-pid-ns serving lane) the result
    reads as unattested, which consumers must refuse to trust.

    landlock_required: containment-floor plumbing, set ONLY by
    ``context.run()`` from the call's resolved floor (never a caller
    choice — ``run()``/``sandbox()`` expose no kwarg for it). True
    (default): current behaviour — when the requested policy builds a
    Landlock ruleset, an install failure (including a kernel without
    the Landlock ABI) aborts the spawn fail-closed ('L'). False: the
    resolved floor admits NS_NOMOUNT, so on a kernel WITHOUT Landlock
    the layer is skipped instead of aborting — the spawn delivers the
    ns-only tier (namespaces + fresh procfs + seccomp + rlimits). On
    a kernel WITH Landlock the flag is inert: the ruleset is built
    and an install failure still aborts 'L' (tolerating *absence* is
    consented by the floor; tolerating a *failed install* on a
    capable kernel never is). Everything the ns-only tier does
    promise stays fail-closed regardless: namespace setup ('U'),
    seccomp install ('S'), and — when the caller demands it via
    require_fresh_procfs — the fresh procfs mount ('F').

    key_private_procfs: with live key exclusions, a fresh-procfs launch
    otherwise gets no /proc reads at all. True grants reads on the
    child's OWN procfs instead, mounted ``hidepid=2,subset=pid`` so it
    holds only this namespace's processes and no kernel-wide files. The
    host procfs is never granted. Ignored without exclusions, without
    require_fresh_procfs, and for the chromium and persona lanes, which
    need the full tree.

    child_pid_callback: optional callable invoked in the PARENT with
    the pid of the sandbox SETUP child (the root of the whole sandbox
    process tree — forwarder, intermediate init, and target are all
    its descendants) immediately after the fork. Used by context.py to
    register the run's process tree with the egress proxy's unix-lane
    peer-credential gate. Exceptions are logged and swallowed; the pid
    is guaranteed valid (unreaped) until this function returns.

    exec_pid_callback: optional callable invoked in the PARENT with the
    pid of the exec'ing grandchild while it is still running. The pid is
    valid in the parent's pid namespace (fork(2) returns caller-namespace
    pids, and /proc/<pid> stays host-visible even when the grandchild
    unshares its own pid-ns). Intended for callers that must observe a
    live sandboxed child — e.g. /proc/<pid>/maps sampling — without
    running it outside the sandbox. The callback runs before output
    collection starts, so it should return promptly (a child writing more
    than a pipe buffer of output stalls until the callback returns) and
    is itself responsible for terminating the child if it wants the call
    to return early (SIGKILL is fine; the normal reap flow handles the
    rest). Callback exceptions are logged and swallowed. Note the
    callback may be invoked slightly before the target's execve
    completes — callers reading /proc should poll for the state they
    need. If sandbox setup fails before the grandchild fork, the
    callback is not invoked.

    Sets up (in order inside the forked child): user-ns + mount-ns + ipc-ns
    [+ net-ns], newuidmap/newgidmap applied from parent, mount pivot_root
    onto a fresh tmpfs, Landlock + seccomp, then pid-ns via a second fork.

    audit_mode: when True, install the seccomp filter with SCMP_ACT_TRACE
    (for both the existing blocklist and b3's open/openat/connect set)
    and fork a tracer subprocess (core/sandbox/tracer) to receive the
    trace events. The target child blocks on the existing go-pipe until
    the tracer signals it's attached, then proceeds with exec — that
    ordering ensures no traced syscall fires before the tracer is in
    place (which would SIGSYS-kill the target). audit_run_dir is the
    directory where the tracer writes JSONL records — required when
    audit_mode is True.

    Yama scope 1 (default Ubuntu/Debian/Fedora) only permits tracing
    one's own descendants. Tracer is a sibling of target, so target
    calls prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY) in its preexec to
    declare "any process can ptrace me," satisfying Yama without
    needing tracer's PID.

    If audit_mode=True but the ptrace probe reports the kernel won't
    allow it (Yama scope 3, container --cap-drop SYS_PTRACE, etc.),
    the function logs a warning and degrades — runs the workflow
    WITHOUT seccomp audit and WITHOUT a tracer. b1 (egress proxy
    audit) is configured separately and is unaffected.

    audit_required: when True, the three in-spawn audit degradations
    above (no seccomp profile / no libseccomp / ptrace blocked —
    F063a/b/c) raise SandboxSetupError after writing the per-run
    degrade marker, instead of running the command without a tracer.
    The raise happens before the fork, so the target never executes.

    pass_fds: audited caller descriptors. Their numbers must remain open
    and refer to the same resources until this synchronous call returns;
    callers must not close/replace them concurrently with setup or exec.
    """
    _enter_original_linux_native_body()
    # Parent-only preparation: original metadata/material participants retire
    # before endpoint conversion or native parent resources. This is negative
    # observed-owner data; route entry above grants no readable paths.
    from core.security._journal_grant_exclusions import (
        prepare_original_grant_policy, prepare_original_fd_checker,
        normalize_original_stdio,
    )
    _original_grant_policy = prepare_original_grant_policy()
    _original_owner_fd_check = (
        prepare_original_fd_checker(_original_grant_policy)
        if _original_grant_policy is not None else None)
    # Resolve from the trusted parent's setup before child env/HOME changes.
    # Read-unrestricted helpers retain access to configuration as before.
    from core.security.mac_key import (
        ExistingKeyRefused, existing_key_launch_exclusions,
        _normal_native_retirement_owner,
    )
    from .errors import SandboxSetupError
    # Original current dispatch only; this private lookup accepts no caller
    # authority and performs no child-side metadata access.
    _native_retirement_owner = _normal_native_retirement_owner()
    _native_retirement_terminal_type = None
    if _native_retirement_owner is not None:
        # Original known protected class, captured in the parent before fork.
        from core.llm.budget_errors import LLMBudgetExceededError
        _native_retirement_terminal_type = LLMBudgetExceededError
    _native_retirement_faults = []
    _native_retirement_parent_sock = _native_retirement_child_sock = None
    _relay_proof = _relay_proof_parent_sock = _relay_proof_child_sock = None
    _tracer_proof = _tracer_proof_parent_sock = _tracer_proof_child_sock = None

    def _fail_native_retirement(error):
        if _native_retirement_owner is not None:
            _retire_parent_resources(
                lambda: _native_retirement_owner.fail_native_cleanup(error),
                primary_error=error)

    def _disable_native_retirement(error):
        nonlocal _native_retirement_owner
        record, _native_retirement_owner = _native_retirement_owner, None
        faults = []
        if record is not None:
            try:
                record.fail_native_cleanup(error)
            except BaseException as fault:
                faults.append(fault)
        # Ordinary unavailable changes certification only. Protected failures
        # still reach the original parent cleanup/exception path.
        _finish_native_retirement_transport(
            error, faults, _native_retirement_terminal_type, unavailable=True)

    if _native_retirement_owner is not None and skip_pid_ns:
        _disable_native_retirement(
            RuntimeError("private PID namespace retirement is unavailable"))
    # Contradictory arguments keep their ordinary error beside a live key.
    # These read only the arguments and the uid; nothing is prepared yet.
    if seccomp_profile == "chromium" and os.getuid() == 0:
        raise ValueError("Chromium profile requires a non-root operator")
    if seccomp_profile == "chromium" and (
            skip_mount_ns or skip_pid_ns or not (target or output) or rootfs is not None
            or not landlock_required):
        raise ValueError("Chromium profile requires its own mount/PID namespaces and Landlock; no fallback or rootfs lane")
    try:
        _key_launch_exclusions = existing_key_launch_exclusions()
    except (ExistingKeyRefused, OSError) as error:
        raise SandboxSetupError("live key exec custody is unavailable") from error
    _minimal_procfs = False
    _bridge_proxy_env: dict[str, str] = {}
    _caller_ipc_ns = None
    if private_sysv_shm:
        if not restrict_reads or seccomp_profile != "full":
            raise SandboxSetupError(
                "private System V shared memory is only available to a "
                "restricted-reads launch under the full seccomp profile")
        try:
            _caller_ipc_ns = _ipc_ns_identity()
        except OSError as error:
            raise SandboxSetupError(
                "the caller's IPC namespace cannot be identified, so private "
                "System V shared memory cannot be isolated from it") from error
    if _key_launch_exclusions and (not restrict_reads or not landlock_required):
        raise SandboxSetupError("live keys require enforced read-restricted Landlock")
    if _key_launch_exclusions:
        _require_key_mapping_identity()
        if not _pathpin._HAVE_O_PATH:
            raise SandboxSetupError("live keys require pinned filesystem objects")
        if skip_pid_ns:
            raise SandboxSetupError("live keys require an isolated process view")
        _minimal_procfs = (key_private_procfs and require_fresh_procfs
                           and persona is None and seccomp_profile != "chromium")
        if rootfs is not None:
            raise SandboxSetupError("protected-key rootfs range mappings are unsupported")
        if skip_mount_ns or not (target or output or rootfs):
            # Landlock alone cannot deny chmod/chown/xattr on host objects.
            # Do not let a child weaken key metadata for another process.
            reason = "live keys require a private filesystem view"
            if target or output:
                from ._private_view import refusal
                raise refusal(reason)
            raise SandboxSetupError(reason)
        if not readable_paths:
            raise SandboxSetupError("live keys require explicit read grants")
        if persona is not None:
            from .fingerprint import Persona as _OriginalPersona
            if type(persona) is not _OriginalPersona:
                raise SandboxSetupError("live keys cannot use unverified persona overlays")
            # Type is not authority: the original parent-resource path below
            # must validate and retain every actual generated source before
            # any fork. No raw caller path map reaches protected binding.
        if etc_overlay:
            # An overlay can mount a key below an otherwise unrelated grant.
            # Until its original source FDs are admitted, do not infer safety
            # from the destination directory's identity or caller declaration.
            raise SandboxSetupError("live keys cannot use unverified mount overlays")
        # A caller's /proc compatibility downgrade cannot expose the parent
        # process's credentials or memory while original key custody is live.
        # The existing F setup-status path refuses if fresh procfs cannot engage.
        require_fresh_procfs = True
        from ._protected_paths import key_protected_exec_environment
        from ._proxy_env import bridged_proxy_environment
        env = key_protected_exec_environment(env)
        # That filter drops every proxy setting. Generate this launch's own
        # afresh; values in the caller's mapping are never consulted.
        _bridge_proxy_env = bridged_proxy_environment(
            proxy_unix_socket, proxy_forwarder_port,
            private_network=bool(block_network and not inherit_netns),
            loopback_bridges=bool(extra_unix_bridges))
        env.update(_bridge_proxy_env)
        strict_env = True  # Explicit caller mappings cannot waive credential filtering.

    _protected_reads: tuple[str, ...] = ()
    if restrict_reads:
        from ._protected_paths import models_config_read_paths

        _protected_reads = models_config_read_paths()
        if _key_launch_exclusions and not _protected_reads:
            raise SandboxSetupError("protected credential configuration path is unavailable")
        if skip_mount_ns and _protected_reads:
            logger.info(
                "Sandbox: models config read protection is read-allowlist-only; "
                "no mount-namespace file mask"
            )

    # The old LiteLLM config is hidden from every launch while it exists, with
    # or without read restrictions, in this child's own mount namespace.
    from ._protected_paths import (
        legacy_config_to_hide, report_exposed_legacy_config,
        require_hidden_config_descriptors,
    )
    _hidden_config = legacy_config_to_hide()
    if _hidden_config is not None:
        from .probes import check_mount_available
        if ((target or output or rootfs) and not skip_mount_ns) or check_mount_available():
            require_hidden_config_descriptors(
                _hidden_config, stdin, stdout, stderr, pass_fds)
        else:
            report_exposed_legacy_config(
                _hidden_config, "this host does not allow private mounts",
                (*(readable_paths or ()), *(writable_paths or ()))
                if restrict_reads and landlock_required else None)
            _hidden_config = None

    # Validate before acquiring owners or allowing target execution.
    # Effective per-stream capture ceiling: callers that only consume
    # bounded tails (SandboxHandle.exec keeps kilobytes) request a
    # tighter transient bound than the 64 MiB default; never above
    # the module ceiling.
    _capture_cap = _CAPTURE_CAP
    if max_capture_bytes is not None:
        _capture_cap = max(0, min(int(max_capture_bytes), _CAPTURE_CAP))
    # Non-image cwd follows subprocess semantics, relative to this caller.
    # The later pivot changes cwd to /; retain the original base first.
    # Empty cwd remains an error, and image cwd belongs to the image view.
    cwd = _prepare_native_cwd(cwd, rootfs=rootfs)

    try:
        _execution_handoff = _prepare_execution_handoff(
            _execution_input_owner, cmd, env, cwd, strict_env=strict_env,
        )
        _exec_payload = (None if _execution_handoff is None else
                         _execution_handoff.inputs.exec_inputs())
    except Exception:
        # Optional snapshot/import/allocation failure changes observation
        # availability only. Original arguments still use the same lane.
        _execution_handoff = _exec_payload = None
    _exec_cmd = cmd if _exec_payload is None else _exec_payload[0]
    _exec_cwd = cwd if _exec_payload is None else _exec_payload[2]

    _job_control_sealer = None
    if job_controller is not None and job_controller.scope is not None:
        from .job_budget import JobBudgetError
        if skip_pid_ns or skip_mount_ns or not (target or output or rootfs):
            raise JobBudgetError("Job budgets require a full mount/PID namespace payload", job_controller.record)
        _job_control_sealer = job_controller.control_sealer
    # Validate before allocating internal pipes: an invalid caller fd must
    # not accidentally become a valid setup/status descriptor later.
    pass_fds = _validate_native_pass_fds(pass_fds)
    if rootfs is not None:
        # Rootfs mode is mount-ns-or-nothing: without the pivot there is
        # no image filesystem to run against — the command would execute
        # on the HOST fs while the caller believes it's containerised.
        if skip_mount_ns:
            msg = (
                "rootfs= requires the mount namespace; skip_mount_ns=True "
                "would run the command against the host filesystem"
            )
            raise ValueError(msg)
        rootfs = os.path.abspath(rootfs)
        if not os.path.isdir(rootfs):
            msg = f"rootfs is not a directory: {rootfs}"
            raise ValueError(msg)

    # Capture requests are per stream; uncaptured destinations remain borrowed.
    _capture_stdout = bool(capture_output or stdout == subprocess.PIPE)
    _capture_stderr = bool(capture_output or stderr == subprocess.PIPE)
    _capture_any = _capture_stdout or _capture_stderr
    if _original_owner_fd_check is not None:
        stdin = normalize_original_stdio(
            stdin, sentinels=(subprocess.PIPE, subprocess.DEVNULL),
            inherited=None, check=_original_owner_fd_check)
        if not _capture_stdout:
            stdout = normalize_original_stdio(
                stdout, sentinels=(subprocess.PIPE, subprocess.DEVNULL),
                inherited=1, check=_original_owner_fd_check)
        if not _capture_stderr:
            stderr = normalize_original_stdio(
                stderr, sentinels=(subprocess.PIPE, subprocess.DEVNULL, subprocess.STDOUT),
                inherited=2, check=_original_owner_fd_check)
        pass_fds = tuple(_original_owner_fd_check(fd) for fd in pass_fds)

    # Sandbox root directory. Created by the parent via tempfile.mkdtemp
    # so the path is random-suffixed (mode 0700) — a same-UID attacker
    # can't pre-plant the stub as a symlink pointing at /etc or another
    # sensitive location. The child mounts tmpfs on this path; parent
    # rmdir's it after waitpid. We lstat-check before cleanup to defeat
    # TOCTOU substitution.
    _root_dir = _allocate_sandbox_root()

    # Audit-mode pre-flight: probe ptrace availability. If unavailable
    # (Yama scope 3, container cap-drop, etc.), degrade to non-audit:
    # SCMP_ACT_TRACE without an attached tracer would SIGSYS-kill the
    # target on its first traced syscall. The probe + warning is
    # idempotent (cached + warn-once).
    _audit_engaged = False
    # Anonymous fd holding the tracer's audit-config JSON (F31: the
    # config carries the observe nonce, so it must never exist at a
    # filesystem path the target can name). Passed to the tracer as
    # /proc/self/fd/N; CLOEXEC everywhere except the tracer's exec.
    _audit_config_fd: int | None = None
    # argv spelling of the config fd for the tracer child.
    _audit_config_arg: str | None = None
    # Parent-held evidence file (F11): <run_dir>/.audit/<jsonl>,
    # created O_EXCL before the sandbox starts; the tracer inherits
    # the fd and appends through it; inode verified at finalisation.
    _evidence_file = None

    def _retire_audit_config() -> None:
        nonlocal _audit_config_fd
        if _audit_config_fd is not None:
            fd, _audit_config_fd = _audit_config_fd, None
            with contextlib.suppress(OSError):
                os.close(fd)

    def _retire_evidence(*, verify=True) -> None:
        nonlocal _evidence_file
        if _evidence_file is not None:
            handle, _evidence_file = _evidence_file, None
            if verify:
                _evidence_mod.finalize_capture(handle, preserve_active_error=False)
            else:
                handle.close(verify=False)

    if audit_mode:
        if audit_run_dir is None:
            # Clean up the just-created mkdtemp stub before raising.
            # Pre-fix this raise leaked a `.raptor-sbx-*` directory on
            # every misuse of the API. The fork try/except below only
            # covers cleanup AFTER the audit-mode setup completes.
            _cleanup_stub(_root_dir)
            msg = "audit_mode=True requires audit_run_dir="
            raise ValueError(msg)
        # Audit mode requires seccomp to be active AND libseccomp to
        # be available — without a seccomp filter there's nothing to
        # install SCMP_ACT_TRACE on, and no tracer events would fire.
        # Three failure modes silently no-op tracer setup:
        #   1. seccomp_profile falsy (network-only / none / explicit
        #      None) — operator chose no seccomp
        #   2. libseccomp not installed on host — capability missing
        #   3. ptrace blocked (Yama / cap-drop / AppArmor) — separate
        #      check below
        # All three log at debug; the spawn-side warn-once for case 2
        # / 3 surfaces them at warn level once per process for
        # operator visibility.
        from . import summary as _summary_mod
        from .ptrace_probe import check_ptrace_available
        from .seccomp import check_seccomp_available
        if not seccomp_profile:
            logger.debug(
                "audit_mode=True but no seccomp filter active; "
                "skipping tracer (b2/b3 audit are no-ops without "
                "seccomp). Network audit (b1) is configured separately."
            )
            # F063a: surface the silent degrade to operators. Without
            # this marker, the empty run dir is indistinguishable
            # from "audit ran, found nothing."
            _summary_mod.record_audit_degraded(
                Path(audit_run_dir),
                reason="audit_mode=True but no seccomp filter is active",
                instructions=(
                    "pass seccomp_profile= (e.g. \"full\") so b2/b3 "
                    "audit can install SCMP_ACT_TRACE; or run without "
                    "audit_mode if seccomp is intentionally disabled"
                ),
            )
            if audit_required:
                # Fail closed BEFORE the fork: the caller demanded
                # audit evidence; running the target without a tracer
                # would return a successful-looking result with no
                # observe record. Marker above is kept — it documents
                # the refused degradation for run-dir readers.
                _cleanup_stub(_root_dir)
                from .errors import SandboxSetupError
                msg = (
                    "audit_required=True but no seccomp filter is "
                    "active — b2/b3 audit cannot engage; refusing to "
                    "run the target unaudited."
                )
                raise SandboxSetupError(
                    msg,
                    "pass seccomp_profile= (e.g. \"full\") or drop "
                    "audit_required= to accept marker-recorded "
                    "degradation.",
                )
        elif not check_seccomp_available():
            # libseccomp missing — tracer would attach but never
            # receive events (no filter installed). Skip the
            # ~200ms fork+SEIZE overhead.
            logger.debug(
                "audit_mode=True but libseccomp unavailable; "
                "skipping tracer (no filter would be installed)."
            )
            # F063b: same operator-visibility gap as F063a; the
            # tracer is correctly skipped, but the run dir contains
            # nothing to signal that fact.
            _summary_mod.record_audit_degraded(
                Path(audit_run_dir),
                reason="audit_mode=True but libseccomp is unavailable on this host",
                instructions=(
                    "install libseccomp (Debian/Ubuntu: apt install "
                    "libseccomp2; Alpine: apk add libseccomp), or run "
                    "without audit_mode on hosts where libseccomp is "
                    "intentionally absent"
                ),
            )
            if audit_required:
                _cleanup_stub(_root_dir)
                from .errors import SandboxSetupError
                msg = (
                    "audit_required=True but libseccomp is "
                    "unavailable on this host — the tracer would "
                    "receive no events; refusing to run the target "
                    "unaudited."
                )
                raise SandboxSetupError(
                    msg,
                    "install libseccomp (Debian/Ubuntu: apt install "
                    "libseccomp2), or drop audit_required= to accept "
                    "marker-recorded degradation.",
                )
        elif check_ptrace_available():
            _audit_engaged = True
            # Sweep stale config tempfiles from prior crashed runs
            # (SIGKILL'd parent leaves the mkstemp file behind) on
            # EVERY engaged-audit spawn. The sweep's age floor makes
            # per-spawn safe — files younger than an hour may belong
            # to a concurrent spawn and are left alone, so orphans
            # created after process start no longer outlive it (the
            # previous once-per-process guard missed them for the
            # rest of a long-lived session). Idempotent; no-op when
            # no stale files exist.
            _sweep_stale_audit_configs()
            # Build the tracer's filter config. Filtered mode (the
            # `audit` profile) drops openat/connect events that match
            # the Landlock allowlist; verbose mode (`audit-verbose`)
            # logs every traced syscall. The tracer reads this JSON
            # at startup and applies the filter per-event.
            #
            # System ro-allowlist mirrors core/sandbox/context.py's
            # restrict_reads default (the list passed to landlock as
            # readable_paths when restrict_reads=True). MUST stay in
            # sync — divergence means audit drops records for paths
            # Landlock would have blocked, OR over-reports paths
            # Landlock would have allowed.
            #
            # Kept as a literal (not imported) because the tracer
            # subprocess loads this list as JSON data via the audit
            # config file, not via the context module (which would
            # pull in the whole sandbox-context import graph).
            #
            # If the context.py list ever changes, this list MUST be
            # updated AND test_audit_system_ro_matches_context (in
            # test_audit_filter.py) verifies the parity.
            # Pseudo-filesystems are not unconditional restricted reads.
            # Any permitted proc/sys view arrives through readable_paths.
            _system_ro = (
                "/usr", "/lib", "/lib64", "/bin", "/sbin",
                "/etc",
            )
            # Write-intent allowlist: writable_paths + /tmp + output.
            # Read-intent allowlist: writable_paths + /tmp + output +
            # readable_paths + system_ro + target.
            #
            # Use abspath (not just normpath) so caller-supplied relative
            # paths get resolved BEFORE the tracer sees them. The tracer
            # resolves tracee-paths via /proc/<pid>/cwd to absolute, so
            # relative paths in the allowlist would never match
            # (over-reporting every traced openat as would-be-blocked).
            # abspath uses the parent's cwd-at-spawn-time, matching what
            # Landlock effectively does via fd-based normalization.
            import os.path as _osp
            _writable = [_osp.abspath(p) for p in writable_paths or ()]
            if output:
                _writable.append(_osp.abspath(output))
            _read_allow = list(_writable)
            _read_allow.extend(_osp.abspath(p) for p in readable_paths or ())
            _read_allow.extend(_system_ro)
            if target:
                _read_allow.append(_osp.abspath(target))
            # Under restrict_reads=False, Landlock allows ALL reads.
            # Audit's filter must match: if not restricting, never
            # log read-intent events (they wouldn't be blocked).
            # We signal this by setting read_allowlist to None in
            # the config, which the tracer treats as "skip all
            # read-intent filtering" (every read passes the filter).
            # `audit_budget` propagates the parent's --audit-budget
            # CLI override into the tracer subprocess. The tracer
            # is a fresh Python interpreter so it doesn't inherit
            # state._cli_sandbox_audit_budget; we must serialise
            # the value through the same JSON channel as the
            # filter config. None = use the AuditBudget default.
            from . import evidence as _evidence_mod
            from . import state as _state
            from .tracer import _resolve_output_filename as _out_name
            # F11: create the evidence JSONL up-front in
            # <run_dir>/.audit/ — a directory excluded from the
            # target's writable view (mount-ns shadows it with a
            # read-only tmpfs; Landlock never grants it explicitly).
            # O_EXCL defeats a pre-created file/symlink; the tracer
            # inherits the held fd and appends through it, so a path-
            # level swap cannot redirect records; the inode recorded
            # here is verified when the file is closed at the end of
            # this call.
            try:
                _evidence_file = _evidence_mod.EvidenceFile.open(
                    audit_run_dir, _out_name(bool(observe_mode)),
                )
            except BaseException:
                # Same inline cleanup contract as the config-fd
                # failure below: the fork try/except that normally
                # owns stub cleanup hasn't been entered yet.
                _cleanup_stub(_root_dir)
                raise
            audit_config = {
                "verbose": bool(audit_verbose),
                "writable_paths": _writable,
                "read_allowlist": (_read_allow if restrict_reads
                                   else None),
                "allowed_tcp_ports": list(allowed_tcp_ports)
                    if allowed_tcp_ports else [],
                "audit_budget": getattr(
                    _state, "_cli_sandbox_audit_budget", None,
                ),
                # observe_mode flips the tracer's output filename to
                # .sandbox-observe.jsonl and the per-record stamp from
                # audit:True to observe:True (string literals in this
                # comment elided so the schema-parity regex does not
                # mistake them for config keys). Lets a downstream
                # parser tell observation runs apart from enforcement
                # runs without filename guessing.
                "observe_mode": bool(observe_mode),
                # Per-run provenance secret stamped on every record by
                # the tracer. Parser drops records lacking the
                # matching value, defeating spoofs by a target binary
                # that writes into the bind-mounted audit_run_dir.
                # Generated by context.py (which holds the value
                # locally so it can be returned to the operator via
                # sandbox_info["observe_nonce"]) and threaded through
                # the run_sandboxed kwarg. None when not in observe
                # mode (audit-mode JSONL is only written by the
                # tracer, never by sandboxed tools, so no nonce
                # needed).
                "observe_nonce": observe_nonce,
                # Held evidence fd the tracer inherits across its
                # exec (F11). The number is the parent-side fd value;
                # the tracer-child branch below clears CLOEXEC on it
                # so it survives the tracer's execvpe (never the
                # target's — the target's exec keeps default CLOEXEC).
                "evidence_fd": _evidence_file.fd,
            }
            # F31: the config (which carries the observe nonce) goes
            # into an ANONYMOUS fd — memfd on Linux — instead of a
            # /tmp tempfile a same-UID target could glob and read.
            # The tracer receives it as /proc/self/fd/N in argv; N is
            # meaningless to any process other than the tracer, and
            # the tracer closes it immediately after parsing. If the
            # write fails (memfd size limit, EIO), raise HERE so the
            # operator sees an error AT spawn-time rather than an
            # ambiguous "tracer attach failed" minutes later.
            import json as _json
            # sort_keys=True — same rationale as _landlock_audit.py:
            # deterministic serialisation (no consumer hashes or
            # caches the config; stable ordering keeps the fd
            # contents byte-comparable across runs for debugging and
            # any future fingerprint consumer).
            _serialised = _json.dumps(audit_config, sort_keys=True).encode("utf-8")
            try:
                _audit_config_fd = _evidence_mod.anonymous_fd(_serialised)
                _audit_config_arg = _evidence_mod.fd_path(_audit_config_fd)
            except BaseException:
                # Failed to mint the config fd — close the evidence
                # file AND remove the mkdtemp stub created above, then
                # propagate so the operator sees the error immediately
                # rather than an ambiguous tracer timeout later. The
                # fork try/except below would re-cleanup if reached,
                # but it isn't reached when we raise here, so do both
                # cleanups inline.
                _audit_engaged = False
                _retire_parent_resources(
                    _retire_audit_config, lambda: _retire_evidence(verify=False),
                    lambda: _cleanup_stub(_root_dir),
                )
                raise
        else:
            # Probe already logged the once-per-process warning with
            # workaround pointers; nothing more to say here. Workflow
            # continues, just without b2/b3 audit signal.
            # F063c: per-run marker so operators inspecting the
            # specific run dir see "audit didn't engage" rather than
            # an empty (and ambiguous) audit output. Distinct from the
            # process-wide warn-once; both are useful.
            _summary_mod.record_audit_degraded(
                Path(audit_run_dir),
                reason="audit_mode=True but ptrace is blocked on this host",
                instructions=(
                    "lower Yama scope (sysctl kernel.yama.ptrace_scope=1) "
                    "or run with CAP_SYS_PTRACE; on container hosts ensure "
                    "AppArmor / Yama policy permits PTRACE_SEIZE; or run "
                    "without audit_mode"
                ),
            )
            if audit_required:
                _cleanup_stub(_root_dir)
                from .errors import SandboxSetupError
                msg = (
                    "audit_required=True but ptrace is blocked on "
                    "this host — the tracer cannot attach; refusing "
                    "to run the target unaudited."
                )
                raise SandboxSetupError(
                    msg,
                    "lower Yama scope (sysctl kernel.yama."
                    "ptrace_scope=1) or grant CAP_SYS_PTRACE, or "
                    "drop audit_required= to accept marker-recorded "
                    "degradation.",
                )

    if (_key_launch_exclusions and (target or output)
            and not rootfs and not skip_mount_ns):
        from ._public_copy import tell_what_is_left_out
        tell_what_is_left_out(_key_launch_exclusions)

    # Track every fd we hold in the parent so a failure ANYWHERE from
    # pipe()/fork() through the newuidmap handshake closes the lot.
    # Built before any pipe is opened so partial-open failures also get
    # cleaned up. Each successful transfer (dup/close/finished read)
    # pops from this set.
    _parent_fds: set = set()
    _persona_pin_fds: set[int] = set()
    _persona_source_stamps: dict[str, tuple[int, ...]] | None = None

    def _close_parent_fd(fd: int) -> None:
        if fd not in _parent_fds:
            return
        # Consume ownership before a close can release the number and raise.
        _parent_fds.discard(fd)
        try:
            if not close_death_w(fd):
                os.close(fd)
        except BaseException as error:
            if _native_retirement_owner is not None:
                _native_retirement_faults.append(error)
            raise

    def _close_native_retirement_channels():
        nonlocal _native_retirement_parent_sock, _native_retirement_child_sock
        nonlocal _relay_proof_parent_sock, _relay_proof_child_sock
        nonlocal _tracer_proof_parent_sock, _tracer_proof_child_sock
        sockets = (_native_retirement_parent_sock, _native_retirement_child_sock,
                   _relay_proof_parent_sock, _relay_proof_child_sock,
                   _tracer_proof_parent_sock, _tracer_proof_child_sock)
        _native_retirement_parent_sock = _native_retirement_child_sock = None
        _relay_proof_parent_sock = _relay_proof_child_sock = None
        _tracer_proof_parent_sock = _tracer_proof_child_sock = None
        _retire_parent_resources(*(sock.close for sock in sockets if sock is not None))

    def _close_leftover() -> None:
        def close_one(fd):
            with contextlib.suppress(OSError):
                _close_parent_fd(fd)
        _retire_parent_resources(
            *(lambda fd=fd: close_one(fd) for fd in tuple(_parent_fds)),
            _close_native_retirement_channels)

    def _close_scope_socket(sock) -> None:
        with contextlib.suppress(OSError):
            sock.close()

    try:
        # Sync pipes: parent⇄child handshake for newuidmap timing.
        p_ready_r, p_ready_w = os.pipe()
        _parent_fds.update({p_ready_r, p_ready_w})
        p_go_r, p_go_w = os.pipe()
        _parent_fds.update({p_go_r, p_go_w})

        # Exec-status pipe. The child writes a typed status — which setup
        # step failed (mount/Landlock/seccomp/unshare) or that exec itself
        # failed — to status_w BEFORE exiting, and a POSITIVE 'G'
        # confirmation immediately before execvpe; on a SUCCESSFUL exec
        # the write end auto-closes (PEP 446 default O_CLOEXEC) and the
        # parent reads 'G' + EOF. This is the unspoofable, unambiguous
        # "did the target exec, and if not exactly why" signal that
        # replaces the brittle exit-code + stderr-emptiness heuristics;
        # the confirmation closes the last silent shape (involuntary
        # child death mid-setup produced the same bare EOF a successful
        # exec used to). The target cannot forge it: status_w is
        # close-on-exec, so it's gone before the target runs. status_w
        # is NOT marked inheritable-across-exec (unlike the tracer's
        # t_ready_w) precisely so the confirmation-then-EOF contract
        # holds.
        status_r, status_w = os.pipe()
        _parent_fds.update({status_r, status_w})
        # SECURITY INVARIANT: status_w MUST stay close-on-exec (non-
        # inheritable). That is the ONE thing that makes the status
        # unspoofable — it guarantees the fd is gone from the target's fd
        # table before the target runs, so the target can neither forge a
        # setup status nor suppress a real one. os.pipe() sets CLOEXEC by
        # default (PEP 446) and we never flip it; this guard trips loudly
        # if a future change ever marks it inheritable, rather than
        # silently re-opening the spoofing hole. NOT a bare `assert`
        # (stripped under -O) — a real check for a security invariant.
        if os.get_inheritable(status_w):
            msg = (
                "sandbox exec-status pipe write-end is inheritable — the "
                "target could forge/suppress setup status; refusing to use "
                "the mount-ns spawn path (see core/sandbox/_spawn.py)."
            )
            raise RuntimeError(msg)
        # Parent reads status_r NON-BLOCKING (see _drain_status_pipe): under
        # concurrency a sibling fork can transiently hold our status_w open,
        # so a blocking read could hang a worker until the sibling's target
        # exits. Our child's status (if any) is written before it's reaped,
        # so it's already buffered when we read.
        os.set_blocking(status_r, False)

        # Output capture pipes (optional).
        if _capture_any:
            out_r, out_w, err_r, err_w = _open_capture_pipes()
            _parent_fds.update({out_r, out_w, err_r, err_w})
        else:
            out_r = err_r = out_w = err_w = None  # type: ignore[assignment]

        # Death pipe: orphan-teardown signal. Parent holds death_w for
        # the duration of the sandbox call; intermediate child watches
        # death_r via select(). If the orchestrator is hard-killed
        # (SIGKILL/OOM/crash), death_w auto-closes → child reads EOF →
        # SIGKILLs the grandchild so the pid-namespace doesn't leak.
        # Registered creation: concurrently-forked sibling children
        # must close their inherited copies of THIS death_w, or its
        # EOF is pinned for as long as any sibling lives (see the
        # registry block at module top).
        death_r, death_w = open_death_pipe()
        _parent_fds.update({death_r, death_w})

        # Exec-pid pipe (optional): when exec_pid_callback is supplied,
        # the intermediate child writes the grandchild's pid here right
        # after forking it; the parent reads it post-go-signal and hands
        # it to the callback. Data (not EOF) is the success signal — a
        # child that dies before the fork closes its copies and the
        # parent reads EOF, degrading to "no callback".
        pid_r = pid_w = None
        # True once the live grandchild pid has been handed to the
        # exec_pid_callback — from that point the caller owns a kill
        # channel to the child ("SIGKILL is fine" is the documented
        # contract), which the no-confirmation classifier below must
        # treat as caller-initiated, not involuntary.
        _exec_pid_delivered = False
        if exec_pid_callback is not None:
            pid_r, pid_w = os.pipe()
            _parent_fds.update({pid_r, pid_w})

        # Pid-ns attestation pipe (optional): the in-ns init writes
        # exactly one quiescence-verdict byte (see _attestation.py).
        # The parent drains it non-blocking at collection — correctness
        # never depends on EOF, because sibling forks or a target's
        # /proc/1/fd re-open could pin the write side open.
        att_r = att_w = None
        if pidns_attest and not skip_pid_ns:
            att_r, att_w = os.pipe()
            _parent_fds.update({att_r, att_w})

        # Precompute Landlock / seccomp preexec callables in parent so
        # import errors surface before fork. Each returns a callable we
        # can invoke in the child.
        # rw_submounts_ok: mount_ns may recursively bind an
        # extra_ro_paths tree whose locked submounts stay rw at the
        # mount layer — permitted only when Landlock's unconditional
        # write mask is there to enforce read-only anyway. Probe in
        # the parent (fork-safe: the child only closes over a bool).
        from .landlock import check_landlock_available as _ll_avail
        # ONLY the conditions that actually build landlock_fn below
        # count: readable_paths alone builds no write mask, so a
        # readable-only spawn claiming "Landlock enforces read-only
        # anyway" would leave the locked-submount rescue bind
        # writable with nothing masking it. Kernel availability is
        # necessary but not sufficient — the predicate must mirror
        # THIS spawn's actual Landlock engagement.
        _rw_submounts_ok = bool(
            (writable_paths or allowed_tcp_ports)
            and _ll_avail()
        )

        # Is the ro bind the ONLY read-only enforcement for the target
        # on this spawn? The remount-ro failure path says "relying on
        # Landlock" — that is vacuous when (a) Landlock doesn't engage
        # for this spawn at all, (b) the target sits UNDER a writable
        # grant (a /tmp-resident target under the /tmp baseline: the
        # per-ns tmpfs masks host /tmp but the target bind stacked on
        # top is covered by the grant), or (c) rootfs mode (the image
        # tree is granted wholesale). In those cases the mount flag
        # must fail CLOSED instead of warning.
        _target_under_writable = bool(target) and any(
            target == _w or target.startswith(_w.rstrip("/") + "/")  # type: ignore[union-attr]
            for _w in (writable_paths or []) if _w
        )
        _require_target_ro = bool(
            target and output != target
            and (rootfs is not None
                 # a net-only ruleset (allowed_tcp_ports without
                 # writable_paths) handles no write accesses, so only
                 # an engaged WRITE mask counts as a backstop
                 or not (writable_paths and _ll_avail())
                 or _target_under_writable)
        )

        # Validation-time inode pins for the mount-ns bind sources
        # (target / output / rootfs / readable_paths). Opened HERE in
        # the parent — before the fork — so the inode each bind mounts
        # is exactly the one this call's validation resolved; the fds
        # ride the fork into the mount-ns child (O_CLOEXEC: they
        # survive fork but never cross an exec), and setup_mount_ns
        # refuses any bind whose source no longer resolves to its
        # validation-pinned inode. A symlink planted at a bind source
        # after this point — anywhere in the fork/newuidmap/mount
        # window that the child's mount-time walk could not defend —
        # can no longer steer a bind, only fail the spawn loudly.
        # Mirrors the step-9 engagement condition; on skip_mount_ns /
        # no-bind spawns nothing is pinned because nothing is
        # mounted. A required pin failing raises SandboxSetupError —
        # NEVER a plain OSError: the caller's environmental-fallback
        # ladder would demote the run to the Landlock-only tier,
        # where a symlink the attacker plants at the source path
        # resolves on the host filesystem and steers the fallback's
        # write grants — the exact steering the pin refuses at the
        # mount tier. ELOOP here is a mid-validation symlink plant
        # (tamper); ENOENT is a required source that does not exist
        # at validation (caller-input error, same category as the
        # audit-target-dir gate) — both must fail loud, not degrade.
        # Platforms without O_PATH (non-Linux) have neither the
        # mount-ns tier this pin defends nor the Landlock-only
        # fallback ladder it refuses to feed — skip pinning there
        # instead of failing the spawn on the ENOSYS the pin walk
        # raises. On Linux O_PATH always exists, so the required-pin
        # posture below is unchanged where the threat is real.
        # Mount-lane grant plan: drop the host-custom TMPDIR grant,
        # anchor bind-target grants onto their in-view bind paths,
        # carry legitimate out-of-view WRITABLE roots into the view as
        # read-write binds (pinned below like every other bind
        # source), and refuse — named, pre-fork — grants no lane could
        # ever honour. Computed BEFORE the pin block so the carries
        # join the required pin set; the Landlock arm below reuses the
        # anchored rule list. See _anchor_grants_to_bind_view.
        _carry_rw_paths: list[str] = []
        _mount_writable_rules: list | None = None
        if (target or output or rootfs) and not skip_mount_ns:
            _mount_writable_rules = _drop_host_tmpdir_grants(
                [p for p in (writable_paths or ()) if p],
                target, output, rootfs)
            _mount_writable_rules, _carry_rw_paths = (
                _anchor_grants_to_bind_view(
                    _mount_writable_rules, target, output, rootfs,
                    readable_paths, kind="writable"))
        # With or without a live key: whoever writes there picks the config of
        # every later run. Only this mount tree's own /tmp and /dev/shm are not
        # the host's.
        from ._protected_paths import require_config_outside_writable
        _host_writable = [p for p in (output, rootfs, *_carry_rw_paths) if p]
        require_config_outside_writable([*_host_writable, *(
            p for p in (writable_paths or ()) if p and (
                _mount_writable_rules is None
                or p in _drop_host_tmpdir_grants([p], target, output, rootfs)
                and _canonical_bind_path(str(p)) not in ("/tmp", "/dev/shm")))])
        _bind_src_fds: dict[str, int] | None = None
        if ((target or output or rootfs) and not skip_mount_ns
                and _pathpin._HAVE_O_PATH):
            try:
                _bind_src_fds = _pin_bind_sources(
                    target, output, rootfs, readable_paths,
                    writable_extra_paths=_carry_rw_paths)
            except OSError as _pin_exc:
                from .errors import SandboxSetupError
                msg = (
                    f"sandbox bind-source validation pin failed for a "
                    f"required source ({_pin_exc}) — refusing every "
                    f"fallback tier: a target/output/rootfs path (or "
                    f"an out-of-view writable grant carried into the "
                    f"mount view) that cannot be pinned at validation "
                    f"time would let a concurrently planted symlink "
                    f"steer the bind or the Landlock-only fallback's "
                    f"write grants on the host filesystem."
                )
                raise SandboxSetupError(
                    msg,
                    "verify the path exists before the call "
                    "(production callers pass lifecycle-created run "
                    "dirs) and stop anything concurrently rewriting "
                    "it (a sibling run sharing the tree, or hostile "
                    "code with write access to an ancestor "
                    "directory), then re-run.",
                ) from _pin_exc
            _parent_fds.update(_bind_src_fds.values())
            # Again on the pinned objects: a path may have been swapped.
            require_config_outside_writable((), descriptors=[
                _bind_src_fds[key] for key in map(_canonical_bind_path, _host_writable)
                if key in _bind_src_fds])
            if _key_launch_exclusions:
                from ._protected_paths import (
                    require_key_mount_source_exclusion, require_other_storage)
                require_key_mount_source_exclusion(
                    _bind_src_fds.values(), _key_launch_exclusions,
                    names={fd: path for path, fd in _bind_src_fds.items()})
                # Every source is open now. If a missing models config, or a
                # directory above it, appeared meanwhile, one of them may be
                # that very directory: the exclusions could not know it.
                try:
                    if existing_key_launch_exclusions() != _key_launch_exclusions:
                        raise SandboxSetupError("live key exclusions changed during setup")
                except (ExistingKeyRefused, OSError) as error:
                    raise SandboxSetupError(
                        "live key custody changed during sandbox setup",
                        "a protected credential or the models config location "
                        "changed while the launch was being prepared; stop "
                        "whatever is changing it, then try again") from error
                require_other_storage(
                    _bind_src_fds.values(),
                    () if rootfs else [f"/{d}" for d in _SYSTEM_RO_DIRS],
                    _key_launch_exclusions)

        if persona is not None and _key_launch_exclusions:
            # Original parent ownership is established at every open, before
            # another operation can fail. Exact generated mappings and actual
            # source descriptors are mandatory, not a caller-declared waiver.
            from .fingerprint import _prepare_key_persona_sources

            def adopt_persona_source(descriptor: int) -> None:
                try:
                    _parent_fds.add(descriptor)
                except BaseException as error:
                    def close_unadopted() -> None:
                        try:
                            os.close(descriptor)
                        except BaseException as close_error:
                            _native_retirement_faults.append(close_error)
                            raise
                    _retire_parent_resources(close_unadopted, primary_error=error)
                    raise

            persona, persona_pins, _persona_source_stamps = (
                _prepare_key_persona_sources(
                    persona, _key_launch_exclusions, adopt_persona_source))
            _persona_pin_fds = set(persona_pins.values())
            if _bind_src_fds is None:
                raise SandboxSetupError("protected persona requires original mount-source pins")
            # The fixed generated files belong to a separate private root.
            # A duplicate key would otherwise discard an existing owned pin.
            if persona_pins.keys() & _bind_src_fds.keys():
                raise SandboxSetupError("protected persona source aliases an existing bind source")
            _bind_src_fds.update(persona_pins)

        # All-or-nothing persona: without the mount-ns overlay step the
        # file half (/proc/cpuinfo, /etc/os-release, ...) never applies
        # while UTS + affinity still would — an inconsistent
        # half-persona is a fingerprint TELL, worse than none. The
        # construction-time gate in context.py rejects that
        # combination; the per-call skip_mount_ns path must not
        # sidestep it. Drop the persona for this spawn and say so.
        if persona is not None and (skip_mount_ns or not (target or output)):
            logger.warning(
                "sandbox: persona dropped for this spawn — mount-ns "
                "overlay unavailable (skip_mount_ns=%s, "
                "target/output present=%s); a UTS/affinity-only "
                "half-persona would be a fingerprint tell",
                skip_mount_ns, bool(target or output),
            )
            persona = None
        landlock_fn = None
        # Floor-consented Landlock-absence tolerance (see the
        # landlock_required docstring): on a kernel without the
        # Landlock ABI, a floor that admits NS_NOMOUNT skips the layer
        # instead of aborting 'L' in the grandchild — the ns-only tier
        # this spawn then delivers is declared (and capped) by the
        # caller's checked dispatch, so the floor comparison, not this
        # module, decides admission. Scoped strictly to kernel absence:
        # with Landlock present the ruleset is built below exactly as
        # for landlock_required=True.
        _landlock_absent_tolerated = (
            not landlock_required and not _ll_avail()
        )
        if _landlock_absent_tolerated and (
                writable_paths or allowed_tcp_ports
                or (readable_paths and restrict_reads)):
            logger.debug(
                "_spawn: Landlock unavailable on this kernel and the "
                "call's containment floor admits the ns-only tier — "
                "running without the Landlock policy layer "
                "(namespaces + fresh procfs + seccomp still "
                "fail-closed).",
            )
        # readable_paths under restrict_reads is a POLICY too: a
        # read-restricted spawn with no writable paths and no TCP
        # ports (skip_mount_ns + exclude_tmp_baseline shapes) must
        # still build the Landlock read allowlist — the preexec-path
        # twin of this gate already includes it.
        if (not _landlock_absent_tolerated
                and (writable_paths or allowed_tcp_ports
                     or restrict_reads)):
            # Mount-tree spawns use the precomputed grant plan
            # (host-custom TMPDIR dropped, bind-target grants
            # anchored, out-of-view roots carried as rw binds);
            # host-view lanes keep the caller's list verbatim.
            effective_paths = (
                list(_mount_writable_rules)
                if _mount_writable_rules is not None
                else (list(writable_paths) if writable_paths else []))
            if (target or output or rootfs) and not skip_mount_ns:
                # This spawn builds the mount tree (same predicate as
                # the step-9 setup_mount_ns call), so /dev/pts is the
                # FRESH per-sandbox devpts instance
                # (mount_ns._mount_minimal_dev) — grant it write so
                # openpty()/grantpt can open the multiplexor and slave
                # O_RDWR. The grant lives HERE, not in the context's
                # shared writable_paths: on the mountless/skip_mount
                # retries and the subprocess fallbacks /dev/pts is the
                # HOST's pty slaves, and a write grant there hands
                # sandboxed code the operator's terminal (escape-
                # sequence injection). The rule path is opened
                # post-pivot; if the devpts mount degraded, it names
                # the empty stub dir — a no-op grant.
                effective_paths.append("/dev/pts")
            if seccomp_profile == "chromium":
                # The renderer sandbox writes uid_map/gid_map/setgroups on
                # newly-created process directories. Landlock cannot express
                # future per-PID pathname patterns. This names ONLY the fresh
                # PID-namespace procfs mounted before rule installation. Global
                # control subtrees are remounted read-only below; Node execs as
                # a nonzero namespace uid without setup capabilities.
                effective_paths.append("/proc")
            if rootfs is not None:
                # Landlock rule paths are opened POST-pivot (the child
                # applies landlock_fn at step 10, after setup_mount_ns),
                # where the image rootfs IS "/". The image's own tree
                # must stay writable for the environment to function —
                # but a wholesale "/" grant is WRONG in rootfs mode:
                # /sys is a recursive HOST bind there and /dev carries
                # per-node binds of host devices, so "/" would hand
                # the child Landlock write access to same-UID host
                # nodes and sysfs ("host dirs are not bound in" is
                # false for exactly those two). Enumerate the
                # image's top-level entries instead, skipping
                # dev/sys/proc (device writes that tools legitimately
                # need — /dev/null, /dev/tty — are covered by the
                # file-scoped device rules landlock.py always adds;
                # /dev/shm and /tmp,/run are per-sandbox tmpfs served
                # via writable_paths). Symlinked entries are skipped:
                # rule opens follow symlinks post-pivot, so a hostile
                # image symlinking a top-level name into /dev would
                # re-open the hole — and Landlock resolves the REAL
                # path at access time anyway, so /bin -> usr/bin style
                # links are covered by their target's grant. The
                # target bind's MS_RDONLY remount still wins at the
                # VFS layer regardless of Landlock's grant.
                try:
                    _rootfs_entries = sorted(os.listdir(rootfs))
                except OSError:
                    _rootfs_entries = []
                for _ent in _rootfs_entries:
                    if _ent in ("dev", "sys", "proc"):
                        continue
                    try:
                        if os.path.islink(os.path.join(rootfs, _ent)):
                            continue
                    except OSError:
                        continue
                    effective_paths.append(f"/{_ent}")
                # The per-sandbox /dev/shm tmpfs must stay writable
                # even for direct callers whose writable_paths omit it.
                effective_paths.append("/dev/shm")
            # readable_paths serves two consumers with different
            # semantics: the mount-ns bind list (always) and Landlock's
            # read allowlist (ONLY under restrict_reads — Landlock
            # treats a non-None readable_paths as "deny reads
            # everywhere else", docstring in landlock.py). Passing it
            # unconditionally turned every tool_paths caller into an
            # accidental floor-less read restriction: the child could
            # not even read /bin/sh to exec it, failed with EACCES,
            # and the speculative-failure cache silently degraded the
            # binary to Landlock-only for the rest of the process.
            # The setup-report at the bottom of this function already
            # reported read_allowlist only when restrict_reads — the
            # enforcement now matches it.
            _ll_readable = (list(readable_paths or ()) if restrict_reads else None)
            if (_ll_readable
                    and (target or output or rootfs)
                    and not skip_mount_ns):
                # Mount-tree spawn: read-rule opens happen POST-pivot
                # too, so anchor readable grants onto their own bind
                # paths (every readable entry is its own read-only
                # bind target — the carry list is always empty here).
                _ll_readable, _ = _anchor_grants_to_bind_view(
                    _ll_readable, target, output, rootfs,
                    readable_paths, kind="readable")
            if _minimal_procfs:
                # Opened by the child AFTER the fresh mount below, so this
                # names that instance; a failed mount refuses the launch
                # before any rule is installed.
                _ll_readable = [*(_ll_readable or ()), "/proc"]
            landlock_fn = _make_landlock_preexec(
                effective_paths,
                list(allowed_tcp_ports) if allowed_tcp_ports else None,
                readable_paths=_ll_readable,
                # Spawn lane: fail-closed aborts RAISE so the grandchild
                # catch-all reports them on the setup-status pipe ('L' +
                # reason) and the parent fails loud with a typed
                # SandboxSetupError. The silent os._exit(126) form is
                # for the preexec_fn lane only — there it is the only
                # fork-safe option, and here it made a Landlock install
                # failure indistinguishable from a target exiting 126.
                fail_raise=True,
                _key_exclusions=_key_launch_exclusions,
                _original_grant_policy=_original_grant_policy,
            )
        # AF_UNIX is safe to allow exactly when this child gets the
        # mount-ns (fresh tmpfs masks /run's pathname sockets; the rest
        # of the host is read-only under pivot_root) on top of its
        # netns (abstract sockets are namespace-scoped). Mirrors the
        # child-side engagement condition at step 9 — INCLUDING
        # rootfs-only spawns (cve-env / fuzzing image runs pass
        # neither target nor output): rootfs mode mounts the same
        # per-sandbox /tmp + /run tmpfs (step 7) and minimal-dev
        # /dev/shm, so the allowance rationale and the supervisor's
        # tmpfs-dev pins hold identically; excluding it left
        # unix-socket IPC (postgres/php-fpm entrypoints, Python >=
        # 3.14 forkserver) EPERM-blocked inside image workloads. A
        # mount failure aborts the child before the payload runs, and
        # the caller's fallback re-runs through the preexec path
        # where AF_UNIX stays blocked. Needed for Python >= 3.14
        # multiprocessing (forkserver listener) inside sandboxed
        # tools.
        # rr traces through its own seccomp filter. A connect NOTIFY
        # mediator can hide calls from the recorder. Keep pathname/abstract
        # socket creation denied; rr's anonymous stream socketpair still
        # transfers descriptors without a host-facing connection.
        _allow_unix = bool((target or output or rootfs)
                           and not skip_mount_ns and seccomp_profile != "rr")
        # CONNECT SCOPING for the allowed AF_UNIX sockets (enforcement
        # mode). allow_unix's harmlessness rationale has one hole: the
        # OUTPUT dir is a READ-WRITE bind, so a host-side (or sibling-
        # sandbox) process can bind a pathname socket inside it and the
        # child can connect(2) — a live channel out of the sandbox.
        # Route connect(2) through a parent-side seccomp-user-notify
        # supervisor (core/sandbox/_unix_scope.py) that executes each
        # connect on the child's behalf: pathname targets are allowed
        # only on the sandbox's private tmpfs or the instance's own
        # lane sockets. Fail-closed: when the host cannot run the
        # supervisor (no user-notify / pidfd_getfd / openat2), AF_UNIX
        # stays in the seccomp blocklist — the pre-allow_unix
        # behaviour, trading Python 3.14 forkserver compatibility for
        # containment. Audit mode keeps the tracer's connect TRACE
        # path instead (mutually exclusive by construction).
        _unix_scope_parent_sock = None
        _unix_scope_child_sock = None
        if _allow_unix and seccomp_profile and not _audit_engaged:
            from ._unix_scope import probe_unix_scope
            if probe_unix_scope():
                (_unix_scope_parent_sock,
                 _unix_scope_child_sock) = _socket_mod.socketpair()
            else:
                _allow_unix = False
                if sys.platform != "linux":
                    # The supervisor is Linux plumbing; other platforms
                    # can never grow it, so Linux remediation guidance
                    # in an operator-facing WARNING is just noise.
                    logger.debug(
                        "Sandbox: AF_UNIX connect scoping is Linux-only"
                        " — socket(AF_UNIX) stays blocked for sandboxed"
                        " children on this platform.",
                    )
                elif state.warn_once("_unix_scope_unavailable_warned"):
                    logger.warning(
                        "Sandbox: AF_UNIX connect scoping unavailable "
                        "(needs seccomp user-notify + pidfd_getfd + "
                        "openat2, Linux >= 5.9 / libseccomp >= 2.5) — "
                        "socket(AF_UNIX) stays blocked for sandboxed "
                        "children (fail-closed; Python >= 3.14 "
                        "multiprocessing forkserver will not work "
                        "inside the sandbox on this host)."
                    )
        # This is original parent custody, not child env/profile authority.
        _require_key_metadata = (
            _original_grant_policy is not None or bool(_key_launch_exclusions))
        # Live keys reach this point only on a private mount view: bind sources
        # that are a protected object or one of its ancestors are refused,
        # hardlinked credentials are refused at registration, and
        # setup_mount_ns(protected_key_view=True) makes every read-only bind
        # mandatory. chmod can therefore only affect the child's own writable
        # trees. Original journal policy keeps the whole-family denial.
        _allow_mode_changes = bool(
            _key_launch_exclusions and _original_grant_policy is None
            and (target or output) and rootfs is None and not skip_mount_ns)
        from contextlib import nullcontext
        from core.security._journal_refusal import original_journal_protection_check
        _metadata_check = (original_journal_protection_check()
                           if _require_key_metadata else nullcontext())
        with _metadata_check:
            seccomp_fn = _make_seccomp_preexec(
                seccomp_profile, block_udp=seccomp_block_udp,
                audit_mode=_audit_engaged,
                observe_mode=bool(observe_mode) and _audit_engaged,
                allow_unix_sockets=_allow_unix,
                unix_scope_export_sock=_unix_scope_child_sock,
                # This filter installs in the GRANDCHILD, after every
                # namespace the sandbox itself needs already exists — an
                # install point where denying namespace creation to the
                # target costs nothing and closes the nested-userns
                # kernel attack surface. The subprocess lanes carry the
                # same rules unconditionally in their preexec (nothing
                # they exec legitimately unshares since the unshare-CLI
                # bootstrap lane was deleted).
                block_ns_creation=True,
                # Fileless-exec deny, keyed on the restrict_reads posture
                # exactly like the plain-subprocess preexec (context.py)
                # and Landlock's EXECUTE handling: memfd_create + execveat
                # AT_EMPTY_PATH are refused for restricted-reads children.
                # A memfd's SB_NOUSER inode is exempt from every Landlock
                # rule, so this seccomp deny is the ONLY layer standing
                # between an untrusted payload and an anonymous in-memory
                # process image on this lane too. (The frida profile keeps
                # memfd_create — consented instrumentation; see
                # _make_seccomp_preexec's carve-out.)
                deny_fd_exec=bool(restrict_reads),
                private_sysv_shm=private_sysv_shm,
                own_processes=not skip_pid_ns,
                deny_metadata_mutation=_require_key_metadata,
                allow_mode_changes=_allow_mode_changes,
            )

        # Tracer-ready pipe: the tracer subprocess writes a byte once
        # PTRACE_SEIZE + SETOPTIONS have succeeded; main parent reads it
        # before unblocking the target's exec via the existing p_go_w.
        # Only set up when audit is engaged.
        #
        # PEP 446: Python 3.4+ sets O_CLOEXEC on os.pipe() fds by
        # default, which closes them at the tracer's execvpe. Mark
        # the WRITE end inheritable so the tracer process can still
        # use it as sync_fd after exec. The READ end stays close-on-
        # exec (parent doesn't exec).
        t_ready_r = t_ready_w = None
        if _audit_engaged:
            t_ready_r, t_ready_w = os.pipe()
            _parent_fds.update({t_ready_r, t_ready_w})
            os.set_inheritable(t_ready_w, True)

        # Capture proxy bridge functions as local references BEFORE the
        # fork. After pivot_root the RAPTOR source tree is invisible in
        # the mount-ns, so `from core.sandbox._proxy_bridge import ...`
        # inside the child would fail with ModuleNotFoundError. Binding
        # the function objects here means the child only needs the
        # in-memory references, no filesystem import.
        _proxy_forwarder_fn = None
        # Loopback bring-up is bound unconditionally: EVERY fresh netns
        # needs lo up, not just the proxy-bridge variant. A new netns
        # has lo DOWN, so self-loopback connects fail ENETUNREACH —
        # which silently broke every loopback-IPC tool (gradle daemon,
        # language servers, self-connecting test suites) under
        # block_network profiles until 2026-08-15. The netns is per-run
        # and externally unreachable, so a working loopback adds no
        # exposure — it realises the isolated-loopback semantics the
        # netns_coordinator and proxy-bridge paths already had.
        from core.sandbox._proxy_bridge import (
            _bring_up_loopback as _loopback_up_fn,
        )
        # Bridge pairs (listen_port, unix_socket_path): the egress
        # proxy's relay plus any caller-declared extra loopback
        # services (LLM dispatcher for credential-proxy CLI children).
        # Materialised pre-fork so the child needs no filesystem
        # imports and no non-trivial object construction.
        _bridge_pairs: list[tuple[int, str]] = []
        if proxy_unix_socket and proxy_forwarder_port:
            _bridge_pairs.append((proxy_forwarder_port, proxy_unix_socket))
        if extra_unix_bridges:
            _bridge_pairs.extend(
                (int(port), str(path)) for port, path in extra_unix_bridges
            )
        if _bridge_pairs:
            from core.sandbox._proxy_bridge import (  # type: ignore[assignment]
                _run_bridges as _proxy_forwarder_fn,
            )

        # Names whose values the child zeroes from its inherited
        # environ image (see _scrub_env_image_values): the target-env
        # strip set (trust markers + session credential), RAPTOR_DIR,
        # and every credential-bearing name the orchestrator may
        # carry — none of these is consumed via getenv() anywhere in
        # the spawn chain, so emptying the image values is free.
        # The credential class is DERIVED from the canonical
        # vocabulary (core.security.credential_env), not hand-typed:
        # CREDENTIAL_BEARING_ENV_VARS is exactly the value-IS-the-
        # secret tier — the zero-the-value semantic — and covers the
        # first-party session credentials (ANTHROPIC_AUTH_TOKEN,
        # CLAUDE_CODE_OAUTH_TOKEN, ANTHROPIC_CUSTOM_HEADERS) that the
        # enumerated LLM_API_KEY_VARS list misses; LLM_API_KEY_VARS
        # stays in the union for its provider-key members that are
        # deliberately NOT general-blocklist credential vocabulary;
        # and a name-SHAPE sweep of the image's own names catches
        # operator-environment credentials no consumed set enumerates.
        # Computed PRE-FORK — the child must not import post-pivot,
        # and both source modules are already loaded here.
        from core.config import RaptorConfig as _RC_scrub
        from core.security.credential_env import (
            CREDENTIAL_BEARING_ENV_VARS as _CRED_BEARING_scrub,
        )
        from core.security.credential_env import (
            is_credential_shaped as _is_cred_shaped,
        )
        from core.security.credential_env import (
            is_model_traffic_redirect_shaped as _is_redirect_shaped,
        )
        # Shape sweep over the image's OWN names: the exact-name sets
        # cannot enumerate every credential the operator's launcher
        # environment happens to carry (GITHUB_TOKEN / GH_TOKEN /
        # HF_TOKEN and kin have no consumed set), so the names in
        # /proc/self/environ — the parent's execve image, which is
        # byte-identical to what every un-exec'd fork republishes —
        # are filtered through the vocabulary's name-shape grammar
        # (segment-exact TOKEN/KEY/SECRET/... with the documented
        # benign-knob carve-outs). Best-effort: an unreadable procfs
        # skips the sweep, the exact-name union still applies.
        _image_shaped_names: set[str] = set()
        try:
            with open("/proc/self/environ", "rb") as _envf:
                for _entry in _envf.read().split(b"\0"):
                    _nm = _entry.split(b"=", 1)[0]
                    if not _nm:
                        continue
                    try:
                        _nm_s = _nm.decode("utf-8")
                    except UnicodeDecodeError:
                        continue
                    if (_is_cred_shaped(_nm_s)
                            or _is_redirect_shaped(_nm_s)):
                        # Credential-shaped names AND model-traffic
                        # redirect knobs (ANTHROPIC_*BASE_URL /
                        # AWS_ENDPOINT_URL* / CLAUDE_CODE_SKIP_*):
                        # a gateway endpoint identifies the
                        # deployment even when every key is
                        # elsewhere — the same class the OLLAMA_HOST
                        # entry below is hand-listed for, derived
                        # from the vocabulary instead of enumerated.
                        _image_shaped_names.add(_nm_s)
        except OSError:
            pass
        _env_image_scrub_names = tuple(sorted(
            n.encode() for n in
            {*_RC_scrub.TARGET_ENV_STRIP_SET,
             *_RC_scrub.LLM_API_KEY_VARS,
             *_CRED_BEARING_scrub,
             *_image_shaped_names,
             "RAPTOR_DIR",
             # Endpoint-locating values with NO derived predicate:
             # the local-LLM backend location and proxy URLs (which
             # may embed credentials) identify the deployment even
             # when every key is elsewhere. The provider-gateway
             # half of this class (ANTHROPIC_*BASE_URL and kin) is
             # derived via is_model_traffic_redirect_shaped in the
             # image sweep above — only the members the vocabulary
             # deliberately does not model stay hand-listed here.
             "OLLAMA_HOST", "SAGE_URL", "SAGE_OLLAMA_URL",
             "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
             "http_proxy", "https_proxy", "all_proxy"}))

        # Fresh-proc-mount expectation — resolved PRE-FORK (the probe
        # spawns a subprocess and logs; both are off-limits after
        # fork). The grandchild uses it to decide whether a
        # mount-failure stderr warning on the accepted-degrade lane
        # is new signal or the known static host condition already
        # logged once + stamped per run.
        # A mandatory fresh-procfs launch consumes the actual child's mount
        # result below and refuses failure. Its optional compatibility probe
        # cannot authorize anything; do not spawn that extra parent process.
        _proc_mount_expected_unavailable = (
            False if require_fresh_procfs else
            _pidns_proc_mount_expectation(skip_pid_ns))

        # libc handle resolved PRE-FORK and shared with both forked
        # branches (PR_SET_PTRACER in the setup child; PDEATHSIG and
        # the fresh-proc mount in the grandchild):
        # ctypes.util.find_library("c") can shell out to
        # /sbin/ldconfig, and spawning a subprocess from the forked
        # child of this multi-threaded parent is the banned fork-storm
        # pattern (same parent-side capture as landlock.py's _libc).
        # None when libc cannot be loaded — the child sites degrade
        # exactly as their load-failure branches always did.
        _parent_libc = None
        _parent_prctl = None
        with contextlib.suppress(ImportError, OSError, AttributeError):
            import ctypes as _pf_ctypes
            import ctypes.util as _pf_ctypes_util
            _parent_libc = _pf_ctypes.CDLL(
                None if _key_launch_exclusions else
                (_pf_ctypes_util.find_library("c") or "libc.so.6"),
                use_errno=True,
            )
            _parent_prctl = _parent_libc.prctl
        _key_exec_capability_drop = (
            _make_key_exec_capability_drop(_parent_libc)
            if _key_launch_exclusions else None)

        # Persona lane: step 8.5's set_uts lazily resolves
        # fingerprint's own libc binding on first use, which without
        # this prime happens inside the forked child of the FIRST
        # persona spawn — the same banned pattern. Resolve (or cache
        # the failure) in the parent now; the child's call is then a
        # lock-free cache read, or an immediate OSError it already
        # degrades on. Also imports the module pre-fork, so the
        # child's `from .fingerprint import set_uts` is a
        # sys.modules hit.
        if persona is not None:
            with contextlib.suppress(ImportError, OSError):
                from .fingerprint import _get_libc as _fp_get_libc
                _fp_get_libc()

        # posix_spawn() can't do the bespoke namespace setup, so we
        # need raw fork; the multi-threaded-fork DeprecationWarning is
        # filtered once at module level (fork-safety contract in the
        # module docstring).
        # Forked under the death-pipe registry lock so the child's
        # inherited _LIVE_DEATH_W snapshot exactly matches its
        # inherited fd table (registration and close both take the
        # same lock); the `with` exit releases the lock in BOTH
        # processes before either branch runs.
        # Chromium refuses uid 0 even inside a user namespace. Its profile
        # uses one nonzero namespace identity mapped to the SAME host caller.
        # Namespace ownership still grants setup capabilities before exec;
        # exec of the non-root Node image drops those capabilities normally.
        _mapped_id = 1000 if (seccomp_profile == "chromium" or _key_launch_exclusions) else 0
        if _native_retirement_owner is not None:
            # Extra bridges lead to services other than our proxy; what those
            # do for the target has no complete retirement join.
            # The UNIX owner below retains its receiver and every worker.
            if extra_unix_bridges or not hasattr(os, "pidfd_open"):
                _disable_native_retirement(RuntimeError(
                    "native terminal certification is unavailable for this owner set"))
            else:
                try:
                    _native_retirement_parent_sock, _native_retirement_child_sock = (
                        _socket_mod.socketpair(_socket_mod.AF_UNIX, _socket_mod.SOCK_SEQPACKET))
                    if _proxy_forwarder_fn is not None:
                        # The relay runs outside the namespace: announced
                        # here, it must be proven gone as well.
                        _native_retirement_owner.expect_helper("relay")
                        _relay_proof = _helper_proof.prepare(_parent_libc)
                        _relay_proof_parent_sock, _relay_proof_child_sock = (
                            _socket_mod.socketpair(
                                _socket_mod.AF_UNIX, _socket_mod.SOCK_SEQPACKET))
                    if _audit_engaged:
                        # Announced before anything runs; proven at its fork.
                        _native_retirement_owner.expect_helper("tracer")
                        _tracer_proof = _helper_proof.prepare(_parent_libc)
                except BaseException as error:
                    _disable_native_retirement(error)
        with _DEATH_W_LOCK:
            child_pid = os.fork()
    except BaseException as error:
        _fail_native_retirement(error)
        sockets = [sock for sock in (locals().get("_unix_scope_parent_sock"),
                                     locals().get("_unix_scope_child_sock"))
                   if sock is not None]
        _retire_parent_resources(
            _close_leftover, _retire_audit_config,
            lambda: _retire_evidence(verify=False),
            *(lambda sock=sock: _close_scope_socket(sock) for sock in sockets),
            lambda: _cleanup_stub(_root_dir),
        )
        raise
    if child_pid == 0:
        # ================ CHILD ================
        if _native_retirement_parent_sock is not None:
            _native_retirement_parent_sock.close()
        if _relay_proof_parent_sock is not None:
            _relay_proof_parent_sock.close()
        # Close the ends of the pipes we don't use.
        os.close(p_ready_r)
        os.close(p_go_w)
        # Exec-status pipe: the child only WRITES (status_w); close the
        # read end. status_w is kept open through setup and auto-closes on
        # a successful execvpe (its default O_CLOEXEC) → parent reads EOF.
        os.close(status_r)
        # Death pipes: child watches death_r; close the write end so
        # only the parent holds it. Parent dying → death_w closes →
        # EOF. The sweep covers our own death_w AND every sibling
        # spawn's registered write end we inherited across the fork —
        # a retained sibling copy would pin that sibling's EOF (and
        # its orphan teardown) to this child's lifetime.
        _close_inherited_death_w_post_fork()
        # Exec-pid pipe: the child side only WRITES (pid_w, from the
        # intermediate after the grandchild fork); close the read end.
        if pid_r is not None:
            os.close(pid_r)
        # Attestation pipe: only the in-ns init WRITES (att_w); close
        # the read end so the parent alone can drain the verdict.
        if att_r is not None:
            os.close(att_r)
        # Unix-scope socketpair: the child only SENDS on the child end
        # (inside the seccomp preexec); close the parent end so the
        # parent's recvmsg sees EOF if the child dies before the
        # export.
        if _unix_scope_parent_sock is not None:
            _unix_scope_parent_sock.close()
        # Which setup step we're about to attempt — the BaseException
        # catch-all below writes this category to status_w so the parent
        # knows whether to degrade (mount) or fail loud (Landlock/seccomp/
        # unshare). Default 'U' (fail-loud) for any pre-mount step.
        _status_step = b"U"
        # The guard starts HERE, before any stdio plumbing: a bad
        # caller-supplied stdout=/stderr=/stdin= argument (closed file,
        # object without a usable fileno(), invalid fd int) raises in
        # the FORKED child, and without the os._exit backstop that
        # exception unwinds the caller's stack in BOTH processes — the
        # orchestrator's finally handlers (proxy unregister, evidence
        # close, lifecycle writes) would run twice, and the parent
        # mis-diagnoses the death as "no ready signal".
        try:
            # Tracer-ready pipe: target child doesn't read from or write to
            # this pipe; the tracer subprocess writes one end and the main
            # parent reads the other. Close both inherited ends so the pipe
            # doesn't keep references to the target child's fd table.
            if _audit_engaged:
                os.close(t_ready_r)  # type: ignore[arg-type]
                os.close(t_ready_w)  # type: ignore[arg-type]
            if _capture_any:
                os.close(out_r)  # type: ignore[arg-type]
                os.close(err_r)  # type: ignore[arg-type]
            with _preserve_stdin_source(stdin) as (_stdin_source, _owned_stdin):
                # Establish stdout before stderr so STDOUT follows its final sink.
                with _preserve_output_sources(
                        stdout, stderr, capture_stdout=_capture_stdout,
                        capture_stderr=_capture_stderr) as (_stdout_source, _stderr_source):
                    for _redir, _fdnum, _capture_stream, _writer in (
                            (_stdout_source, 1, _capture_stdout, out_w),
                            (_stderr_source, 2, _capture_stderr, err_w)):
                        if _capture_stream:
                            os.dup2(_writer, _fdnum)  # type: ignore[arg-type]
                            continue
                        if _redir is None:
                            continue
                        if _redir == subprocess.DEVNULL:
                            _redirect_devnull(_fdnum, os.O_WRONLY)
                            continue
                        if _fdnum == 2 and _redir == subprocess.STDOUT:
                            os.dup2(1, 2)
                            continue
                        _rfd = _redir if isinstance(_redir, int) else _redir.fileno()
                        if _rfd != _fdnum:
                            os.dup2(_rfd, _fdnum)
                if _capture_any:
                    os.close(out_w)  # type: ignore[arg-type]
                    os.close(err_w)  # type: ignore[arg-type]
                # stdin: caller-supplied fd/file if any, else /dev/null (defence
                # against tty-based escapes — a child with an inherited tty can
                # TIOCSTI-inject or ^Z into the parent's job control). The
                # Landlock-only path honours stdin=; the mount-ns path MUST do
                # the same or it silently drops input (bug previously hit by
                # packages/binary_analysis/debugger.py passing `stdin=open(...)`
                # for gdb's crash-replay input).
                # Map the caller's stdin= into fd 0. Handles the same cases
                # subprocess.Popen does:
                #   - None or subprocess.DEVNULL → /dev/null
                #   - subprocess.PIPE without input → EOF via /dev/null for
                #     synchronous run(). context.py converts non-None input=
                #     into a read-only spool before native dispatch. This gives
                #     read-EOF semantics, not a pipe descriptor for inspection.
                #   - int fd (real)    → dup2 onto 0
                #   - file-like object → dup2 on .fileno() onto 0
                _use_devnull = (
                    _stdin_source is None
                    or _stdin_source == subprocess.DEVNULL
                    or _stdin_source == subprocess.PIPE
                )
                if _use_devnull:
                    _redirect_devnull(0, os.O_RDONLY)
                else:
                    try:
                        stdin_fd = _stdin_source if isinstance(_stdin_source, int) else _stdin_source.fileno()
                        os.dup2(stdin_fd, 0)
                        # Close the original fd so the child doesn't inherit a
                        # duplicate (the caller's file object may not have
                        # O_CLOEXEC, in which case execvpe would leave both
                        # fds pointing at the same file). dup2 clears CLOEXEC
                        # on fd 0, which is what we want — stdin stays open
                        # across exec. A descriptor explicitly in pass_fds
                        # must also survive under its original number.
                        # The surrounding context retires its temporary once.
                        if (stdin_fd != 0 and stdin_fd not in pass_fds
                                and stdin_fd != _owned_stdin):
                            try:
                                os.close(stdin_fd)
                            except OSError:
                                pass
                    except (AttributeError, OSError):
                        _redirect_devnull(0, os.O_RDONLY)
            # New session → no controlling tty. Honoured only when caller
            # explicitly or implicitly opts in — subprocess.run defaults to
            # start_new_session=False (session inherited) and callers relying
            # on a controlling tty (e.g. interactive gdb under /crash-analysis
            # via `sandbox(profile='debug')` + start_new_session=False) need
            # the same behaviour through this path. Previously _spawn
            # unconditionally setsid'd, silently defeating that escape
            # hatch on mount-ns-capable hosts.
            if start_new_session:
                try:
                    os.setsid()
                except OSError:
                    pass

            # Step 3: create namespaces. Leaves us as "nobody" in the
            # new user-ns until the parent runs newuidmap on us.
            # CLONE_NEWCGROUP: without it every process in the
            # sandbox reads its HOST cgroup path from
            # /proc/self/cgroup — the operator's session scope (a
            # host-layout identity string) on systemd hosts, and a
            # surface no file mask can cover (the path is per-reader).
            # A fresh cgroup namespace makes it read "0::/". Purely
            # observational: no cgroup controllers are delegated or
            # modified.
            ns_flags = (CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWIPC
                        | CLONE_NEWCGROUP)
            if block_network and not inherit_netns:
                ns_flags |= CLONE_NEWNET
            if persona is not None:
                # Fresh UTS namespace so sethostname/setdomainname only
                # affect us, not the host. We have CAP_SYS_ADMIN in this
                # UTS-ns post-newuidmap (we own it as ns-uid-0) — the
                # actual sethostname call lives after step 7.
                ns_flags |= CLONE_NEWUTS
            # Scrub credential values from the execve-time environ
            # image BEFORE unshare(USER) — after unshare the child is
            # in a foreign userns, and any host-side reader (or a
            # degraded sandbox with visible host procfs) could observe
            # the unscrubbed image during the window between unshare
            # and the scrub call.  Pre-unshare, same-userns readers
            # are the operator's own trusted processes.  The scrub has
            # no namespace dependency (reads /proc/self/stat + memset
            # on own memory) and no code between here and unshare
            # reads credential values.  Forks below (proxy forwarder,
            # pid-ns init) inherit the already-scrubbed image.
            _scrub_env_image_values(_env_image_scrub_names)

            os.unshare(ns_flags)
            if _caller_ipc_ns is not None:
                # Before the filter that relies on it is installed, and
                # reported as 'C' so the parent fails the launch instead
                # of trying a lane that shares the caller's namespace.
                _status_step = b"C"
                _require_private_ipc_ns(_caller_ipc_ns)
                _status_step = b"U"

            # Step 3.5: bring lo up in the fresh netns. A new netns has
            # loopback DOWN — bind() works but self-connect fails
            # ENETUNREACH, breaking every loopback-IPC tool under
            # block_network. We own the netns (created by our user-ns)
            # so SIOCSIFFLAGS is permitted even pre-uidmap. Best-effort:
            # on failure the netns behaves exactly as before this fix.
            if ns_flags & CLONE_NEWNET:
                try:
                    _loopback_up_fn()
                except OSError as e:
                    warn_post_fork(
                        b"_spawn: netns loopback bringup failed "
                        b"(errno=%d); loopback IPC unavailable in "
                        b"this sandbox\n" % (e.errno or 0)
                    )

            # Step 4.5: declare PR_SET_PTRACER_ANY under Yama scope 1.
            #
            # Two cases need this:
            # - audit mode: the tracer (our sibling) must SEIZE us.
            # - debug profile: tools like frida/gdb use helper
            #   processes that ptrace across the ancestry boundary.
            #   The debug seccomp filter already allows the ptrace
            #   syscall; this makes Yama consistent with that.
            #
            # Must run BEFORE "R" — the parent may fork the tracer
            # right after newuidmap.
            #
            # The child here is uid 65534 ("nobody") after unshare but
            # before newuidmap — PR_SET_PTRACER doesn't require any
            # capability; it just declares permission to be traced.
            if (_audit_engaged or seccomp_profile == "debug") \
                    and _parent_libc is not None:
                # prctl failure isn't fatal — Yama may already be
                # permissive. Tracer's SEIZE is the actual gate.
                # libc was resolved PRE-FORK (_parent_libc):
                # find_library("c") can spawn /sbin/ldconfig, which is
                # the banned post-fork fork-storm pattern. A parent
                # that couldn't load libc at all skips this, matching
                # the old load-failure suppression. Remaining
                # legitimate failures: prctl symbol missing on exotic
                # libcs (AttributeError — ctypes raises it on symbol
                # access), OSError from the call itself.
                with contextlib.suppress(OSError, AttributeError):
                    import ctypes as _c
                    _c_libc = _parent_libc
                    _PR_SET_PTRACER = 0x59616d61
                    # PR_SET_PTRACER_ANY is `(unsigned long)-1` in the
                    # kernel header. ctypes.c_ulong(-1) wraps to the
                    # platform's native max value: 2^64-1 on 64-bit
                    # systems, 2^32-1 on 32-bit. Computing the literal
                    # with `(1 << 64) - 1` would silently truncate
                    # under c_ulong on 32-bit, so use the -1-wrap form
                    # to be platform-portable.
                    _c_libc.prctl(_PR_SET_PTRACER,
                                  _c.c_ulong(-1),
                                  0, 0, 0)

            # Step 5: tell parent we're ready for newuidmap.
            os.write(p_ready_w, b"R")
            os.close(p_ready_w)

            # Step 7: wait for parent 'go' signal — parent has run
            # newuidmap by this point. Select-with-deadline, not a
            # bare blocking read (the same cross-spawn pin class as
            # the parent's t_ready_r/pid_r/status_r waits): p_go_w
            # lives in the parent's fd table until step 8, so a
            # sibling spawn forked in the step-4..8 window holds a
            # transient copy in its never-exec'ing setup child —
            # after an orchestrator hard-kill, this dead run's setup
            # child otherwise stays parked on the pipe until the
            # longest concurrent sibling completes. Deadline is 2x
            # the ready deadline: the parent's step-4..8 window
            # legitimately contains newuidmap plus, under audit, the
            # tracer fork and its own ready wait — the go deadline
            # must not fire while the parent is lawfully inside that
            # budget. The helper uses the module-scope poll API, with no
            # imports or logging in this forked child.
            try:
                _go = b""
                _go_deadline = (time.monotonic()
                                + 2 * _P_READY_DEADLINE_S)
                if _pipe_readable_until(p_go_r, _go_deadline):
                    _go = os.read(p_go_r, 1)
                if _go != b"G":
                    # Parent failed before signalling go (it has already
                    # raised + killed us), or the deadline expired with
                    # the parent gone. Write a status anyway so the pipe
                    # is self-sufficient and never relies on caller ordering.
                    _write_setup_status(status_w, b"U", "no go signal")
                    os._exit(125)
            finally:
                os.close(p_go_r)

            # Verify the exact identity the parent requested in the map.
            if os.getuid() != _mapped_id:
                # newuidmap silently didn't map (parent wrote go but the
                # uid map didn't take). The parent IS waiting to reap and
                # WILL read the status pipe, so this 'U' makes it fail loud
                # rather than EOF-misread the 124 as a genuine result.
                _write_setup_status(status_w, b"U", "newuidmap did not map")
                os._exit(124)

            # rlimits as early as possible so later setup is constrained.
            _set_rlimits(limits, status_fd=status_w)

            # Step 8.5 (fingerprint sanitisation): sethostname /
            # setdomainname inside our fresh UTS namespace. Done before
            # mount-ns so the persona's /etc/hostname (bind-mounted in
            # step 9) and uname()'s nodename agree (gethostname() reads
            # the UTS field, not /etc/hostname — both must be set
            # consistently or a cross-check is a sandbox tell).
            if persona is not None:
                from .fingerprint import set_uts
                try:
                    set_uts(persona.hostname, persona.domainname)
                except OSError as e:
                    # Degrade silently — caller (context.py) already
                    # gated on platform support; an unexpected runtime
                    # failure here shouldn't take down the whole
                    # sandbox, just leak hostname/domainname.
                    warn_post_fork(
                        b"sandbox: fingerprint set_uts failed (errno=%d)"
                        b"; hostname/domainname remain host-real\n"
                        % (e.errno or 0)
                    )

            # Step 8.7: proxy netns bridge. When the child is in an
            # empty netns with an egress proxy, fork a TCP-to-Unix
            # relay so the target can reach the proxy at
            # 127.0.0.1:<port> via HTTPS_PROXY. Ordering is
            # load-bearing twice over: BEFORE Landlock/seccomp so the
            # forwarder runs unrestricted (it needs AF_UNIX socket()
            # which seccomp blocks for the target), and BEFORE
            # setup_mount_ns so the forwarder keeps the HOST mount
            # view — after pivot_root the per-sandbox tmpfs replaces
            # /tmp and can shadow the unix socket path (observed with
            # output=/tmp), leaving the relay unable to reach the
            # proxy. The loopback bringup already happened at Step 3.5
            # for every fresh netns; the call here is a harmless
            # idempotent belt-and-braces retained for the proxy
            # error-handling contract (bridge is skipped, loudly, if
            # loopback cannot come up).
            _forwarder_pid = 0
            _forwarder_death_w = -1
            if _proxy_forwarder_fn is not None:
                try:
                    _loopback_up_fn()
                except OSError as e:
                    warn_post_fork(
                        b"_spawn: loopback bringup failed (errno=%d)"
                        b"; proxy bridge will not work\n"
                        % (e.errno or 0)
                    )
                else:
                    _fwd_death_r, _fwd_death_w = os.pipe()
                    _forwarder_death_w = _fwd_death_w
                    _forwarder_pid = os.fork()
                    if _forwarder_pid == 0:
                        if _native_retirement_child_sock is not None:
                            _native_retirement_child_sock.close()
                        os.close(_fwd_death_w)
                        if _relay_proof_child_sock is not None:
                            # Before any data of the target arrives here.
                            with contextlib.suppress(BaseException):
                                _helper_proof.prove(_relay_proof_child_sock, _relay_proof)
                        # Bind-source pins belong to the mount-setup
                        # path (step 9), not the relay — drop this
                        # process's copies so it doesn't hold the
                        # pinned inodes alive for the whole run.
                        if _bind_src_fds:
                            for _pin_fd in _bind_src_fds.values():
                                if _pin_fd in _persona_pin_fds:
                                    os.close(_pin_fd)
                                else:
                                    with contextlib.suppress(OSError):
                                        os.close(_pin_fd)
                        os.close(status_w)
                        # The relay owns only its death-pipe read end;
                        # sockets are opened by the forwarder itself.
                        _close_fds_except((_fwd_death_r,))
                        # p_ready_w was closed at step 5 — do NOT close
                        # here; the fd number may have been reused by
                        # the death pipe allocated above.
                        #
                        # Keep this relay in the pre-pivot mount namespace.
                        # The setup parent detaches synchronously below before
                        # it can change that tree; child scheduling is irrelevant.
                        # Broad by design: forked forwarder child must
                        # reach os._exit(0) on ANY failure — letting an
                        # exception propagate would run the parent's
                        # stack in the child.
                        with contextlib.suppress(BaseException):
                            _proxy_forwarder_fn(
                                _bridge_pairs,
                                _fwd_death_r,
                            )
                        os._exit(0)
                    os.close(_fwd_death_r)
                    # Fork does not order the relay's Python execution before
                    # our pivot. Detach THIS setup path synchronously instead:
                    # the relay keeps the original host view even if it runs
                    # only after setup_mount_ns has completed here. Failure
                    # must take the existing typed setup-error path, not pivot
                    # in the namespace still shared with the relay.
                    if (target or output or rootfs) and not skip_mount_ns:
                        os.unshare(CLONE_NEWNS)
            # Only the relay may speak on its proof channel, never the target.
            if _relay_proof_child_sock is not None:
                _relay_proof_child_sock.close()
                _relay_proof_child_sock = None

            # Step 9: mount-ns pivot_root if target/output supplied.
            # readable_paths from the caller also get bind-mounted at
            # their original paths so they exist inside the pivoted
            # root — otherwise Landlock's allowlist would cover a path
            # the child can't reach (ENOENT before EACCES).
            if (target or output or rootfs) and not skip_mount_ns:
                _status_step = b"M"
                _key_view: dict[str, Any] = (
                    {"protected_key_view": True, "key_exclusions": _key_launch_exclusions}
                    if _key_launch_exclusions else {})
                try:
                    setup_mount_ns(target, output,
                                   extra_ro_paths=readable_paths,
                                   extra_rw_paths=_carry_rw_paths or None,
                                   root_path=_root_dir,
                                   persona=persona,
                                   etc_overlay=etc_overlay,
                                   stage_files=stage_files,
                                   stage_dirs=stage_dirs,
                                   rw_submounts_ok=_rw_submounts_ok,
                                   rootfs=rootfs,
                                   require_target_ro=_require_target_ro,
                                   src_fds=_bind_src_fds,
                                   persona_source_stamps=_persona_source_stamps,
                                   protected_read_paths=_protected_reads,
                                   hidden_config=_hidden_config,
                                   fresh_netns=bool(
                                       ns_flags & CLONE_NEWNET),
                                   **_key_view)
                    if _job_control_sealer is not None:
                        _status_step = b'C'
                        _job_control_sealer()
                        _status_step = b'M'
                except OSError as _mnt_exc:
                    # ESTALE out of a pinned bind = the source stopped
                    # resolving to its validation-time inode — a
                    # tamper signal, not an environmental failure.
                    # Categorise as 'P' so the parent FAILS LOUD: the
                    # 'M' degrade path would re-run the command via
                    # the Landlock-only subprocess tier, where the
                    # planted symlink resolves on the HOST filesystem
                    # and the steering this pin exists to refuse
                    # succeeds at the fallback tier instead.
                    # The tamper check outranks the fail-closed
                    # category below: an ExtraRoBindError wraps the
                    # underlying errno, so a pinned readable-path
                    # bind that hit ESTALE is still reported as 'P'
                    # (previously the extra_ro fail-closed exit
                    # shadowed the pin signal entirely).
                    if (_bind_src_fds
                            and _mnt_exc.errno == _PIN_TAMPER_ERRNO):
                        _status_step = b"P"
                    elif isinstance(_mnt_exc, (_ExtraRoBindError, _HiddenConfigError)):
                        # Caller-named readable path failed its ro
                        # bind — fail-closed by contract ('C': the
                        # parent refuses loudly; the 'M' degrade path
                        # would silently drop a protection the caller
                        # explicitly asked for).
                        _status_step = b"C"
                    raise
                # The validation-time source pins have served their
                # one purpose (every bind above verified its source
                # inode against them). Close the child's copies now;
                # O_CLOEXEC would reap them at exec anyway, but the
                # pid-ns grandchild fork and the fd sweep before exec
                # shouldn't have to carry them.
                if _bind_src_fds:
                    for _pin_fd in _bind_src_fds.values():
                        if _pin_fd in _persona_pin_fds:
                            os.close(_pin_fd)
                        else:
                            with contextlib.suppress(OSError):
                                os.close(_pin_fd)

            elif _hidden_config is not None:
                _status_step = b"C"
                cover_config(
                    _hidden_config.cover, _hidden_config.cover_identity)
                for _name in _hidden_config.other_names:
                    cover_config(_name, None)

            # Step 9.5 (fingerprint sanitisation): pin sched_setaffinity
            # to a mask of size persona.cpu_count. The persona's
            # /proc/cpuinfo and /sys/devices/system/cpu/online already
            # claim cpu_count processors; pinning the affinity mask to
            # match means sched_getaffinity / os.cpu_count() /
            # nproc / Go GOMAXPROCS / Rust num_cpus all agree with the
            # cpuinfo view — no cross-check tell.
            #
            # Done AFTER mount_ns (no ordering dependency, but keeps the
            # fingerprint-related calls grouped) and BEFORE Landlock
            # (sched_setaffinity is allowed under seccomp/Landlock but
            # grouping makes the audit trail clearer).
            if persona is not None:
                from .fingerprint import set_cpu_affinity
                try:
                    set_cpu_affinity(persona.cpu_count)
                except (OSError, ValueError) as e:
                    warn_post_fork(
                        b"sandbox: fingerprint set_cpu_affinity failed "
                        b"(errno=%d); affinity unchanged\n"
                        % (getattr(e, "errno", 0) or 0)
                    )

            # cwd — only now, after pivot_root. Match subprocess.run
            # semantics: if the caller specified a cwd that doesn't
            # exist (or isn't executable), surface the error rather
            # than silently running from /. A silent fallback masks
            # genuine caller bugs (wrong repo_path, deleted target).
            # Status byte FIRST ('C', fail-closed child abort): a bare
            # os._exit here reads as EOF-no-byte to the parent, i.e.
            # "the target execed" — the aborted setup came back as a
            # genuine CompletedProcess whose rc=127 collided with the
            # shell command-not-found convention and fed downstream
            # returncode oracles a fabricated target result. The
            # stderr write stays as the human-readable diagnostic.
            if cwd is not None:
                if TYPE_CHECKING:
                    assert _exec_cwd is not None
                try:
                    os.chdir(_exec_cwd)
                except OSError as e:
                    _write_setup_status(
                        status_w, b"C",
                        f"cwd {cwd!r} unusable inside sandbox "
                        f"({e.__class__.__name__}: {e})")
                    try:
                        os.write(2,
                            f"sandbox: cwd={cwd!r} unusable inside "
                            f"sandbox ({e.__class__.__name__}: {e}); "
                            f"aborting.\n".encode())
                    except OSError:
                        pass
                    os._exit(127)

            # Steps 12 (Landlock) and 13 (seccomp) run in the
            # GRANDCHILD — after the pid-ns unshare and the fresh
            # /proc mount. A landlocked process is denied EVERY
            # mount(2) topology change regardless of its ruleset
            # (Landlock's sb_mount hook), so installing the layers
            # here made the grandchild's fresh-proc remount fail
            # EPERM on every Landlock-capable host, silently leaving
            # the HOST-pid procfs bind visible to the target. The
            # setup child (the death-pipe watcher — trusted code
            # that execs nothing and processes no target bytes)
            # intentionally stays unrestricted; the process that
            # execs the target carries both layers exactly as
            # before.
            # Step 10 (below): pid-ns unshare.
            _status_step = b"U"

            # Step 10: pid-ns via a second fork. NEWPID only takes
            # effect on a subsequent fork. This fork runs INSIDE the
            # already-forked child (single-threaded by then — no other
            # threads survived the parent fork) so the multi-threaded
            # warning shouldn't fire here, but suppress defensively
            # to match every other production fork() site.
            #
            # skip_pid_ns=True keeps the child in the parent's pid-ns
            # (still forks once for the exec-in-child pattern, but no
            # CLONE_NEWPID). This is the escape hatch for tools that
            # break inside a fresh pid-ns — chiefly gdb, whose host-
            # info probe reads /proc/1/* and gets EPERM when PID 1
            # resolves to systemd (in init_user_ns, where our user-ns
            # CAP_SYS_PTRACE doesn't apply). Found via bpftrace 2026-06-14:
            # __ptrace_may_access fires with target_pid=1 target_comm=systemd
            # then returns -EPERM, breaking gdb's bp insertion.
            # Raw-wait-status side channel from the in-ns init waiter
            # (see _pid1_split_for_waiter): created before the pid-ns
            # fork so the waiter inherits the write end.
            _tgt_wstat_r = _tgt_wstat_w = -1
            if not skip_pid_ns:
                _tgt_wstat_r, _tgt_wstat_w = os.pipe()
            if not skip_pid_ns:
                os.unshare(CLONE_NEWPID)
            if (_hidden_config is not None or mounts_were_hidden()) and (
                    _parent_prctl is None or _parent_prctl(4, 0, 0, 0, 0) != 0):
                # The target may trace, but not this process: it can unmount.
                _status_step = b"C"
                raise OSError(errno.EPERM, "the setup process cannot be protected")
            grand = os.fork()
            if grand == 0:
                # Grandchild runs as PID 1 in the new pid-ns.
                #
                # Tie our lifetime to the setup child (the sole
                # death-pipe watcher): a subprocess timeout SIGKILLs
                # that watcher FIRST, and pre-fix nothing then killed
                # this pid-ns init — the target tree survived the
                # timeout, still sandbox-confined but executing and
                # mutating output after the run "ended". PDEATHSIG
                # fires when our parent dies; as ns-init we cascade
                # SIGKILL through the whole namespace (kernel-
                # delivered SIGKILL from the ancestor ns reaches an
                # ns-init). Persists across the target execvpe
                # (no privilege change). The set-after-parent-died
                # race is microseconds wide and covered by the
                # parent-side backstop sweeps.
                # libc was resolved PRE-FORK (_parent_libc):
                # find_library("c") can spawn /sbin/ldconfig, the
                # banned post-fork fork-storm pattern. None (parent
                # could not load libc) takes the same warn path the
                # old in-child load failure did.
                _libc = _parent_libc
                _native_init_death_ready = False
                try:
                    if _libc is None:
                        msg = "libc unavailable (pre-fork resolution)"
                        raise OSError(msg)
                    _native_init_death_ready = (
                        _libc.prctl(1, int(signal.SIGKILL), 0, 0, 0) == 0)
                except Exception:  # noqa: BLE001
                    warn_post_fork(
                        b"_spawn: grandchild PR_SET_PDEATHSIG failed; "
                        b"a timeout that kills the setup child may "
                        b"leave the target running\n"
                    )
                    _libc = None
                if _native_retirement_child_sock is not None:
                    # Original guards still decide whether execution proceeds.
                    # Only a complete R/C exchange can support terminal facts.
                    _retirement_sock, _native_retirement_child_sock = (
                        _native_retirement_child_sock, None)
                    _send_native_init_retirement_fd(
                        _retirement_sock, _native_retirement_terminal_type,
                        death_ready=_native_init_death_ready)
                # Step 11: fresh /proc.
                # /proc was bind-mounted from HOST in setup_mount_ns
                # (step 6) before the pid-ns existed, so it exposes
                # host pids. Inside the new pid-ns the grandchild has
                # ns-local PIDs (1, 2, ...), and any tool that does
                # path lookups on /proc/<pid> (gdb's ptrace+POKE plumbing,
                # for instance) gets ENOENT — the host procfs doesn't
                # know about the ns-local pid. Remount a FRESH proc fs
                # in our newly-entered pid-ns so /proc/<ns-pid> resolves.
                #
                # This mount MUST precede the Landlock install below —
                # a landlocked process is denied every mount(2). And it
                # is a CREDENTIAL boundary, not just tooling polish:
                # with the host-pid procfs bind retained, the target
                # can read /proc/<pid>/environ of the sandbox's own
                # in-userns spawn-chain intermediary (an un-exec'd fork
                # of the invoking process whose environ image is the
                # parent's FULL pre-strip environment — session
                # credential included). Dumpable same-cred host
                # processes are exposed the same way: the kernel's
                # PTRACE_MODE_READ check passes for any same-uid
                # reader of such a target at every Yama scope — Yama
                # hooks only ATTACH-class access (/proc/<pid>/mem,
                # PTRACE_ATTACH/SEIZE), never environ reads (verified
                # on a live scope-1 kernel: same-uid non-descendant
                # environ read succeeds while /proc/<pid>/mem on the
                # same pid is denied). A denial here is never host
                # Yama hardening — the sandbox's own Landlock ptrace
                # scoping denies out-of-domain targets, and a
                # non-dumpable target denies to everyone — so this
                # mount, not the host, is the credential boundary.
                #
                # skip_pid_ns runs (gdb) keep the host procfs bind on
                # purpose: gdb's host-info probe needs the host pid
                # view, mounting the HOST pid-ns's proc from inside the
                # user-ns is EPERM anyway, and that lane is operator-
                # driven instrumentation, not untrusted-target exec.
                # Persona overlays on /proc (cpuinfo, version, stat,
                # ...) were bind-mounted onto the OLD proc bind in
                # setup_mount_ns; a fresh proc instance mounted on top
                # would shadow them. Pin each overlaid file through
                # the CURRENT view first (O_PATH — the fd survives
                # the mount), then re-bind through /proc/self/fd/<fd>
                # onto the fresh instance after the mount.
                _persona_proc_pins: list = []
                if persona is not None and not skip_pid_ns:
                    for _pt in persona.files:
                        if not _pt.startswith("/proc/"):
                            continue
                        try:
                            _persona_proc_fd = os.open(_pt, os.O_PATH | os.O_CLOEXEC)
                            _persona_proc_pins.append((_pt, _persona_proc_fd))
                            if _persona_source_stamps is not None:
                                from .fingerprint import _source_stamp
                                if (_source_stamp(os.fstat(_persona_proc_fd))
                                        != _persona_source_stamps.get(_pt)):
                                    _write_setup_status(
                                        status_w, b"P", "protected persona re-overlay identity changed")
                                    os._exit(126)
                        except OSError:
                            if _persona_source_stamps is not None:
                                _write_setup_status(
                                    status_w, b"P", "protected persona re-overlay pin is unavailable")
                                os._exit(126)
                            if not persona.strict:
                                warn_post_fork(
                                    b"sandbox: persona re-overlay pin "
                                    b"failed; a /proc identity file "
                                    b"reads host-real\n")
                            if persona.strict:
                                _write_setup_status(
                                    status_w, b"M",
                                    f"persona re-overlay pin failed "
                                    f"for {_pt}")
                                os._exit(126)
                _proc_rc = -1
                if not skip_pid_ns:
                    try:
                        if _libc is not None:
                            _proc_rc = int(_libc.mount(
                                b"proc", b"/proc", b"proc",
                                # nosuid | nodev | noexec
                                (2 | 4 | 8) if _minimal_procfs else 0,
                                b"hidepid=2,subset=pid" if _minimal_procfs else None))
                    except Exception:  # noqa: BLE001
                        _proc_rc = -1
                    if seccomp_profile == "chromium":
                        if _proc_rc != 0 or _libc is None:
                            _write_setup_status(status_w, b"F", "Chromium requires fresh private procfs")
                            os._exit(126)
                        # Never expose writable kernel controls with the per-PID
                        # map allowance. These are mounts in this private mount
                        # namespace, established before Landlock/exec.
                        for _proc_name in os.listdir('/proc'):
                            if _proc_name.isdecimal() or _proc_name in ('self', 'thread-self'):
                                continue
                            _control = os.fsencode('/proc/' + _proc_name)
                            # proc/net and proc/mounts are aliases into per-PID
                            # directories, not standalone kernel-control nodes.
                            if os.path.islink(_control) or not os.path.exists(_control):
                                continue
                            if (_libc.mount(_control, _control, None, 4096, None) != 0
                                    or _libc.mount(None, _control, None, 4096 | 32 | 1 | 2 | 4 | 8, None) != 0):
                                _write_setup_status(status_w, b"M", "Chromium proc control read-only mount failed")
                                os._exit(126)
                    if _proc_rc == 0 and _persona_proc_pins:
                        _MS_BIND_G = 4096
                        for _pt, _pfd in _persona_proc_pins:
                            _rb = -1
                            try:
                                _rb = int(_libc.mount(  # type: ignore[union-attr]
                                    f"/proc/self/fd/{_pfd}".encode(),
                                    _pt.encode(), None, _MS_BIND_G,
                                    None))
                            except Exception:  # noqa: BLE001
                                _rb = -1
                            if _rb != 0:
                                if persona.strict:  # type: ignore[union-attr]
                                    _write_setup_status(
                                        status_w, b"M",
                                        f"persona re-overlay bind "
                                        f"failed for {_pt}")
                                    os._exit(126)
                                warn_post_fork(
                                    b"_spawn: persona re-overlay bind "
                                    b"failed; a /proc identity file "
                                    b"reads host-real\n")
                            if _persona_source_stamps is not None and _rb == 0:
                                if not os.statvfs(_pt).f_flag & os.ST_RDONLY:
                                    _write_setup_status(
                                        status_w, b"M", "protected persona re-overlay is not read-only")
                                    os._exit(126)
                            try:
                                os.close(_pfd)
                            except OSError:
                                if _persona_source_stamps is not None:
                                    _write_setup_status(
                                        status_w, b"M", "protected persona re-overlay retirement failed")
                                    os._exit(126)
                        _persona_proc_pins = []
                if _persona_proc_pins:
                    # Fresh mount not taken (failure path) — the old
                    # proc bind with the original overlays is still
                    # the visible instance; just drop the pins.
                    for _pt, _pfd in _persona_proc_pins:
                        try:
                            os.close(_pfd)
                        except OSError:
                            pass
                    _persona_proc_pins = []
                if not skip_pid_ns and _proc_rc != 0:
                    if require_fresh_procfs:
                        # Untrusted-target contract: host-procfs
                        # visibility is not an acceptable degrade
                        # (see the environ note above). Fail loud;
                        # the parent maps 'F' to SandboxSetupError
                        # naming the operator override.
                        _write_setup_status(
                            status_w, b"F",
                            "fresh procfs mount failed; refusing "
                            "host-procfs visibility for an "
                            "untrusted target")
                        os._exit(126)
                    # Accepted-degrade lane (no fresh-procfs contract):
                    # when the parent-side probe already established
                    # that this host class refuses the remount (logged
                    # once at WARNING, stamped
                    # pidns_proc_mount_unavailable in sandbox_info),
                    # the per-spawn stderr repeat is suppressed — but
                    # ONLY for that exact probed condition; a
                    # divergent failure (probe said the remount works,
                    # or libc itself failed to load) still warns on
                    # every spawn (see _should_warn_proc_mount_failure).
                    if _should_warn_proc_mount_failure(
                            _proc_rc, _libc is not None,
                            _proc_mount_expected_unavailable):
                        warn_post_fork(
                            b"_spawn: grandchild fresh proc mount "
                            b"failed; /proc/<ns-pid>/* will ENOENT "
                            b"for gdb/ptrace and the HOST-pid procfs "
                            b"bind stays visible in the sandbox\n"
                        )
                # Step 12: Landlock. AFTER the fresh-proc mount (see
                # above) and BEFORE seccomp so seccomp inherits
                # PR_SET_NO_NEW_PRIVS. A failure raises into the
                # child's catch-all, which reports the step byte and
                # exits 126 — same fail-loud contract as when these
                # ran pre-fork in the setup child.
                if landlock_fn:
                    _status_step = b"L"
                    landlock_fn()
                if _hidden_config is not None or mounts_were_hidden():
                    _status_step = b"C"
                    drop_mount_capabilities(_parent_prctl)
                # Step 13: seccomp (ships the unix-scope notify fd to
                # the parent from inside the filter-install closure —
                # the socketpair fd is inherited across this fork and
                # closed by the pre-exec fd sweep below).
                if seccomp_fn:
                    _status_step = b"S"
                    seccomp_fn()
                _status_step = b"X"
                # The init waiter retains a fork of Python's memory and
                # holds the raw-wait-status + attestation write ends for
                # the target's whole life. The /proc/<pid>/fd re-open
                # route is gated by PTRACE_MODE_READ — dumpability, not
                # the Yama attach scope — so clear dumpability on EVERY
                # profile, before the split so there is no target-vs-
                # init startup race; the exec-path child's execve
                # restores its own dumpable posture. The chromium
                # profile keeps its original fail-closed contract; the
                # other profiles warn and continue, because the framed
                # wstat channel and the refusal-biased attestation stay
                # non-forgeable even with /proc/1/fd reachable.
                if _libc is None or _libc.prctl(4, 0, 0, 0, 0) != 0:
                    if (seccomp_profile == "chromium" or _key_launch_exclusions
                            or _hidden_config is not None):
                        _write_setup_status(status_w, b"X", "Required init dumpability protection failed")
                        os._exit(126)
                    warn_post_fork(
                        b"_spawn: init dumpability clear failed; "
                        b"/proc/1/fd stays same-uid reachable (the "
                        b"wstat/attest side channels remain "
                        b"injection-refusing by framing)\n")
                if not skip_pid_ns:
                    # Split so the target is PID 2 of the pid-ns, not
                    # PID 1: a PID-1 target has kill(2)-delivered
                    # signals silently filtered by the kernel —
                    # abort() falls through raise(SIGABRT) to glibc's
                    # ABORT_INSTRUCTION and reads as SIGSEGV,
                    # raise(SIGFPE)/self-kill harnesses vanish
                    # entirely — corrupting crash observability for
                    # every oracle downstream. Originally rootfs-only
                    # (the deleted pid1 shim carried this duty on the
                    # unshare-CLI lane; the mount lane silently had
                    # the distortion); now every pid-ns spawn splits,
                    # so signal identity is preserved on all shapes.
                    # Returns in the exec-path child; PID 1 stays
                    # behind as the in-process init mirroring exit
                    # statuses (128+sig, the convention
                    # observe._interpret_result decodes; the raw
                    # kernel wait status also travels the trusted
                    # side channel so signal evidence keeps its
                    # mechanical waitstatus grade) and forwarding
                    # SIGTERM/SIGINT/SIGHUP/SIGQUIT.
                    if _tgt_wstat_r >= 0:
                        with contextlib.suppress(OSError):
                            os.close(_tgt_wstat_r)
                    _pid1_split_for_waiter(
                        _tgt_wstat_w if _tgt_wstat_w >= 0 else None,
                        attest_w=att_w)
                if _key_exec_capability_drop is not None:
                    _status_step = b"L"
                    _key_exec_capability_drop()
                if _exec_payload is not None:
                    exec_env = _exec_payload[1]
                elif env is not None:
                    exec_env = env
                    # Defense-in-depth: context.py:run() already strips
                    # DANGEROUS_ENV_VARS from the caller env when
                    # strict_env=True, so this re-strip is a no-op on
                    # the standard call path. The kwarg lives here for
                    # parity with _macos_spawn.run_sandboxed and to
                    # protect direct callers of this function that
                    # bypass the run() wrapper (tests, future helpers).
                    if strict_env:
                        # is_dangerous_env_name = DANGEROUS_ENV_VARS
                        # plus the credential-env name patterns.
                        from core.config import RaptorConfig
                        _safe_git = RaptorConfig.GIT_ENV_VARS
                        exec_env = {
                            k: v for k, v in exec_env.items()
                            if (not RaptorConfig.is_dangerous_env_name(k)
                                or _safe_git.get(k) == v
                                or _bridge_proxy_env.get(k) == v)
                        }
                else:
                    # env=None → scrubbed allowlist env, NOT the full
                    # host environment. The public context.run() path
                    # always supplies an env; this default only serves
                    # direct callers of run_sandboxed, and a sandboxed
                    # child must not inherit ambient secrets because a
                    # caller skipped the wrapper. Allowlist filtering
                    # subsumes the DANGEROUS_ENV_VARS strip.
                    from core.config import RaptorConfig
                    exec_env = RaptorConfig.get_safe_env()
                # bounded fork count via RLIMIT_NPROC (prlimit).
                if nproc_limit and nproc_limit > 0:
                    try:
                        resource.setrlimit(resource.RLIMIT_NPROC,
                                           (nproc_limit, nproc_limit))
                    except (ValueError, OSError):
                        warn_post_fork(b"sandbox: _spawn grandchild RLIMIT_NPROC setrlimit failed -- fork-bomb bound not applied\n")
                if _key_launch_exclusions or _original_owner_fd_check is not None:
                    _status_step = b"P"
                    _prepare_exec_fds(
                        pass_fds, status_w, _key_launch_exclusions,
                        original_owner_check=_original_owner_fd_check)
                else:
                    _prepare_exec_fds(pass_fds, status_w)
                # POSITIVE exec confirmation, the last write before
                # execvpe: status_w is CLOEXEC, so a successful exec
                # leaves exactly 'G' + EOF on the pipe. Without it,
                # bare EOF meant "execed" — an involuntary child death
                # anywhere in setup (SIGKILL mid-rlimits, OOM kill)
                # produced EOF too, and the parent returned the dead
                # setup child's wait status as a genuine-looking
                # target result. The parent now refuses typed on
                # EOF-without-confirmation ('!').
                if restore_signals:
                    restore_exec_signals()
                _write_setup_status(status_w, b"G")
                _in_sandboxed_child()
                try:
                    # nosemgrep: python.lang.security.audit.dangerous-os-exec-tainted-env-args.dangerous-os-exec-tainted-env-args
                    os.execvpe(_exec_cmd[0], list(_exec_cmd), exec_env)
                except FileNotFoundError:
                    # Target (or a dep) not reachable in the sandboxed view
                    # — typically a mount-ns bind set too narrow. Signal
                    # 'X' so the parent retries Landlock-only (real result
                    # if it was a bind gap; same 127 if genuinely missing).
                    _write_setup_status(status_w, b"X", "exec: file not found")
                    os._exit(127)
                except PermissionError:
                    _write_setup_status(status_w, b"X", "exec: permission denied")
                    os._exit(126)
                except OSError as e:
                    # Every other execve errno (ETXTBSY: a writer fd was
                    # still open on the binary; ENOEXEC: not a loadable
                    # image; ELOOP; E2BIG; ...). Same 'X' category — the
                    # sandbox engaged, the target never ran — but name
                    # the errno so consumers can tell a per-invocation
                    # transient (ETXTBSY) from a wrong-binary shape.
                    # Pre-fix this fell through to the generic
                    # BaseException handler below, which stamped the
                    # last traceback line: same category, worse name.
                    _ename = errno.errorcode.get(
                        e.errno or 0, f"errno {e.errno}")
                    _write_setup_status(
                        status_w, b"X", f"exec: [{_ename}] {e.strerror}")
                    os._exit(126)
                os._exit(125)  # unreachable
            else:
                if _native_retirement_child_sock is not None:
                    _native_retirement_child_sock.close()
                    _native_retirement_child_sock = None
                # Drop our copy of the waiter's wait-status write end
                # NOW: the post-reap read below must see EOF once the
                # waiter (sole remaining writer) exits, and a held
                # write end here would deadlock it.
                if _tgt_wstat_w >= 0:
                    with contextlib.suppress(OSError):
                        os.close(_tgt_wstat_w)
                # Attestation write end belongs to the in-ns init
                # alone; a copy held here would be one more process
                # the parent's non-blocking drain doesn't wait on
                # anyway, but drop it for least privilege.
                if att_w is not None:
                    with contextlib.suppress(OSError):
                        os.close(att_w)
                # Report the exec'ing grandchild's pid to the parent.
                # One short ASCII write is atomic (well under PIPE_BUF);
                # best-effort — if the parent went away the observation
                # is simply lost and the run proceeds normally.
                if pid_w is not None:
                    with contextlib.suppress(OSError):
                        os.write(pid_w, str(grand).encode("ascii"))
                    with contextlib.suppress(OSError):
                        os.close(pid_w)
                # This watcher neither executes the target nor owns its
                # caller capabilities. Keep only teardown/status controls.
                _close_fds_except(fd for fd in (
                    death_r, _tgt_wstat_r, _forwarder_death_w,
                ) if fd >= 0)
                # Intermediate (pid 1's parent-in-parent-ns). Wait
                # for grandchild and mirror its exit status so the
                # top-level parent sees the same returncode shape
                # subprocess.run would produce:
                #   - normal exit → os._exit with the same code
                #   - signalled  → re-raise the same signal so the
                #     parent's waitpid reports WIFSIGNALED, which
                #     core.sandbox.observe._interpret_result decodes
                #     (rc < 0 → crash detection). A plain `os._exit(
                #     128 + sig)` would look like a normal non-zero
                #     exit to the parent and silently defeat the
                #     crash/sanitizer diagnostics.
                #
                # Death-pipe watch: if the orchestrator (parent) is
                # hard-killed (SIGKILL/OOM/crash), death_w closes →
                # select sees death_r readable (EOF) → we SIGKILL the
                # grandchild so the pid-ns doesn't orphan to init.
                _death_poll = _select_mod.poll()
                _death_poll.register(death_r, _select_mod.POLLIN)
                while True:
                    try:
                        pid_, status = os.waitpid(grand, os.WNOHANG)
                    except ChildProcessError:
                        status = 9
                        break
                    if pid_ != 0:
                        break
                    try:
                        ready = _death_poll.poll(50)
                    except (OSError, ValueError):
                        time.sleep(0.05)
                        continue
                    if ready:
                        try:
                            os.kill(grand, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        try:
                            os.waitpid(grand, 0)
                        except ChildProcessError:
                            pass
                        if _forwarder_pid > 0:
                            try:
                                os.kill(_forwarder_pid, signal.SIGKILL)
                                os.waitpid(_forwarder_pid, 0)
                            except (ProcessLookupError,
                                    ChildProcessError, OSError):
                                pass
                        os._exit(137)
                try:
                    os.close(death_r)
                except OSError:
                    pass
                # Clean up the proxy bridge forwarder before
                # mirroring exit status.
                if _forwarder_pid > 0:
                    try:
                        os.kill(_forwarder_pid, 9)  # SIGKILL
                        os.waitpid(_forwarder_pid, 0)
                    except (ProcessLookupError, ChildProcessError,
                            OSError):
                        pass
                if _forwarder_death_w >= 0:
                    try:
                        os.close(_forwarder_death_w)
                    except OSError:
                        pass
                # Raw target wait status from the trusted in-ns init
                # waiter (see _pid1_split_for_waiter): the waiter can
                # only mirror a signalled target as exit 128+sig — an
                # exit-code shape the target itself can forge — so it
                # reports the kernel's waitpid status out-of-band and
                # THIS process (outside the pid-ns, not its init)
                # re-raises the signal, restoring the parent's
                # WIFSIGNALED view (rc < 0, mechanical evidence
                # grade). The waiter exited, so the read is a bounded
                # bytes-then-EOF drain. The stream must decode as
                # exactly one canonical frame: injected bytes (the
                # write end is same-uid reachable via /proc/1/fd when
                # the dumpability clear could not engage) or absence
                # fall back to mirroring the waiter's own 128+sig
                # status below — loudly when bytes were present,
                # because a malformed stream on this channel means
                # either tampering or a waiter defect, never a benign
                # shape.
                _tgt_status: int | None = None
                if _tgt_wstat_r >= 0:
                    _tgt_status, _wstat_saw_bytes = _read_wstat_frame(
                        _tgt_wstat_r)
                    if _wstat_saw_bytes and _tgt_status is None:
                        warn_post_fork(
                            b"_spawn: raw wait-status channel carried "
                            b"a malformed stream (possible same-uid "
                            b"injection via /proc/1/fd); signal "
                            b"evidence degrades to the forgeable "
                            b"128+sig exit mirror\n")
                if (_tgt_status is not None
                        and os.WIFSIGNALED(_tgt_status)
                        and os.WIFEXITED(status)):
                    sig = os.WTERMSIG(_tgt_status)
                    _mirror_signal_exit(sig, _parent_prctl)
                if os.WIFEXITED(status):
                    os._exit(os.WEXITSTATUS(status))
                if os.WIFSIGNALED(status):
                    sig = os.WTERMSIG(status)
                    _mirror_signal_exit(sig, _parent_prctl)
                os._exit(255)
        except BaseException:  # noqa: BLE001
            # Setup failed before exec. Signal WHICH step (status_w) so the
            # parent can degrade (mount) or fail loud (Landlock/seccomp/
            # unshare) deterministically — unspoofably, regardless of exit
            # code or stderr. Then the last-chance stderr diagnostic.
            # Setup-failure exception text embeds target-influenced
            # strings (bind paths under the scanned tree, mount
            # arguments) and this write lands on the operator's
            # inherited stderr — escape control bytes, keeping the
            # traceback's line structure. Best-effort: if the
            # sanitiser import itself fails at this point, keep the
            # step signal and skip the stderr diagnostic rather than
            # relay raw bytes.
            try:
                from core.security.log_sanitisation import (
                    escape_nonprintable as _enp,
                )
                _tb = _enp(traceback.format_exc(),
                           preserve_newlines=True).strip()
            except BaseException:  # noqa: BLE001 — last-chance path
                _tb = ""
            _write_setup_status(
                status_w, _status_step,
                _tb.splitlines()[-1] if _tb else "",
            )
            # os.write to a possibly-closed/broken stderr → OSError.
            if _tb:
                with contextlib.suppress(OSError):
                    os.write(2, f"sandbox child failure:\n{_tb}\n".encode())
            os._exit(126)

    # ================ PARENT ================
    # Unix-scope supervisor: the parent owns the parent end of the
    # socketpair; the child ships the seccomp notify fd over it once
    # the filter is loaded. Receive + supervise on a daemon thread so
    # the handshake below is never blocked; the thread exits on EOF
    # (child died before the export) or when the run's finally closes
    # the supervisor.
    _unix_scope_supervisor: list = (
        _NativeUnixScopeRegistry() if _native_retirement_owner is not None else [])
    tracer_pid: int | None = None

    def retire_scope_endpoints():
        if isinstance(_unix_scope_supervisor, _NativeUnixScopeRegistry):
            try:
                return _unix_scope_supervisor.retire(
                    _unix_scope_parent_sock, _unix_scope_child_sock,
                    _native_retirement_terminal_type)
            except BaseException as error:
                _native_retirement_faults.append(error)
                raise
        return _retire_parent_scope_endpoints(
            _unix_scope_supervisor, _unix_scope_parent_sock, _unix_scope_child_sock, _close_scope_socket)

    try:
        # The setup child cannot fork a payload until the parent go signal.
        # Cgroup admission here is mandatory and deliberately not routed
        # through the advisory PID callback (whose errors are swallowed).
        if job_controller is not None:
            job_controller.attach(child_pid)
        if _unix_scope_parent_sock is not None:
            assert _unix_scope_child_sock is not None
            _unix_scope_child_sock.close()

            def _unix_scope_receiver() -> None:
                # array/socket are module-level imports — a lazy import in
                # this daemon thread is the same hazard class as the spawn
                # child's former post-fork imports: it races the import
                # machinery against concurrent forks and fails outright in
                # import-starved processes, killing the supervisor before
                # it ever receives the notify fd (the child's NOTIFY filter
                # then sits unserviced — fail-closed but undiagnosed).
                _array = array
                _socket_mod2 = _socket_mod
                sp = _unix_scope_parent_sock
                fds = _array.array("i")
                sup = None
                try:
                    sp.settimeout(120)
                    try:
                        # Install received rights as CLOEXEC atomically where
                        # supported; a concurrent fork must not inherit them.
                        flags = getattr(_socket_mod2, "MSG_CMSG_CLOEXEC", 0)
                        msg, ancdata, _fl, _ad = sp.recvmsg(
                            64, _socket_mod2.CMSG_SPACE(fds.itemsize), flags)
                    except (OSError, TimeoutError) as error:
                        if isinstance(_unix_scope_supervisor, _NativeUnixScopeRegistry):
                            _unix_scope_supervisor.record_failure(error)
                        return
                    for _lvl, _typ, _data in ancdata:
                        if (_lvl == _socket_mod2.SOL_SOCKET
                                and _typ == _socket_mod2.SCM_RIGHTS):
                            fds.frombytes(
                                _data[:len(_data)
                                      - (len(_data) % fds.itemsize)])
                    if not msg:
                        return
                    truncated = _fl & (_socket_mod2.MSG_CTRUNC | _socket_mod2.MSG_TRUNC)
                    if truncated or len(fds) != 1:
                        logger.debug("unix-scope receiver requires one complete notify fd")
                        return
                    notify_fd = fds[0]
                    os.set_inheritable(notify_fd, False)
                    # Private-tmpfs device ids pinned by the child AFTER
                    # mount setup and BEFORE the target exec (payload:
                    # b"F2" + count byte + count u64 LE device ids). This
                    # pinned set is the supervisor's only private-tmpfs
                    # identity evidence — a malformed/short payload yields
                    # the EMPTY set (pathname connects then fail closed to
                    # the allowlisted instance sockets), never a live
                    # re-resolution of the child's rearrangeable view.
                    _tmpfs_devs: frozenset[int] = frozenset()
                    if len(msg) >= 3 and msg[:2] == b"F2":
                        _want = 3 + 8 * msg[2]
                        while len(msg) < _want:
                            try:
                                _more = sp.recv(_want - len(msg))
                            except (OSError, TimeoutError):
                                break
                            if not _more:
                                break
                            msg += _more
                        if len(msg) >= _want:
                            _tmpfs_devs = frozenset(
                                int.from_bytes(msg[i:i + 8], "little")
                                for i in range(3, _want, 8))
                    if not _tmpfs_devs:
                        logger.warning(
                            "unix-scope: no private-tmpfs device pins "
                            "arrived with the notify fd — pathname "
                            "AF_UNIX connects will be limited to the "
                            "allowlisted instance sockets (fail closed).")
                    _allowed = [p for p in ([proxy_unix_socket]
                                            + [b[1] for b in
                                               (extra_unix_bridges or [])])
                                if p]
                    # The run's network policy travels WITH the supervisor:
                    # Landlock CONNECT_TCP rules and the ABI-6 abstract
                    # scope are task-scoped, so a connect the supervisor
                    # executes never evaluates them — the supervisor must
                    # re-apply the declared TCP port policy itself, and may
                    # treat abstract names as netns-scoped only when this
                    # run actually unshared a netns for the child.
                    sup = _UnixScopeSupervisor(
                        notify_fd, allowed_socket_paths=_allowed,
                        label=f"spawn-{child_pid}",
                        allowed_tcp_ports=(list(allowed_tcp_ports)
                                           if allowed_tcp_ports else None),
                        netns_isolated=bool(block_network
                                            and not inherit_netns),
                        private_tmpfs_devs=_tmpfs_devs)
                    _unix_scope_supervisor.append(sup)
                    sup.serve_forever()
                except Exception as error:  # noqa: BLE001 — supervisor thread must never propagate
                    if isinstance(_unix_scope_supervisor, _NativeUnixScopeRegistry):
                        _unix_scope_supervisor.record_failure(error)
                    logger.debug("unix-scope receiver failed", exc_info=True)
                except BaseException as error:
                    if isinstance(_unix_scope_supervisor, _NativeUnixScopeRegistry):
                        _unix_scope_supervisor.record_failure(error)
                    raise
                finally:
                    # Constructor success acknowledges ownership. Until then
                    # every installed right belongs to this receiver, including
                    # after validation/CLOEXEC failures. Later registration or
                    # service failures still retire the constructed supervisor.
                    def close_received(fd):
                        if isinstance(_unix_scope_supervisor, _NativeUnixScopeRegistry):
                            os.close(fd)
                        else:
                            with contextlib.suppress(OSError):
                                os.close(fd)
                    callbacks: list[Callable[[], object]] = (
                        [sup.close] if sup is not None else
                        [partial(close_received, fd) for fd in fds])
                    if isinstance(_unix_scope_supervisor, _NativeUnixScopeRegistry):
                        callbacks.append(sp.close)
                        cleanup_faults = []
                        try:
                            for callback in callbacks:
                                try:
                                    callback()
                                except BaseException as error:
                                    cleanup_faults.append(error)
                                    _unix_scope_supervisor.record_failure(error)
                        finally:
                            _unix_scope_supervisor.receiver_ready.set()
                        _finish_native_retirement_transport(
                            None, cleanup_faults, _native_retirement_terminal_type)
                    else:
                        callbacks.append(lambda: _close_scope_socket(sp))
                        _retire_parent_resources(*callbacks)

            _scope_receiver = threading.Thread(target=_unix_scope_receiver,
                                               name=f"unix-scope-recv-{child_pid}",
                                               daemon=True)
            if isinstance(_unix_scope_supervisor, _NativeUnixScopeRegistry):
                _unix_scope_supervisor.receiver = _scope_receiver
            _scope_receiver.start()
        if child_pid_callback is not None:
            try:
                child_pid_callback(child_pid)
            except Exception:
                logger.warning(
                    "child_pid_callback raised; continuing with the run",
                    exc_info=True,
                )
        # Validation-time bind-source pins: the child received its own
        # copies at fork; the parent's serve no further purpose, and
        # holding them would extend the pinned inodes' lifetimes to
        # the whole run on this side. Close now.
        if _bind_src_fds:
            for _pin_fd in _bind_src_fds.values():
                if _pin_fd in _persona_pin_fds:
                    _close_parent_fd(_pin_fd)
                else:
                    with contextlib.suppress(OSError):
                        _close_parent_fd(_pin_fd)
        if _native_retirement_child_sock is not None:
            _native_retirement_child_sock.close()
            _native_retirement_child_sock = None
        if _relay_proof_child_sock is not None:
            _relay_proof_child_sock.close()
            _relay_proof_child_sock = None
        # Close the ends the child owns — parent doesn't write to them.
        _close_parent_fd(p_ready_w)
        _close_parent_fd(p_go_r)
        # Exec-status pipe: the parent only READS (status_r); close the
        # write end now (BEFORE the tracer fork below) so the tracer
        # subprocess can never inherit it and hold it open — otherwise the
        # parent's EOF-on-success read would block forever.
        _close_parent_fd(status_w)
        # Death pipe: parent holds death_w only; close the read end now
        # (BEFORE the tracer fork) so the tracer can't inherit it.
        _close_parent_fd(death_r)
        # Exec-pid pipe: the parent only READS (pid_r); close the write
        # end now (BEFORE the tracer fork) so only the children hold it
        # and EOF reaches the parent when they exit pre-fork.
        if pid_w is not None:
            _close_parent_fd(pid_w)
        # Attestation pipe: the parent only READS (att_r); close the
        # write end now (BEFORE the tracer fork) so only the in-ns init
        # holds a writable copy.
        if att_w is not None:
            _close_parent_fd(att_w)
        if _capture_any:
            _close_parent_fd(out_w)  # type: ignore[arg-type]
            _close_parent_fd(err_w)  # type: ignore[arg-type]

        # Step 4: wait for child to signal "unshare done, ready for newuidmap".
        # Non-blocking + bounded deadline, same idiom as the tracer-
        # ready (t_ready_r) and exec-pid (pid_r) waits below: a
        # sibling spawn forked inside the pipe-creation → parent-
        # close(p_ready_w) window inherits a p_ready_w copy, and the
        # sibling's SETUP child closes only its OWN fds (its
        # grandchild's pre-exec sweep never runs in the intermediate,
        # which doesn't exec), so it retains that copy for its entire
        # life. A blocking read here therefore pinned this run to the
        # SIBLING's schedule whenever OUR child died before writing
        # 'R' (unshare EPERM on a userns-restricted host, stdio
        # failure, transient EAGAIN): the EOF could not arrive until
        # the sibling target finished, and the run timeout only arms
        # later. A healthy child writes 'R' within milliseconds of
        # unshare, so the deadline never fires on the good path; only
        # the EOF-on-death signal can be withheld, which the deadline
        # bounds.
        try:
            _ready = b""
            _ready_timed_out = False
            os.set_blocking(p_ready_r, False)
            _pr_deadline = time.monotonic() + _P_READY_DEADLINE_S
            while True:
                _pr_remaining = _pr_deadline - time.monotonic()
                if _pr_remaining <= 0:
                    _ready_timed_out = True
                    break
                _pr_readable = _readable_fds([p_ready_r], _pr_remaining)
                if not _pr_readable:
                    continue  # loop re-checks the deadline
                try:
                    _ready = os.read(p_ready_r, 1)
                except BlockingIOError:
                    continue  # spurious wakeup — keep waiting
                break  # 1 byte (ready) or b"" (EOF — child died)
            if _ready_timed_out:
                # One final non-blocking read: an 'R' that landed in
                # the same instant the last select timed out must not
                # get its (ready!) child killed as wedged.
                with contextlib.suppress(BlockingIOError, OSError):
                    _ready = os.read(p_ready_r, 1)
                if _ready == b"R":
                    _ready_timed_out = False
            if _ready != b"R":
                _kill_and_reap(child_pid)
                # The child died before "R" — almost always because its
                # unshare(USER|NS|IPC|[NET]) was refused (userns-
                # restricted host, outer seccomp filter, LSM policy).
                # It wrote its setup category ('U' at this stage) and
                # the failing exception to the exec-status pipe before
                # exiting: drain that so the raise names the kernel's
                # actual refusal, and raise the typed engagement error
                # (fail-loud per the category-U doctrine) instead of a
                # bare RuntimeError that carried no diagnostic, no
                # remediation, and — through the context ladder's
                # environmental RuntimeError catch — silently demoted
                # the run to the Landlock-only path.
                _status = _drain_status_pipe(status_r, _parent_fds)
                from .errors import SandboxSetupError
                from .probes import ENGAGE_FAIL_INSTRUCTIONS
                _detail = (f" ({_status[0]}: {_status[1]})"
                           if _status else "")
                if _ready_timed_out and _status is not None \
                        and _status[0] == "!":
                    # The synthetic '!' text blames an external kill;
                    # on the deadline path WE killed the wedged child
                    # — drop the contradictory prose, keep the
                    # category for the typed field.
                    _detail = ""
                # '!' (no reported category — the status parser
                # maps an empty pipe to the synthetic '!' entry) is
                # per-invocation, not an engagement failure: the
                # engagement instructions' "a retry cannot help"
                # doctrine would misguide the operator there. On the
                # deadline path the '!' shape means the child was
                # WEDGED and killed by us just above (a real
                # engagement refusal writes its category before
                # exiting and is seen by the drain) — name that
                # honestly instead of blaming an external kill.
                _no_category = _status is None or _status[0] == "!"
                if _ready_timed_out and _no_category:
                    _instr = (
                        "the child neither signalled ready nor "
                        "reported a setup failure within "
                        f"{_P_READY_DEADLINE_S:g}s — it was killed "
                        "as wedged. Retry the run; if it recurs, "
                        "check host load and dmesg.")
                elif _status is not None and _status[0] == "!":
                    _instr = (
                        "the child was terminated during namespace "
                        "setup before it could report (external "
                        "SIGKILL, OOM kill). Retry the run; if it "
                        "recurs, check for OOM kills (dmesg) or an "
                        "external process sweeper.")
                else:
                    _instr = ENGAGE_FAIL_INSTRUCTIONS
                raise SandboxSetupError(
                    "sandbox namespace child did not signal ready — "
                    + ("timed out waiting for the spawn child"
                       if _ready_timed_out else
                       "setup failed in the spawn child")
                    + _detail,
                    _instr,
                    setup_category=_status[0] if _status else None,
                )
        except BaseException:
            _retire_parent_resources(lambda: _close_parent_fd(p_ready_r))
            raise
        else:
            _close_parent_fd(p_ready_r)

        # Protected-key launches use only the kernel own-ID path. No
        # setuid helper, capability probe or subordinate-account lookup is
        # admitted here. Ordinary/rootfs helper semantics remain below.
        if _key_launch_exclusions:
            try:
                _map_key_ids_unprivileged(child_pid, _mapped_id)
            except BaseException:
                _retire_parent_resources(lambda: _kill_and_reap(child_pid))
                raise
        else:
            # Step 6: newuidmap / newgidmap.
            # Prefer raptor-gidmap-allow when available — it writes gid_map
            # WITHOUT denying setgroups, so targets that call setgroups(2)
            # during init can start.  Falls back to newgidmap silently.
            host_uid = os.getuid()
            host_gid = os.getgid()
            # Trusted-dirs resolution only: these setuid helpers execute
            # in the UNSANDBOXED parent, before any containment exists —
            # the one place a PATH-planted stub would run with the
            # operator's full ambient authority. Mirrors the module's own
            # _resolve_sandbox_binary doctrine (see probes.py).
            newuidmap = _find_sandbox_binary("newuidmap")
            gidmap_allow = _gidmap_allow_available()
            newgidmap = gidmap_allow or _find_sandbox_binary("newgidmap")
            if not newuidmap or not newgidmap:
                _kill_and_reap(child_pid)
                msg = (
                    "newuidmap/newgidmap required for mount-ns sandbox — install "
                    "the uidmap package"
                )
                raise FileNotFoundError(msg)
            uid_lines = [str(_mapped_id), str(host_uid), "1"]
            gid_lines = [str(_mapped_id), str(host_gid), "1"]
            gidmap_binary = newgidmap
            if rootfs is not None:
                # Rootfs mode wants a RANGE map: container-image entrypoints
                # chown to and setuid/initgroups as non-root uids (www-data,
                # postgres, uid 101, ...). A single-id map makes those fail
                # with EINVAL/EPERM. Map ns-ids 1..N onto the operator's
                # /etc/subuid+/etc/subgid allotment; ns-root stays mapped to
                # the caller so rootfs files created by ns-root remain
                # owned (and cleanable) by the operator on the host side.
                try:
                    import pwd
                    _user = pwd.getpwuid(host_uid).pw_name
                except (KeyError, OSError):
                    _user = str(host_uid)
                _urange = _subid_range("/etc/subuid", _user, str(host_uid))
                _grange = _subid_range("/etc/subgid", _user, str(host_gid))
                # raptor-gidmap-allow accepts EXACTLY one triple by
                # contract; a range map must go through plain newgidmap
                # (setuid — no setgroups-deny involved, so setgroups to
                # mapped gids keeps working).
                _plain_newgidmap = _find_sandbox_binary("newgidmap")
                if _urange and _grange and _plain_newgidmap:
                    _ucount = max(1, min(_urange[1], 65535))
                    _gcount = max(1, min(_grange[1], 65535))
                    uid_lines += ["1", str(_urange[0]), str(_ucount)]
                    gid_lines += ["1", str(_grange[0]), str(_gcount)]
                    gidmap_binary = _plain_newgidmap
                else:
                    logger.warning(
                        "rootfs sandbox: no usable /etc/subuid+/etc/subgid "
                        "allotment (or plain newgidmap missing) — running "
                        "with the single-id map; image entrypoints that "
                        "chown/setuid to other uids will fail (EINVAL)"
                    )
            try:
                _own_ids_mapped = False
                try:
                    _run_newuidmap(child_pid, newuidmap, uid_lines)
                except RuntimeError:
                    # Setuid helpers can lose authority under an outer container.
                    # Plain newgidmap already denies setgroups. Preserve the custom
                    # allow-helper and rootfs/range-map contracts by refusing this
                    # alternative for those callers.
                    if host_uid == 0 or rootfs is not None or gidmap_allow is not None:
                        raise
                    _map_own_ids_unprivileged(child_pid, _mapped_id)
                    _own_ids_mapped = True
                    logger.info("Sandbox: setuid UID mapping unavailable; mapped only the caller's own IDs without privilege")
                # Argument contract with raptor-gidmap-allow (see the header
                # comment in helpers/raptor-gidmap-allow.c): exactly ONE
                # strictly-numeric triple mapping gid 0 inside the namespace
                # to the invoker's own gid, on a namespace the invoker just
                # created. The helper refuses foreign gids, namespaces owned
                # by other uids, and non-numeric or oversized mappings
                # (exit 3) — which is why the rootfs range map above swaps
                # to plain newgidmap.
                if not _own_ids_mapped:
                    _run_newuidmap(child_pid, gidmap_binary, gid_lines)
            except Exception:
                _kill_and_reap(child_pid)
                raise

        # Step 7.5 (audit mode): fork the tracer subprocess and wait
        # for it to signal "attached and ready" before unblocking the
        # target's exec. The order matters: if we wrote "G" first, the
        # target would exec and start hitting traced syscalls before
        # the tracer was attached → SIGSYS-kill mid-startup.
        if _audit_engaged:
            # Important fd ordering: keep BOTH ends of the t_ready pipe
            # open in the parent until AFTER the tracer fork — the
            # tracer subprocess inherits the parent's open fd table and
            # needs t_ready_w as its sync_fd. If we closed t_ready_w in
            # the parent before fork, the tracer would inherit a closed
            # fd and its sync write would silently fail.
            #
            # Suppress Python 3.12+ multi-threaded-fork DeprecationWarning.
            # Tracer child path: fd sweep + argv/env prep + execvpe
            # using PRE-IMPORTED modules only — post-fork imports are
            # banned here (the import machinery's locks can be held
            # by another thread at fork; `resource` is imported at
            # module level for exactly this branch). Same fork-safety
            # contract as the main child fork above.
            #
            # Resolve imports and prepare argv before fork. The helper
            # performs filesystem work only in this parent-side branch.
            assert audit_run_dir is not None
            assert t_ready_w is not None
            tracer_argv, tracer_env = prepare_tracer_launch(
                sys.executable, child_pid, audit_run_dir, t_ready_w,
                _audit_config_arg,
            )
            if _native_retirement_owner is not None:
                try:
                    _tracer_proof_parent_sock, _tracer_proof_child_sock = (
                        _socket_mod.socketpair(
                            _socket_mod.AF_UNIX, _socket_mod.SOCK_SEQPACKET))
                except BaseException as error:
                    _disable_native_retirement(error)
            tracer_pid = os.fork()
            if tracer_pid == 0:
                # ===== TRACER SUBPROCESS =====
                # Own session: the tracer must NOT share the
                # orchestrator's process group. A hostile audited
                # target can keep the tracer alive past the reap
                # grace (a traced setsid descendant), and the
                # _kill_and_reap fallback then killpg's the tracer's
                # group — which, pre-setsid, WAS the orchestrator's
                # own (the killpg self-group guard is the second
                # layer; this makes the group correct to begin with).
                try:
                    os.setsid()
                except OSError:
                    pass
                if _tracer_proof_child_sock is not None:
                    # The kernel keeps this restriction across the exec below.
                    with contextlib.suppress(BaseException):
                        _helper_proof.prove(_tracer_proof_child_sock, _tracer_proof)
                # Close the read end — only the parent reads.
                os.close(t_ready_r)  # type: ignore[arg-type]
                # Defence-in-depth: close all inherited fds except
                # stdio (0/1/2) and the sync write end. The tracer
                # subprocess has no legitimate need for the parent's
                # other open fds (proxy listener socket, prior
                # sandbox pipe ends, lifecycle file handles, etc.).
                # Without this close, those fds remain open across
                # the execvpe — they're not used by the tracer code,
                # but a future bug in the tracer that inadvertently
                # writes to fd N would corrupt whatever the parent
                # had open at N. Also defends against fd-table
                # exhaustion across many sandbox calls.
                #
                _close_fds_except((
                    t_ready_w, _audit_config_fd,
                    _evidence_file.fd if _evidence_file is not None else None,
                ))
                # Clear CLOEXEC on the config + evidence fds so THEY
                # survive the tracer's execvpe. Only ever done in
                # this post-fork tracer branch — the target child's
                # exec keeps the default close-on-exec, so the
                # nonce-carrying config and the evidence fd never
                # reach the target's fd table.
                for _fd in (_audit_config_fd,  # type: ignore[assignment]
                            _evidence_file.fd if _evidence_file is not None
                            else None):
                    if _fd is not None:
                        os.set_inheritable(_fd, True)
                # Replace argv via execvpe so the tracer runs as a
                # clean Python module without inheriting the parent's
                # complicated state. Pass the target_pid, audit_run_dir,
                # and the write end of t_ready as the sync_fd argument.
                #
                try:
                    # nosemgrep: python.lang.security.audit.dangerous-os-exec-tainted-env-args.dangerous-os-exec-tainted-env-args
                    # tracer_env is hand-crafted: 2 keys
                    # (PYTHONPATH + PATH), no inheritance. Explicitly
                    # safer than os.environ-copy.
                    os.execvpe(
                        tracer_argv[0], tracer_argv, tracer_env,
                    )
                except FileNotFoundError:
                    # sys.executable doesn't exist or PATH lookup
                    # failed. Distinct exit code (127, matches
                    # subprocess's ENOENT-during-exec convention)
                    # so the parent's diagnostic can name the
                    # actual cause instead of guessing PTRACE_SEIZE
                    # rejection.
                    os._exit(127)
                except PermissionError:
                    # sys.executable not executable. Distinct code
                    # 126 (matches subprocess convention).
                    os._exit(126)
                except Exception:  # noqa: BLE001
                    # Unknown execvpe failure (rare). 125 distinct
                    # from the documented codes so it's not
                    # confused with a successful run.
                    os._exit(125)

            if _tracer_proof_child_sock is not None:
                _proof_sock, _tracer_proof_child_sock = _tracer_proof_child_sock, None
                _proof_sock.close()
            if _tracer_proof_parent_sock is not None:
                _proof_sock, _tracer_proof_parent_sock = _tracer_proof_parent_sock, None
                try:
                    _helper_proof.receive(
                        _proof_sock, _native_retirement_owner, "tracer", os.getpid())
                except BaseException as error:
                    _disable_native_retirement(error)

            # Parent: drop our copy of the anonymous config fd now —
            # the tracer holds its own inherited copy (and closes it
            # right after parsing). Closing here minimises the window
            # in which /proc/<parent-pid>/fd exposes the nonce-
            # carrying config to same-UID processes.
            if _audit_config_fd is not None:
                _retire_audit_config()

            # Parent: close the write end now (tracer has its own copy).
            # Without this close, the parent's `os.read(t_ready_r, ...)`
            # below would block FOREVER on tracer death, because the
            # parent's own t_ready_w would keep the pipe write end
            # alive and EOF would never be signalled to the read.
            _close_parent_fd(t_ready_w)  # type: ignore[arg-type]

            # Parent: wait for tracer to signal ready. If tracer dies
            # before signalling, our read returns 0 bytes — treat as
            # "tracer failed" and abort the sandbox. NON-BLOCKING with
            # a deadline, same rationale as _drain_status_pipe:
            # t_ready_w is deliberately inheritable (the tracer needs
            # it PAST exec as its sync_fd), so a concurrent sibling
            # fork holds a transient copy open for as long as ITS
            # child runs — a blocking read here would hang this run on
            # the sibling's schedule when our tracer died without
            # writing. The 1-byte ready signal from a live tracer
            # arrives regardless; only the EOF-on-death signal can be
            # withheld, which the deadline bounds.
            _tracer_ready_wait_timed_out = False
            assert t_ready_r is not None  # The tracer-ready pipe was opened for this phase.
            try:
                os.set_blocking(t_ready_r, False)  # type: ignore[arg-type]
                _tr_deadline = time.monotonic() + 15.0
                ready = b""  # type: ignore[assignment]
                while True:
                    _tr_remaining = _tr_deadline - time.monotonic()
                    if _tr_remaining <= 0:
                        _tracer_ready_wait_timed_out = True
                        break
                    _tr_ready = _readable_fds([t_ready_r], _tr_remaining)  # type: ignore[arg-type]
                    if not _tr_ready:
                        continue  # loop re-checks the deadline
                    try:
                        ready = os.read(t_ready_r, 1)  # type: ignore[assignment,arg-type]
                    except BlockingIOError:
                        continue  # spurious wakeup — keep waiting
                    break  # 1 byte (ready) or b"" (EOF — tracer died)
            except BaseException:
                _retire_parent_resources(lambda: _close_parent_fd(t_ready_r))  # type: ignore[arg-type]
                raise
            else:
                _close_parent_fd(t_ready_r)  # type: ignore[arg-type]
            if not ready:
                # Tracer failed to attach. Reap it (capture exit code
                # for diagnostics), kill the target child (still
                # blocked on go-pipe), abort. On the deadline path the
                # tracer may still be ALIVE but wedged — kill it first
                # so the diagnostic waitpid cannot block forever.
                if _tracer_ready_wait_timed_out:
                    with contextlib.suppress(
                            ProcessLookupError, OSError):
                        os.kill(tracer_pid, signal.SIGKILL)
                tracer_status: int | None = None
                try:
                    _, tracer_status = os.waitpid(tracer_pid, 0)
                except (ChildProcessError, OSError):
                    pass
                _kill_and_reap(child_pid)
                # Translate the tracer's exit code into an actionable
                # diagnostic. Default suspect is PTRACE_SEIZE rejection
                # (the most common cause), but specific exit codes
                # mean different things — operator gets the right
                # remediation hint.
                rc_hint = ""
                cause = ("PTRACE_SEIZE rejected (Yama scope, "
                         "container cap-drop, AppArmor, or user-ns "
                         "cred mismatch post-newuidmap)")
                if tracer_status is not None:
                    if os.WIFEXITED(tracer_status):
                        ec = os.WEXITSTATUS(tracer_status)
                        rc_hint = f" (tracer exit code {ec})"
                        if ec == 127:
                            cause = (f"tracer interpreter "
                                     f"{sys.executable!r} not found "
                                     f"or not executable — check "
                                     f"sys.executable resolves "
                                     f"correctly in this environment")
                        elif ec == 126:
                            cause = (f"tracer interpreter "
                                     f"{sys.executable!r} found but "
                                     f"not executable — check file "
                                     f"permissions / mount options")
                        elif ec == 125:
                            cause = ("tracer subprocess failed to "
                                     "exec for an unknown reason — "
                                     "see RAPTOR debug logs for the "
                                     "execvpe stack trace")
                        elif ec == 1:
                            cause = ("tracer rejected its CLI "
                                     "arguments — likely a bug in "
                                     "_spawn's tracer_argv "
                                     "construction; please report")
                        elif ec == 2:
                            cause = (f"tracer ran on an unsupported "
                                     f"CPU architecture (x86_64 / "
                                     f"aarch64 only); current "
                                     f"platform={platform.machine()}")
                        # ec == 3 is the documented PTRACE_SEIZE
                        # rejection — keep the default cause text.
                    elif os.WIFSIGNALED(tracer_status):
                        rc_hint = (f" (tracer killed by signal "
                                   f"{os.WTERMSIG(tracer_status)})")
                        cause = ("tracer killed by an external "
                                 "signal before it could attach — "
                                 "OOM-killer? operator's session "
                                 "terminated?")
                if _tracer_ready_wait_timed_out:
                    # We SIGKILLed it ourselves above; the signal
                    # diagnostic would misattribute that to an
                    # external killer.
                    rc_hint = ""
                    cause = ("tracer did not signal ready within the "
                             "15s deadline (wedged during attach or a "
                             "badly stalled host) — killed")
                msg = (
                    f"audit-mode tracer failed to attach to sandboxed "
                    f"child{rc_hint} — {cause}"
                )
                raise RuntimeError(msg)

        # Crossing this release boundary makes execution possible. A caller
        # must not replay an exception unless a returned setup status proves
        # the target never ran.
        if execution_committed_callback is not None:
            execution_committed_callback()
        # Step 8: tell child to proceed.
        try:
            os.write(p_go_w, b"G")
        except BaseException:
            _retire_parent_resources(lambda: _close_parent_fd(p_go_w))
            raise
        else:
            _close_parent_fd(p_go_w)

        # Helpers first: the target starts only after the namespace's own
        # handle was attached below.
        if _relay_proof_parent_sock is not None:
            _proof_sock, _relay_proof_parent_sock = _relay_proof_parent_sock, None
            try:
                _helper_proof.receive(
                    _proof_sock, _native_retirement_owner, "relay", child_pid)
            except BaseException as error:
                _disable_native_retirement(error)
        if _native_retirement_owner is None:
            # Already unproven: do not let the namespace wait for an answer.
            _close_native_retirement_channels()
        if _native_retirement_parent_sock is not None:
            _retirement_sock, _native_retirement_parent_sock = (
                _native_retirement_parent_sock, None)
            _retirement_error = _receive_native_init_retirement_fd(
                _retirement_sock, _native_retirement_owner,
                _native_retirement_terminal_type)
            if _retirement_error is not None:
                _disable_native_retirement(_retirement_error)

        # Step 8.9: deliver the live grandchild pid to the caller.
        # Blocks (bounded) until the intermediate has forked the
        # grandchild and written its pid — i.e. after mount/Landlock/
        # seccomp setup completed. A select timeout (child wedged in
        # setup) or EOF-without-data (child failed pre-fork; the exec-
        # status pipe carries the real diagnostic) both degrade to
        # "callback not invoked".
        if pid_r is not None:
            _exec_pid = None
            try:
                _pid_ready = _readable_fds([pid_r], 15.0)
                if _pid_ready:
                    _pid_raw = os.read(pid_r, 64)
                    if _pid_raw:
                        try:
                            _exec_pid = int(_pid_raw)
                        except ValueError:
                            _exec_pid = None
            except OSError:
                _exec_pid = None
            finally:
                try:
                    _close_parent_fd(pid_r)
                except OSError:
                    pass
            if _exec_pid is not None and _exec_pid > 0:
                # Delivered = the caller holds a kill channel from here
                # on. Set BEFORE invoking: a callback that kills the
                # child and then raises has still killed it.
                _exec_pid_delivered = True
                try:
                    exec_pid_callback(_exec_pid)  # type: ignore[misc]
                except Exception:
                    logger.warning(
                        "exec_pid_callback raised; continuing with the "
                        "sandboxed run", exc_info=True,
                    )
    except BaseException as error:
        _fail_native_retirement(error)
        def retire_setup_target():
            if child_pid > 0:
                try:
                    _teardown_target(child_pid, death_w, _parent_fds)
                except Exception:
                    logger.debug("child reap during cleanup failed", exc_info=True)

        def retire_setup_tracer():
            if tracer_pid is not None:
                try:
                    _reap_tracer(tracer_pid)
                except Exception:
                    logger.debug("tracer reap during cleanup failed", exc_info=True)

        _retire_parent_resources(
            retire_setup_target, retire_scope_endpoints, retire_setup_tracer,
            _retire_audit_config, _retire_evidence, _close_leftover,
            lambda: _cleanup_stub(_root_dir),
        )
        raise

    return _collect_parent_result(
        SandboxSetupError=SandboxSetupError,
        cmd=cmd,
        child_pid=child_pid,
        timeout=timeout,
        text=text,
        pidns_attest=pidns_attest,
        _capture_any=_capture_any,
        _capture_stdout=_capture_stdout,
        _capture_stderr=_capture_stderr,
        _capture_cap=_capture_cap,
        out_r=out_r,
        err_r=err_r,
        status_r=status_r,
        att_r=att_r,
        death_w=death_w,
        tracer_pid=tracer_pid,
        _exec_pid_delivered=_exec_pid_delivered,
        _execution_handoff=_execution_handoff,
        _parent_fds=_parent_fds,
        _root_dir=_root_dir,
        _native_retirement_owner=_native_retirement_owner,
        _native_retirement_faults=_native_retirement_faults,
        _close_parent_fd=_close_parent_fd,
        retire_scope_endpoints=retire_scope_endpoints,
        _retire_audit_config=_retire_audit_config,
        _retire_evidence=_retire_evidence,
        _close_leftover=_close_leftover,
        _fail_native_retirement=_fail_native_retirement,
    )
