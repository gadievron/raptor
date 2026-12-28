"""Resource rlimits + preexec_fn composition.

Ties the three isolation layers together into a single preexec_fn that
runs in the forked child after subprocess fork and before exec:
1. resource.setrlimit() for memory / CPU / file-size caps
2. Landlock filesystem + TCP-port rules (landlock.py)
3. Seccomp syscall blocklist (seccomp.py)

Order matters: Landlock's PR_SET_NO_NEW_PRIVS is required by seccomp, so
seccomp installs LAST — inheriting NO_NEW_PRIVS from Landlock's
restrict_self.
"""

import ctypes
import ctypes.util
import json
import logging
import os
import resource
import select
import signal
import sys
import time
import warnings
from pathlib import Path

from core.security.capped_read import read_capped_text

from . import state
from ._fork_safe_warn import warn_post_fork
from .exit_codes import SANDBOX_EXIT_RLIMIT_CORE_FAIL
from .evidence import _unique_evidence_object
from .landlock import (
    _get_landlock_abi,
    _make_landlock_preexec,
    check_landlock_available,
)
from .seccomp import _make_seccomp_preexec

logger = logging.getLogger(__name__)

# Default resource limits (generous — catch malice, not constrain builds).
#
# `memory_mb` bounds RLIMIT_AS (virtual address space). Disabled by
# default (0 means "skip setrlimit") because ASAN-instrumented binaries
# reserve ~56 TiB of shadow-memory VA on x86_64 and ANY finite limit
# breaks them at startup — including values that far exceed physical
# RAM. Every memory-corruption PoC in /validate uses ASAN, so a tight
# RLIMIT_AS is a non-starter. Callers wanting an actual RAM bound
# should use an external cgroup v2 `memory.max`; rlimit was always a
# weak defence anyway (malicious code can defeat it via many small
# mmaps, and VA limits don't reflect physical RAM usage).
#
# `nproc` is enforced via RLIMIT_NPROC inside the user-namespace only:
# the sandboxed child runs as ns-UID nobody (65534) which has zero
# pre-existing processes, so the limit bounds fork-bomb expansion
# without affecting unrelated RAPTOR work on the host UID. Skipped
# when no user-namespace is active (i.e. Landlock-only / profile=none
# paths) because there the count would apply to the host UID.
def _install_jitter(name: str, base: int, spread: int) -> int:
    """Deterministic per-install offset in ``[0, spread)`` added to a
    default rlimit.

    The exact default tuple (file-size / cpu / nproc / nofile) is a
    getrlimit-cheap fingerprint of this framework when published as a
    constant. The offset is derived from the install path (same seed
    idea as the fingerprint persona's machine-id), so it is stable for
    an install — limits do not drift between runs — while differing
    across installs. Only the surplus direction is used: jitter must
    never take a limit BELOW its engineered floor.
    """
    import hashlib
    # Module-anchored ONLY: seeding from the RAPTOR_DIR env var made
    # the tuple differ between env-set and env-unset invocations of
    # the SAME install — limits must never drift within one install.
    seed = os.path.dirname(os.path.abspath(__file__))
    digest = hashlib.sha256(
        b"limit-jitter-v1\0" + name.encode() + b"\0"
        + seed.encode("utf-8", errors="replace")).digest()
    return base + int.from_bytes(digest[:4], "big") % spread


_DEFAULT_LIMITS = {
    "memory_mb": 0,        # 0 = no RLIMIT_AS (ASAN-compatible; see rationale above)
    "stack_mb": 0,         # 0 = inherit; tool callers may select a bounded default
    # ~10 GB max file size (+ per-install jitter, see _install_jitter)
    "max_file_mb": _install_jitter("max_file_mb", 10240, 512),
    # ~1 hour CPU time (+ jitter)
    "cpu_seconds": _install_jitter("cpu_seconds", 3600, 240),
    # ~1024 processes inside the sandbox's user-ns (+ jitter)
    "nproc": _install_jitter("nproc", 1024, 128),
    # RLIMIT_NOFILE. Bounds fd-exhaustion DoS (a sandboxed child could
    # previously open descriptors until the host's per-process ceiling,
    # commonly 2^20). ~4096 is far above any observed tool's need
    # (compilers, JVMs, scanners run in the low hundreds) while turning
    # "open until the kernel gives up" into an early, attributable
    # EMFILE. Clamped to the inherited hard limit; 0 disables.
    "nofile": _install_jitter("nofile", 4096, 256),
}

# User config path for limit overrides
_CONFIG_PATH = Path.home() / ".config/raptor/sandbox.json"


# How long the "no/invalid config → empty limits" decision is cached
# before we re-probe the config file. Operators correcting a typo'd
# sandbox.json shouldn't have to restart every RAPTOR process; 60s is
# long enough to amortise the parse cost across a busy run, short
# enough that a fix takes effect within one human iteration.
_FAIL_TTL_S = 60.0


def _load_user_limits() -> dict:
    """Load user-configured resource limits from ~/.config/raptor/sandbox.json.

    Successful loads cache for the session. Failure (no file, parse
    error, non-regular file) caches for ``_FAIL_TTL_S`` seconds so a
    corrected file is honoured without needing a process restart. A config
    with invalid recognized values and no usable overrides also retries.
    Valid empty configs and configs with usable overrides remain session-cached.

    Example config:
    {
        "memory_mb": 8192,
        "max_file_mb": 20480,
        "cpu_seconds": 7200
    }

    Missing keys use defaults. Invalid file logs a WARNING and falls back.
    """
    with state._cache_lock:
        # Cached SUCCESS: return immediately. No TTL — we trust the
        # operator who edited the config to clear the cache (or
        # restart) if they want to retry.
        if state._user_limits_cache:
            return state._user_limits_cache
        # Cached FAILURE (empty dict): re-probe after _FAIL_TTL_S.
        # A successfully-parsed config with no recognised keys is
        # also an empty dict, but its decided_at is stamped +inf on
        # the success path below, so this window never expires for
        # it — session-cached, not re-parsed as if it had failed.
        if (state._user_limits_cache is not None
            and (time.monotonic() - state._user_limits_cache_decided_at)
                < _FAIL_TTL_S):
            return state._user_limits_cache

        try:
            # This is operator-owned config: preserve symlink support,
            # but bind the type, size, and actual read to one descriptor.
            # Nonblocking open lets a FIFO replacement fail validation
            # without parking sandbox startup.
            raw = read_capped_text(
                _CONFIG_PATH, 64 * 1024, errors="strict",
                follow_symlinks=True, raise_on_refusal=True,
            )
            data = json.loads(raw, object_pairs_hook=_unique_evidence_object)
            if isinstance(data, dict):
                # Accept non-negative ints; 0 is a valid "skip this rlimit"
                # sentinel (see _set_limits guards: `if mem > 0:` etc.).
                # Users may want memory_mb=0 specifically — ASAN-instrumented
                # binaries reserve ~56 TiB of shadow VA and break under any
                # finite RLIMIT_AS, so 0 is the explicit "unlimited" setting.
                # Reject negatives, floats, strings, None — those are config
                # errors.
                cleaned = {}
                invalid_values = False
                for k, v in data.items():
                    if k not in _DEFAULT_LIMITS:
                        continue
                    # bool is a subclass of int in Python — exclude explicitly
                    # so `"nproc": true` doesn't silently become nproc=1.
                    if not isinstance(v, int) or isinstance(v, bool) or v < 0:
                        invalid_values = True
                        logger.warning(
                            "Sandbox: user limit %s=%r in %s is not a non-negative integer — ignoring, using default %s.", k, v, _CONFIG_PATH, _DEFAULT_LIMITS[k]
                        )
                        continue
                    cleaned[k] = v
                state._user_limits_cache = cleaned  # type: ignore[assignment]
                # Empty fallback after rejected known values is retryable,
                # just like malformed JSON. Valid empty/unknown-only configs
                # and usable overrides retain the session-cache contract.
                state._user_limits_cache_decided_at = (
                    time.monotonic() if invalid_values and not cleaned
                    else float("inf"))
                return state._user_limits_cache  # type: ignore[return-value]
        except FileNotFoundError:
            pass  # Missing operator config is the normal default-limits case.
        except (OSError, ValueError, RecursionError) as e:
            logger.warning(
                "Sandbox: could not parse %s: %s — using default limits.", _CONFIG_PATH, e.__class__.__name__)
        state._user_limits_cache = {}  # type: ignore[assignment]
        state._user_limits_cache_decided_at = time.monotonic()
        return state._user_limits_cache  # type: ignore[return-value]


def standing_stack_mb(default: int = 0) -> int:
    """Operator stack setting, or the caller's tool-specific default.

    An explicit zero preserves the inherited stack limits. Unlike an
    address-space allowance, this is a per-thread native stack ceiling.
    """
    return _load_user_limits().get("stack_mb", default)


def _apply_stack_limit(stack_mb: int) -> None:
    """Lower child stack limits without raising an inherited hard ceiling."""
    if type(stack_mb) is not int or not 0 <= stack_mb <= sys.maxsize // (1024 * 1024):
        raise ValueError("stack_mb must be a bounded non-negative integer")
    if not stack_mb:
        return
    soft, inherited_hard = resource.getrlimit(resource.RLIMIT_STACK)
    cap = stack_mb * 1024 * 1024
    if inherited_hard != resource.RLIM_INFINITY:
        cap = min(cap, inherited_hard)
    # Darwin can report an unlimited hard stack limit while rejecting a
    # finite replacement above its usable stack mapping. A finite inherited
    # soft limit is a conservative ceiling already accepted by this process;
    # retain it rather than probing or raising the available stack. If it is
    # unlimited too, let a rejected finite request propagate fail-closed.
    if sys.platform == "darwin" and soft != resource.RLIM_INFINITY:
        cap = min(cap, soft)
    soft = cap if soft == resource.RLIM_INFINITY else min(soft, cap)
    resource.setrlimit(resource.RLIMIT_STACK, (soft, cap))


def standing_cpu_seconds() -> int:
    """The effective standing RLIMIT_CPU budget (default + user config).

    The merged value a sandboxed spawn gets when its caller passes no
    ``limits`` override — the same DEFAULT + ~/.config/raptor/
    sandbox.json composition ``context.sandbox()`` applies. Callers
    that derive a larger per-spawn CPU budget from a wall timeout
    (e.g. the Joern CPG build) use this as their floor so a derived
    override can only RAISE the standing posture, never tighten a
    default or a user-raised value behind the operator's back. A
    user-configured 0 (explicit "no CPU rlimit" — see _set_limits'
    ``if cpu > 0`` guard) is returned as-is so the caller can decline
    to resurrect a limit the operator disabled.
    """
    merged = dict(_DEFAULT_LIMITS)
    merged.update(_load_user_limits())
    return int(merged["cpu_seconds"])


# A corrupted timeout must not turn into an unlimited CPU budget; 24 h is above
# every wall timeout RAPTOR derives.
_WALL_INPUT_CAP_S = 86400
# Room for JVM start and end above wall x CPUs.
_CPU_HEADROOM_S = 300


def cpu_limits_for_wall_time(wall_timeout_s: int) -> dict[str, int]:
    """``limits`` for a multi-threaded tool that *wall_timeout_s* already bounds.

    RLIMIT_CPU counts the time of all threads together, so a JVM on many cores
    uses up the standing budget long before its own time limit. This raises the
    budget above wall x available CPUs, where it only catches a process that
    outlived its time limit. It never lowers the standing budget, and it does
    not bring back a limit the operator switched off (0).
    """
    try:
        standing = standing_cpu_seconds()
    except Exception:  # noqa: BLE001 — unreadable user limits: the default applies
        standing = 3600
    if standing == 0:
        return {}
    wall = max(0, min(int(wall_timeout_s), _WALL_INPUT_CAP_S))
    try:
        cpus = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        cpus = os.cpu_count() or 1
    return {"cpu_seconds": max(standing, wall * max(1, cpus) + _CPU_HEADROOM_S)}


# ── Out-of-band rlimit-degradation report ───────────────────────────
#
# The warn-only setrlimit failures below surface on fd 2, which in
# captured mode IS the target's stderr: the target can forge the exact
# warning text or bury it, so stderr alone is not a trustworthy signal
# that a documented cap silently became a no-op. The report channel is
# the trusted twin: the preexec writes one tag byte per degraded cap
# to a parent-owned pipe BEFORE exec (O_CLOEXEC — the descriptor is
# gone by the time target code runs, so the bytes can only come from
# the sandbox's own setup), and the parent decodes them into a
# sandbox_info posture stamp after the run. Mirrors the fork backend's
# ``_set_rlimits(status_fd=...)`` exec-status channel in spirit, but
# carries warn-only degradations rather than fail-closed categories.
_RLIMIT_REPORT_TAGS: "dict[int, str]" = {
    ord("A"): "memory_mb (RLIMIT_AS)",
    ord("F"): "max_file_mb (RLIMIT_FSIZE)",
    ord("U"): "cpu_seconds (RLIMIT_CPU)",
    ord("N"): "nofile (RLIMIT_NOFILE)",
    ord("P"): "nproc (RLIMIT_NPROC)",
}

# Drain bound for the report pipe. Lower bound: must hold at least one
# byte per distinct tag (5 today) or a fully-degraded child's report
# would be clipped. Upper bound: the preexec writes at most one byte
# per warn-only setrlimit site in a single pass, so anything past a
# small multiple of the tag count is not a legitimate report — capping
# keeps the parent's post-run drain O(1) even if a bug ever left the
# descriptor writable longer than designed.
_RLIMIT_REPORT_MAX_BYTES = 64


def decode_rlimit_report(data: bytes) -> "list[str]":
    """Decode report-pipe tag bytes into human-readable cap names.

    Duplicate tags collapse (first occurrence wins the ordering); a
    byte outside the tag vocabulary is surfaced rather than dropped —
    the channel is framework-written, so an unknown byte means a bug
    worth seeing, never target data (the descriptor closes at exec).
    """
    names: "list[str]" = []
    for byte in data:
        name = _RLIMIT_REPORT_TAGS.get(
            byte, "unrecognized rlimit-report byte 0x%02x" % byte)
        if name not in names:
            names.append(name)
    return names


def drain_rlimit_report(read_fd: int) -> bytes:
    """Non-blocking post-run drain of the report pipe's read end.

    Called after the child has exited (or exec'd, which closes its
    write end); never blocks — a missing writer just yields whatever
    bytes were buffered. The caller still owns (and closes) the fd.
    """
    try:
        os.set_blocking(read_fd, False)
    except OSError:
        return b""
    chunks = bytearray()
    while len(chunks) < _RLIMIT_REPORT_MAX_BYTES:
        try:
            chunk = os.read(
                read_fd, _RLIMIT_REPORT_MAX_BYTES - len(chunks))
        except (BlockingIOError, OSError):
            break
        if not chunk:
            break
        chunks += chunk
    return bytes(chunks)


def _make_preexec_fn(limits: dict, writable_paths: list | None = None,
                     allowed_tcp_ports: list | None = None,
                     seccomp_profile: str | None = None,
                     seccomp_block_udp: bool = False,
                     readable_paths: list | None = None,
                     deny_all_tcp_connect: bool = False,
                     host_nproc_cap: int | None = None,
                     reaper_cell: dict | None = None,
                     seccomp_block_ns_creation: bool = False,
                     seccomp_deny_fd_exec: bool = False,
                     seccomp_deny_sysv_ipc: bool = False,
                     rlimit_report_cell: dict | None = None):
    """Create a preexec_fn that sets resource limits, Landlock, and seccomp.

    Resource limits (rlimit) apply for memory / CPU / file-size.
    RLIMIT_NPROC is NOT set here — if it were, it would apply on the
    host UID (preexec runs BEFORE unshare creates the user-ns) which
    would kill unrelated RAPTOR work. NPROC is applied separately via
    a `prlimit --nproc=N --` wrapper that sits INSIDE the unshare chain,
    so the limit counts against the ns-local UID (nobody/65534) which
    has zero pre-existing processes. See context.py.

    Landlock filesystem restrictions apply when writable_paths is provided
    and Landlock is available — allows read everywhere, write only to
    the specified paths.
    Seccomp filter applies when seccomp_profile is set and libseccomp is
    available. Installed AFTER Landlock's restrict_self so it inherits
    PR_SET_NO_NEW_PRIVS. `seccomp_block_udp=True` additionally rejects
    AF_INET/AF_INET6 SOCK_DGRAM (used by the egress-proxy mode to close
    DNS/UDP exfil).
    `deny_all_tcp_connect=True` engages Landlock's TCP-connect deny with
    no allow rules (degraded-mode network fallback — see context.py);
    it engages Landlock even when no writable paths are set, as a
    net-only ruleset that leaves filesystem semantics untouched.

    `reaper_cell` engages the NO-NAMESPACE TEARDOWN SWEEP: on the
    Landlock-only path there is no pid namespace, so a payload that
    setsid()s a daemon, SIGSTOP-parks a child, or leaves stragglers
    behind used to survive run() teardown outright. When a cell is
    passed, the composed preexec splits after rlimits: it forks, the
    fork-PARENT becomes a PR_SET_CHILD_SUBREAPER sweeper that never
    execs (subprocess sees IT as the child), and the fork-CHILD
    applies Landlock+seccomp and execs the payload. Every orphaned
    descendant of the payload — setsid daemons included — reparents
    to the sweeper, which SIGKILL-sweeps them when the payload exits
    or when the per-run death pipe (``reaper_cell["death_local"].fd``,
    a threading.local slot populated by context.run() before each
    spawn — per-run by construction, so concurrent run() calls on one
    context cannot watch each other's pipes) reaches EOF. The
    sweeper mirrors the payload's exit status (128+N for signals) and
    stays OUTSIDE the Landlock domain, so on scoping-capable kernels
    (ABI >= 6) the payload cannot signal it. The payload re-arms
    PR_SET_PDEATHSIG against the sweeper, so a kill aimed at the
    direct child (subprocess timeout) still takes the payload down.
    The cell is also stamped at build time: ``sweeper_engaged`` (bool)
    — whether ``_reaper_split`` will actually fork a sweeper (it bails
    without libc, post-fork where no stamp can reach the parent, so
    the parent probes the SAME sticky ``_get_libc`` cache the child
    reads) — and ``signal_scoped`` (bool), True only when the sweeper
    exists, a Landlock ruleset engages for the payload AND the kernel
    has signal scoping. context.run() surfaces these as the per-run
    ``teardown_sweep_sweeper_unavailable`` /
    ``teardown_sweep_signal_unscoped`` posture stamps.

    `host_nproc_cap` is the no-user-namespace substitute for the
    prlimit/unshare NPROC containment: on the Landlock-only path the
    child shares the HOST uid, so a flat cap would count the
    operator's unrelated processes. context.py computes
    "current same-uid process count + nproc" in the parent and passes
    the absolute ceiling here; RLIMIT_NPROC then bounds fork-bomb
    growth to the configured headroom instead of leaving it unbounded.
    None (or 0) skips it — the namespace paths keep their stronger
    ns-local accounting.

    `seccomp_block_ns_creation=True` adds the namespace-creation deny
    rules (unshare/clone CLONE_NEW*, setns, clone3→ENOSYS) to the
    seccomp filter — the same set the fork-backend grandchild always
    gets. ONLY safe for the PLAIN subprocess lane, where the payload
    execs directly under this preexec: the unshare-CLI lane installs
    this filter BEFORE exec'ing its own `unshare` bootstrap, which the
    rules would refuse. Nothing a plain-lane payload legitimately
    runs creates namespaces, and namespace creation is kernel attack
    surface (copy_namespaces / nested-userns paths) reachable with no
    capability — so the plain lane closes it too instead of leaving
    it the one lane where unshare(2) still lands in the kernel.

    `seccomp_deny_fd_exec=True` adds the fileless-exec deny rules
    (memfd_create wholesale + execveat AT_EMPTY_PATH — see
    seccomp.py's deny_fd_exec docstring). Threaded by context.py from
    the restrict_reads posture, matching Landlock's EXECUTE
    engagement: the two layers split the class — Landlock scopes
    on-filesystem exec to the read allowlist + writable grants, and
    seccomp refuses the anonymous-inode spellings that Landlock's
    SB_NOUSER exemption can never see.

    `rlimit_report_cell` engages the out-of-band rlimit-degradation
    report (see the module-level block comment above
    ``_RLIMIT_REPORT_TAGS``). The cell carries a ``threading.local``
    under key ``"local"`` whose per-run ``fd`` attribute — set by
    context.run() to a pipe write end right before each plain-lane
    dispatch, cleared after — receives one tag byte per warn-only
    setrlimit failure. Thread-local for the same reason as
    ``reaper_cell["death_local"]``: concurrent run() calls on one
    context must not report into each other's pipe. ``None`` (or an
    unset slot) keeps the historical stderr-warning-only behaviour.

    `seccomp_deny_sysv_ipc=True` adds the SysV IPC family deny
    (shm*/msg*/sem* + the legacy `ipc` multiplexer — see seccomp.py's
    deny_sysv_ipc docstring). Threaded by context.py from the Landlock
    FILESYSTEM-wall engagement, not just restrict_reads: same-UID SysV
    shm carries no path for Landlock to evaluate, so on the shared
    host IPC namespace it is a cross-process write primitive the write
    wall cannot see. `seccomp_deny_fd_exec=True` implies the same deny
    inside the seccomp builder (degraded untrusted lanes keep it even
    if the wall collapsed).
    """
    landlock_fn = None
    # `readable_paths is not None` (not truthiness): an empty list means
    # "reads restricted to writable_paths only" — the MOST restrictive
    # setting — and must engage Landlock. Without readable_paths in this
    # gate, a restrict_reads-only caller (no writable paths, no ports,
    # no connect-deny) silently got no Landlock at all.
    if ((writable_paths or allowed_tcp_ports or deny_all_tcp_connect
         or (seccomp_block_udp and _get_landlock_abi() >= 10)
         or readable_paths is not None)
            and check_landlock_available()):
        effective_paths = list(writable_paths) if writable_paths else []
        landlock_fn = _make_landlock_preexec(effective_paths, allowed_tcp_ports,
                                             readable_paths=readable_paths,
                                             deny_all_tcp_connect=deny_all_tcp_connect,
                                             deny_all_udp=seccomp_block_udp)

    if reaper_cell is not None:
        # Parent-side posture record for the per-run sandbox_info
        # stamp (context.run() reads it as
        # ``teardown_sweep_signal_unscoped``): the sweeper is
        # protected from payload signals only when the payload
        # actually enters a Landlock domain WITH signal scoping
        # (ABI >= 6, kernel 6.12) — the sweeper forks before
        # restrict_self and stays outside the domain. Below ABI 6,
        # or when no Landlock ruleset engages for this preexec at
        # all, a hostile same-UID payload can SIGKILL the sweeper
        # before spawning daemons, leaving only the (env-scrub-able)
        # marker backstop. Computed HERE — the one place that knows
        # whether a ruleset engages — so the stamp can never drift
        # from the engagement predicate above.
        #
        # ``sweeper_engaged``: _reaper_split bails without libc —
        # post-fork, where no cell write can reach the parent — so
        # the parent probes the SAME sticky _get_libc cache the child
        # will read (primed here; failure is cached and never retried
        # in a child, so the two verdicts cannot diverge). Without
        # libc there is no sweeper and no child pdeathsig at all, so
        # ``signal_scoped`` must not claim the sweeper is protected
        # from payload signals either.
        _sweeper_engaged = (sys.platform == "linux"
                            and _get_libc() is not None)
        reaper_cell["sweeper_engaged"] = _sweeper_engaged
        reaper_cell["signal_scoped"] = bool(
            _sweeper_engaged and landlock_fn is not None
            and _get_landlock_abi() >= 6)

    seccomp_fn = (
        _make_seccomp_preexec(seccomp_profile, block_udp=seccomp_block_udp,
                              block_ns_creation=seccomp_block_ns_creation,
                              deny_fd_exec=seccomp_deny_fd_exec,
                              deny_sysv_ipc=seccomp_deny_sysv_ipc)
        if seccomp_profile else None
    )

    pdeathsig_fn = set_pdeathsig()

    def _set_limits() -> None:
        pdeathsig_fn()
        # Tag bytes for the out-of-band degradation report — appended
        # by the warn-only except arms below, flushed to the per-run
        # report fd (when one is armed) before Landlock/seccomp
        # install. The fail-closed RLIMIT_CORE arm never reports here:
        # it os._exit()s with its own dedicated status.
        _degraded_tags = bytearray()
        # Fallbacks below must stay in sync with _DEFAULT_LIMITS. Callers
        # through context.sandbox() always pass the merged effective_limits
        # (DEFAULT + user config + caller overrides) so the fallbacks only
        # matter for tests / direct callers of _make_preexec_fn.
        try:
            _apply_stack_limit(limits.get("stack_mb", _DEFAULT_LIMITS["stack_mb"]))
        except (ValueError, OSError):
            warn_post_fork(b"preexec: requested stack limit could not apply; refusing exec\n")
            raise
        mem = limits.get("memory_mb", _DEFAULT_LIMITS["memory_mb"])
        file_mb = limits.get("max_file_mb", _DEFAULT_LIMITS["max_file_mb"])
        cpu = limits.get("cpu_seconds", _DEFAULT_LIMITS["cpu_seconds"])
        nofile = limits.get("nofile", _DEFAULT_LIMITS["nofile"])

        mem_bytes = mem * 1024 * 1024
        file_bytes = file_mb * 1024 * 1024

        if mem > 0:
            try:
                resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
            except (ValueError, OSError) as exc:
                detail = (b"ValueError" if isinstance(exc, ValueError) else
                          b"errno=%d" % (getattr(exc, "errno", 0) or 0))
                warn_post_fork(
                    b"preexec: RLIMIT_AS setrlimit failed (%s); "
                    b"process may exceed requested virtual-address bound\n"
                    % detail
                )
                _degraded_tags += b"A"
        if file_mb > 0:
            try:
                resource.setrlimit(resource.RLIMIT_FSIZE, (file_bytes, file_bytes))
            except (ValueError, OSError) as exc:
                _errno = getattr(exc, "errno", 0) or 0
                warn_post_fork(
                    b"preexec: RLIMIT_FSIZE setrlimit failed (errno=%d); "
                    b"process may exceed requested max-file-size\n"
                    % _errno
                )
                _degraded_tags += b"F"
        if cpu > 0:
            try:
                # Soft limit 1s before hard limit so the process gets SIGXCPU
                # (catchable, sets resource_exceeded=True) before SIGKILL.
                # With soft==hard, kernel sends both simultaneously and SIGKILL
                # wins — making resource_exceeded permanently False.
                resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 1))
            except (ValueError, OSError) as exc:
                _errno = getattr(exc, "errno", 0) or 0
                warn_post_fork(
                    b"preexec: RLIMIT_CPU setrlimit failed (errno=%d); "
                    b"process may exceed requested CPU-time bound\n"
                    % _errno
                )
                _degraded_tags += b"U"

        if nofile > 0:
            try:
                # Clamp to the inherited hard limit — raising the hard
                # limit needs CAP_SYS_RESOURCE and would fail the whole
                # setrlimit otherwise.
                _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
                eff = nofile if hard == resource.RLIM_INFINITY else min(
                    nofile, hard)
                resource.setrlimit(resource.RLIMIT_NOFILE, (eff, eff))
            except (ValueError, OSError) as exc:
                _errno = getattr(exc, "errno", 0) or 0
                warn_post_fork(
                    b"preexec: RLIMIT_NOFILE setrlimit failed (errno=%d); "
                    b"fd-exhaustion bound not applied\n" % _errno
                )
                _degraded_tags += b"N"
        # Core dumps off. A sandboxed process can read anywhere in the
        # filesystem (Landlock's read-everywhere default covers ~/.ssh,
        # ~/.aws/credentials, API-key files); if the process then crashes
        # with core dumps enabled system-wide (apport/abrt pipes in
        # /proc/sys/kernel/core_pattern, or dumps written to cwd), the
        # dump contains all that loaded memory — turning any crash into a
        # credential-exfiltration primitive. RLIMIT_CORE=0 blocks the dump
        # before the kernel writes it.
        try:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        except (ValueError, OSError) as exc:
            # See block-comment above: without RLIMIT_CORE=0 the kernel
            # may write a core dump that contains the full address-space
            # of a sandboxed process — including ~/.ssh, ~/.aws, or any
            # other secret the process read under Landlock's permissive
            # default read policy. That turns any crash into a
            # credential-exfiltration primitive. The parent has no way
            # to recover from this post-fork, so fail-closed.
            # Per W35.C convention, fail-CLOSED sites use direct
            # os.write(2, ...) + os._exit(N) rather than the
            # warn_post_fork helper (helper is reserved for DiD
            # warn-only sites).
            _errno = getattr(exc, "errno", 0) or 0
            try:
                os.write(
                    2,
                    b"sandbox: preexec: RLIMIT_CORE setrlimit failed "
                    b"(errno=%d), exiting\n" % _errno,
                )
            except OSError:
                pass
            os._exit(SANDBOX_EXIT_RLIMIT_CORE_FAIL)


        # No-namespace teardown sweep (see the reaper_cell docstring):
        # split BEFORE Landlock/seccomp so the sweeper stays outside
        # the restriction domain (payload cannot signal it on Landlock
        # scoping kernels) while the payload gets the full stack.
        if reaper_cell is not None and sys.platform == "linux":
            _reaper_split(reaper_cell)

        # RLIMIT_NPROC ceiling for the no-namespace path — applied
        # AFTER the reaper split so it binds the PAYLOAD only: the
        # sweeper's own fork and kill work must never fail against the
        # cap it is meant to enforce on the payload's tree.
        if host_nproc_cap and host_nproc_cap > 0:
            try:
                _, hard = resource.getrlimit(resource.RLIMIT_NPROC)
                eff = (host_nproc_cap
                       if hard == resource.RLIM_INFINITY
                       else min(host_nproc_cap, hard))
                resource.setrlimit(resource.RLIMIT_NPROC, (eff, eff))
            except (ValueError, OSError) as exc:
                _errno = getattr(exc, "errno", 0) or 0
                warn_post_fork(
                    b"preexec: RLIMIT_NPROC setrlimit failed (errno=%d); "
                    b"fork-bomb bound not applied on the no-namespace "
                    b"path\n" % _errno
                )
                _degraded_tags += b"P"

        # Flush the degradation report BEFORE Landlock/seccomp install
        # (a pipe write needs no filesystem rule today, but the report
        # must not depend on the restriction layers' semantics) and
        # AFTER the reaper split / NPROC arm, so the payload side of
        # the split reports every warn-only failure above. Best-effort:
        # a broken/unset report fd must never abort the exec.
        if rlimit_report_cell is not None and _degraded_tags:
            _report_fd = getattr(rlimit_report_cell["local"], "fd", None)
            if _report_fd is not None:
                try:
                    os.write(_report_fd, bytes(_degraded_tags))
                except OSError:
                    pass

        # Apply Landlock filesystem restrictions after resource limits
        # and ns setup. Seccomp filter is installed LAST so it inherits
        # PR_SET_NO_NEW_PRIVS from Landlock's restrict_self (seccomp
        # requires NO_NEW_PRIVS unless the caller has CAP_SYS_ADMIN).
        if landlock_fn:
            landlock_fn()
        if seccomp_fn:
            seccomp_fn()

    return _set_limits


# ── No-namespace teardown sweeper ───────────────────────────────────
#
# On the Landlock-only path there is no pid namespace to cascade-kill
# the payload's process tree at teardown. The battery-proven escapes:
# a setsid double-fork daemon, a SIGSTOP-parked child, a delayed
# writer surviving a timeout — all outlived run() and kept host access
# (a post-teardown host write included). The sweeper is the pid-
# tracking substitute: PR_SET_CHILD_SUBREAPER makes every orphaned
# descendant reparent to it, so at payload exit (or death-pipe EOF)
# it can enumerate /proc/self/task/<pid>/children and SIGKILL the
# stragglers — stopped processes included (SIGKILL resumes-and-kills).

_PR_SET_CHILD_SUBREAPER = 36
# Grace budget for the kill loop: re-enumerate and re-kill until no
# children remain (a dying daemon may orphan ITS children onto us).
_SWEEP_DEADLINE_S = 3.0
_DEATH_TEARDOWN_EXIT = 137  # 128+SIGKILL shell convention


def _reaper_split(reaper_cell: dict) -> None:
    """Fork inside the preexec: parent becomes the sweeper (never
    returns), child continues to Landlock/seccomp/exec. Post-fork
    safe: os.* + captured module refs only."""
    libc = _get_libc()
    if libc is None:
        return  # no prctl — keep the historic single-process shape
    # Per-run death pipe: read from the calling thread's local slot.
    # The cell dict is shared across every run() on the context; a
    # plain cell key here meant a concurrent run() could overwrite the
    # fd between the parent's assignment and this fork, wiring this
    # run's sweeper to the WRONG run's pipe. The fork preserves the
    # calling thread, so the thread-local read resolves to exactly the
    # fd context.run() set for this spawn. getattr on a fresh local
    # (or a legacy cell without the slot) yields None — sweep-on-exit
    # only, same as the historic no-death-fd shape.
    death_fd = getattr(reaper_cell.get("death_local"), "fd", None)
    # Subreaper BEFORE the fork so no orphan can slip through the
    # window; the payload clears its inherited copy so mid-run
    # orphans reparent to the sweeper, not to the payload.
    libc.prctl(_PR_SET_CHILD_SUBREAPER, 1)
    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore", category=DeprecationWarning,
            message=r".*fork.*may lead to deadlocks.*",
        )
        pid = os.fork()
    if pid == 0:
        # Payload branch. Re-arm PDEATHSIG against the sweeper (the
        # new parent): a kill aimed at the direct child — subprocess
        # timeout kills Popen.pid, which is the sweeper — must take
        # the payload down with it.
        libc.prctl(_PR_SET_CHILD_SUBREAPER, 0)
        libc.prctl(_PR_SET_PDEATHSIG, signal.SIGKILL)
        return
    _sweeper_main(pid, death_fd)  # never returns


def _fallback_fd_sweep_candidates() -> list[int]:
    """Candidate fds (3..bound) for the sweep when ``/proc/self/fd``
    is unlistable.

    Bounded by the NOFILE soft limit, mapped to 4096 when the limit
    is unknown OR unlimited: ``RLIM_INFINITY`` is ``-1`` on Linux, so
    feeding it straight to ``min()`` produced ``range(3, -1)`` — an
    empty range that silently turned the whole fallback sweep into a
    no-op (the inherited subprocess errpipe then stayed open in the
    sweeper, blocking the parent's exec-status read until teardown).
    An unlimited limit carries no usable bound, so it degrades to the
    same 4096 the getrlimit-failure arm uses: high enough to cover
    any realistically inherited descriptor table, low enough that the
    fallback stays a bounded burst of close() calls. The 65536 cap
    guards the other direction — a huge-but-finite soft limit must
    not turn the sweep into millions of syscalls.
    """
    try:
        _max = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    except (ValueError, OSError):
        _max = 4096
    if _max < 0 or _max == resource.RLIM_INFINITY:
        _max = 4096
    return list(range(3, min(int(_max), 65536)))


def _sweeper_main(payload_pid: int, death_fd) -> None:
    # Detach from the parent's stdio pipes so communicate() EOF is
    # governed by the payload tree alone; keep fd 2 for warnings.
    # death_fd is exempt here exactly like in the sweep below: under a
    # daemonised invocation (fds 0/1 already closed when the pipe was
    # created) the death pipe's read end can BE fd 0 or 1, and closing
    # it here silently lost the teardown watch.
    for _fd in (0, 1):
        if death_fd is not None and _fd == death_fd:
            continue
        try:
            os.close(_fd)
        except OSError:
            pass
    # Close everything else we inherited (subprocess errpipe included
    # — holding it would block Popen's exec-status read until the
    # sweeper exits) except the death pipe.
    # Enumerate the actually-open fds: the preexec rlimit step may
    # already have LOWERED the NOFILE soft limit, and lowering it does
    # not invalidate existing descriptors — a pre-existing inheritable
    # fd at/above the reduced limit would survive a range()-based
    # sweep. Fall back to the bounded range when /proc isn't listable.
    try:
        _open = [int(_n) for _n in os.listdir("/proc/self/fd")]
    except (OSError, ValueError):
        _open = _fallback_fd_sweep_candidates()
    for _fd in _open:
        if _fd <= 2 or (death_fd is not None and _fd == death_fd):
            continue
        try:
            os.close(_fd)
        except OSError:
            pass

    poller = None
    if death_fd is not None:
        try:
            poller = select.poll()
            poller.register(death_fd, select.POLLIN)
        except OSError:
            poller = None

    payload_status = None
    teardown = False
    while True:
        # Reap anything that exited — the payload itself or orphans
        # reparented to us (their statuses are discarded; we only
        # track the payload's for exit-code mirroring).
        while True:
            try:
                wpid, wstatus = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                wpid = 0
            except OSError:
                wpid = 0
            if wpid == 0:
                break
            if wpid == payload_pid:
                payload_status = wstatus
        if payload_status is not None:
            break
        if poller is not None:
            try:
                events = poller.poll(50)
            except OSError:
                events = []
            if events:
                # Parent (orchestrator) closed the pipe — teardown or
                # death. Kill the payload and sweep everything.
                teardown = True
                try:
                    os.kill(payload_pid, signal.SIGKILL)
                except OSError:
                    pass
                break
        else:
            time.sleep(0.05)

    # Sweep: SIGKILL every remaining child until none are left or the
    # deadline passes (a dying daemon may orphan its own children
    # onto us — loop, don't single-pass).
    deadline = time.monotonic() + _SWEEP_DEADLINE_S
    swept_any = False
    while time.monotonic() < deadline:
        kids = _reaper_children()
        if not kids:
            break
        for kid in kids:
            swept_any = True
            try:
                os.kill(kid, signal.SIGKILL)
            except OSError:
                pass
        while True:
            try:
                if os.waitpid(-1, os.WNOHANG)[0] == 0:
                    break
            except (ChildProcessError, OSError):
                break
        time.sleep(0.02)
    if swept_any:
        try:
            os.write(2, b"sandbox: teardown sweep killed "
                        b"surviving descendants (no-namespace path)\n")
        except OSError:
            pass

    if teardown or payload_status is None:
        os._exit(_DEATH_TEARDOWN_EXIT)
    if os.WIFSIGNALED(payload_status):
        os._exit(128 + os.WTERMSIG(payload_status))
    os._exit(os.WEXITSTATUS(payload_status))


def _reaper_children() -> list:
    """Live children of this process (post-fork safe: /proc reads)."""
    me = os.getpid()
    try:
        with open(f"/proc/{me}/task/{me}/children", "rb") as f:
            data = f.read()
        return [int(x) for x in data.split()]
    except (OSError, ValueError):
        # CONFIG_PROC_CHILDREN missing — fall back to a /proc scan.
        kids = []
        try:
            for name in os.listdir("/proc"):
                if not name.isdigit():
                    continue
                try:
                    with open(f"/proc/{name}/stat", "rb") as f:
                        fields = f.read().rsplit(b") ", 1)[-1].split()
                    if int(fields[1]) == me:
                        kids.append(int(name))
                except (OSError, ValueError, IndexError):
                    continue
        except OSError:
            pass
        return kids


# ── PR_SET_PDEATHSIG ────────────────────────────────────────────────
#
# For non-sandboxed subprocess calls (git, readelf, codeql, gdb, etc.)
# the death-pipe mechanism in context.py doesn't apply — there is no
# pid-namespace shim watching for orchestrator exit.  If the parent is
# killed (SIGKILL, OOM, crash) while a child runs, the child orphans
# and lives forever.
#
# PR_SET_PDEATHSIG tells the kernel to deliver a signal to this process
# when its parent thread exits.  Unlike the death-pipe, it is cleared
# by setuid exec and by unshare(CLONE_NEWUSER) — which is why the
# sandboxed-spawn path uses the pipe instead.  For plain fork+exec
# without user-ns, PDEATHSIG is reliable.

_PR_SET_PDEATHSIG = 1
_libc = None
# Cached resolution failure: _get_libc's consumers run POST-FORK
# (set_pdeathsig's preexec, _reaper_split), where a re-probe via
# find_library("c") — which can shell out to /sbin/ldconfig — is the
# banned fork-storm pattern. A failed parent-side resolve must
# therefore stick, never retry in a child.
_LIBC_UNAVAILABLE = object()

# ── OOM child scoring ───────────────────────────────────────────────
#
# Analysis children (scanners, builds, r2, gdb, CodeQL, target
# processes) are sacrificial: under memory pressure the kernel should
# kill THEM, never the RAPTOR session that orchestrates them — losing
# one tool invocation costs a retry; losing the session costs the run.
# oom_score_adj=+500 makes every spawned child a strongly preferred
# OOM victim relative to the session (which stays at its inherited
# score). Raising one's own score never needs privilege.
#
# Stickiness is honest, not absolute: an unprivileged child MAY lower
# its score back down to the floor it inherited at fork (only going
# BELOW that floor needs CAP_SYS_RESOURCE — the direction
# test_sandbox_attack_scenarios' oom probe pins). Outside the sandbox
# the stamp is therefore a default that well-behaved tools keep, not
# a boundary against a malicious child; under core.sandbox.run,
# Landlock denies the /proc/self write and the preference does stick
# through the child tree.
#
# Written post-fork/pre-exec, so on the sandboxed path it lands
# BEFORE Landlock restricts /proc writes and is inherited across the
# unshare chain. Silently skipped where /proc/self/oom_score_adj is
# unwritable (locked-down containers) or absent (non-Linux).

_OOM_SCORE_ADJ_PATH = "/proc/self/oom_score_adj"
_OOM_SCORE_ADJ = b"500"


def raise_oom_score_adj() -> None:
    """Mark the calling (child) process as a preferred OOM victim.

    Post-fork safe: raw os.open/os.write only. Never raises — an
    environment that refuses the write just keeps the inherited score.
    """
    try:
        fd = os.open(_OOM_SCORE_ADJ_PATH, os.O_WRONLY)
    except OSError:
        return
    try:
        os.write(fd, _OOM_SCORE_ADJ)
    except OSError:
        pass
    finally:
        os.close(fd)


def _get_libc() -> ctypes.CDLL | None:
    """Resolve libc once, caching failure as well as success.

    Resolution must happen PARENT-SIDE (the ``set_pdeathsig`` factory
    primes it): the consumers run in forked children, where
    ``find_library("c")``'s possible ldconfig shell-out is the banned
    fork-storm pattern. Post-fork calls are pure cache reads.

    ``find_library("c")`` legitimately returns None on hosts without
    ldconfig (musl-shaped); ``dlopen(NULL)`` then exposes the
    already-loaded libc through the process's own namespace — the
    same fallback the probe lanes use. Only when THAT also fails (or
    lacks ``prctl``) is failure cached, and loudly: a silent None
    would disable pdeathsig AND the reaper/subreaper split for every
    subsequent spawn.
    """
    global _libc
    if _libc is _LIBC_UNAVAILABLE:
        return None
    if _libc is None:
        handle: ctypes.CDLL | None = None
        name = ctypes.util.find_library("c")
        if name:
            try:
                handle = ctypes.CDLL(name, use_errno=True)
            except OSError:
                handle = None
        if handle is None:
            try:
                handle = ctypes.CDLL(None, use_errno=True)
                handle.prctl  # noqa: B018 — dlsym check, AttributeError if absent
            except (OSError, AttributeError):
                handle = None
        if handle is None:
            _libc = _LIBC_UNAVAILABLE
            logger.warning(
                "libc unavailable (find_library and dlopen(NULL) both "
                "failed): child pdeathsig and the reaper/subreaper "
                "split are disabled for every spawn in this process"
            )
            return None
        _libc = handle
    return _libc


def set_pdeathsig(sig=signal.SIGKILL):
    """Return a preexec_fn that sets PR_SET_PDEATHSIG on the child.

    Linux-only; returns a no-op on other platforms.  Callers pass this
    to ``subprocess.run(..., preexec_fn=set_pdeathsig())`` so the child
    is killed when the parent dies — no more orphaned git/readelf/gdb.

    Also raises the child's ``oom_score_adj`` to +500 (see the block
    comment above): this helper IS the shared child-preexec for every
    non-sandboxed tool spawn, and both properties serve one doctrine —
    analysis children are sacrificial, the session is not. The
    sandboxed path gets the same score via ``_make_preexec_fn``'s
    composed preexec, which calls this first.
    """
    if sys.platform != "linux":
        return lambda: None

    # Prime the libc cache HERE, in the parent: _apply (and
    # _reaper_split, whose preexec chain is built through this
    # factory) runs post-fork, where a first-time find_library
    # resolution would be the banned fork-storm pattern. After this,
    # every post-fork _get_libc is a cache read.
    _get_libc()

    def _apply() -> None:
        libc = _get_libc()
        if libc is not None:
            libc.prctl(_PR_SET_PDEATHSIG, sig)
        raise_oom_score_adj()

    return _apply
