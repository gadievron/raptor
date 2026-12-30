"""Private process-owning Joern backend for the graph service controller.

Application callers use ``packages.joern.JoernServer`` or ``joern_session``;
only the controller owns this backend's JVM, import and restart lifecycle.
"""

from __future__ import annotations

import base64
import contextlib
import json
import logging
import os
import re
import secrets
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.client import HTTPConnection, HTTPException
from pathlib import Path
from typing import Any, Self, TYPE_CHECKING
from urllib.error import URLError
from urllib.request import ProxyHandler, Request, build_opener

try:
    import httpx as _httpx
except ImportError:
    _httpx = None  # type: ignore[assignment]

from core.analysis._joern_lines import strip_ansi
from core.atomic_fs import rmtree_hardened
from core.run.tmp_ownership import sweep_dead_owner_dirs, write_owner_marker

from .heap_ledger import HeapReservation, reserve_heap_mb
from .netns_forwarder import (
    EXIT_PIDNS_UNSHARE_REFUSED,
    EXIT_PIDNS_WAITER_UNARMED,
)
from .models import JoernMethodSummary, JoernResult, TaintFlow
from .prereqs import _joern_path
from .escaping import escape_scala_string
from .runner import (
    _parse_dark_methods,
    _parse_output,
    _validate_query,
)
from .tunables import JoernTunables

if TYPE_CHECKING:
    from collections.abc import Callable

logger = logging.getLogger(__name__)
_POPEN_TYPE = subprocess.Popen

# Usually well under a minute, but several minutes on a busy computer.
_BOOT_TIMEOUT_S = 600
_BOOT_POLL_INTERVAL_S = 2
_QUERY_TIMEOUT_S = 300
_HEALTH_QUERY = "1+1"
_SHUTDOWN_GRACE_S = 5
_REPL_BRIDGE_NAME = "repl-bridge"
_AUTH_USERNAME = "raptor"

# Per-binary cache for the --server-auth-* capability probe: the probe
# boots a JVM (a few seconds), so pay it once per process per binary.
_AUTH_SUPPORT_CACHE: dict[str, bool] = {}

# Supervisor script that runs the server inside a private network
# namespace behind a unix-domain socket (see netns_forwarder module
# docstring). Stdlib-only, run via sys.executable.
_FORWARDER_SCRIPT = Path(__file__).resolve().parent / "netns_forwarder.py"
_UDS_SOCKET_NAME = "joern.sock"
_NETNS_PROBE_TIMEOUT_S = 30
# Conservative ceiling for the socket path, in BYTES of the
# fsencoded form — the kernel compares those, so one multibyte UTF-8
# TMPDIR character spends its full encoded width (a str character
# count under-counts and admits a path every later bind() refuses).
# Both directions of the value: sun_path is 108 bytes on Linux
# including the NUL, so 107 is the hard usable cap — 100 leaves
# headroom; materially lower would reject workable TMPDIRs and force
# the /tmp fallback needlessly.
_SUN_PATH_MAX_SAFE = 100

# Per-process cache for the netns-tier probe (one python spawn).
_NETNS_PROBE_CACHE: bool | None = None
_NETNS_PROBE_LOCK = threading.Lock()

# Per-process cache for the pidns-tier probe, kept SEPARATE from the
# netns cache: hosts commonly allow unshare(USER|NET) while refusing
# the same single call with CLONE_NEWPID added (LSM policy splits),
# and a runtime pidns refusal must invalidate only this verdict — the
# netns tier keeps working.
_PIDNS_PROBE_CACHE: bool | None = None
_PIDNS_PROBE_LOCK = threading.Lock()

# Budget for the forwarder's achieved-tier report after the server
# answered its first health check. The forwarder writes the report at
# supervision-arm time — long before the JVM answers anything — so a
# ready server whose line has not arrived within this budget has
# effectively reported nothing: read as the weaker tier.
_TIER_REPORT_TIMEOUT_S = 10.0

# Disposable per-boot workspace dirs (see JoernServer.start). Removed
# on stop(); the ownership marker + boot-time sweep below reclaim the
# ones a hard-killed owner leaves behind.
_WORKSPACE_PREFIX = "raptor-joern-ws-"


def _java_option_value(value: str) -> str:
    # Path-value quoting for OpenJDK environment options, not shell or @file
    # quoting. OpenJDK's environment-option parser supports adjacent quoted segments,
    # but does not interpret backslash-escaped quotes like a shell would.
    if any(character.isspace() or character in "\"'" for character in value):
        return '"' + value.replace('"', '"' + "'\"'" + '"') + '"'
    return value


def _private_java_command(binary: str, flags: list[str], arguments: list[str], workspace: str):
    """Run the declared distribution entry point with no argv credential.

    Appending @file to a shell launcher's application arguments is too late:
    Java stops expanding argument files after the main class. Put the complete
    Java invocation in one private argument file instead.
    """
    from .prereqs import _java_path
    launcher = Path(binary).resolve(strict=True)
    with launcher.open(encoding="utf-8") as stream:
        source = stream.read(65537)
    match = re.search(r"^declare -a app_mainclass=\('([A-Za-z_$][\w.$]*)'\)\r?$", source, re.MULTILINE)
    library = launcher.parent.parent / "lib"
    if match is None or len(source) > 65536 or not library.is_dir() or not _java_path():
        raise RuntimeError("Joern distribution does not declare a supported secure Java entry point")
    configured = []
    settings = launcher.parent.parent / "conf" / "application.ini"
    if settings.exists():
        if settings.stat().st_size > 65536:
            raise RuntimeError("Joern application.ini exceeds supported size")
        for line in settings.read_text().splitlines():
            if line.startswith("#"):
                continue
            for word in line.split():
                value = word[2:] if word.startswith("-J") else word
                if not value.startswith(("-D", "-X", "-agentlib:", "-agentpath:", "-javaagent:")):
                    raise RuntimeError("unsupported Joern application.ini option for secure launch")
                configured.append(value)
    command = configured + [flag[2:] if flag.startswith("-J") else flag for flag in flags]
    command += ["-cp", str(library / "*"), match.group(1), *arguments]
    path = Path(workspace) / "server.args"
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        stream.write("\n".join(json.dumps(argument, ensure_ascii=False) for argument in command) + "\n")
    return [_java_path(), "@" + str(path)]


def _new_workspace() -> str:
    """Mint a fresh per-boot workspace dir, stamped with an ownership
    marker so a later boot's sweep can tell dead-owner orphans from
    live servers."""
    from .client import runtime_base
    workdir = tempfile.mkdtemp(prefix=_WORKSPACE_PREFIX, dir=runtime_base())
    try:
        write_owner_marker(workdir)
        return workdir
    except BaseException:
        if not rmtree_hardened(workdir):
            logger.warning("incomplete new workspace cleanup at %r", workdir)
        raise


def sweep_stale_workspaces(exclude: str | None = None) -> list[Path]:
    """Reclaim workspace dirs orphaned by hard-killed servers.

    A workspace can reach hundreds of MB (loaded CPGs, JVM scratch),
    so waiting on the 24 h age-based tmp reaper is too slow — remove
    same-prefix siblings whose recorded owner pid is dead as soon as
    the next server boots. ``exclude`` shields the workspace being
    created for this boot. Never raises (sweep contract in
    core.run.tmp_ownership) — a sweep failure must never block a
    server boot.
    """
    return sweep_dead_owner_dirs(
        _WORKSPACE_PREFIX,
        exclude=Path(exclude) if exclude is not None else None,
    )

# The Joern server only ever listens on 127.0.0.1.  Loopback traffic
# must never route through an HTTP proxy — hosts with HTTP_PROXY set
# (and no localhost NO_PROXY entry) would silently send every query to
# the proxy instead of the server.
_NO_PROXY_OPENER = build_opener(ProxyHandler({}))

# Record / sentinel markers used by the query protocol.  A line
# carrying one is query OUTPUT whose payload embeds scanned-repo text
# (C code routinely contains "error:") — never a compiler diagnostic,
# so the error scan must never read it.
_RECORD_LINE_MARKERS = (
    "JOERN_FLOW:", "JOERN_CALLER:", "JOERN_UNGUARDED:",
    "JOERN_SINK_ARG:", "METHOD_SUMMARY:", "JOERN_GUARD_SUMMARY:",
    "JOERN_FLOWS_START", "JOERN_FLOWS_END", "JOERN_EXISTS:",
    "JOERN_CALLERS_DONE", "JOERN_DARK:", "JOERN_DIAG:",
    # Chunk lines of the oversized-record protocol (flowRecordLines):
    # each fragment is a raw slice of record JSON quoting scanned-repo
    # text, exactly like the classic line it replaces — without this
    # entry a diagnostic-shaped string inside a fragment vetoes the
    # query (_has_scala_error) or reads as a graph swap
    # (_lease_swapped).
    "JOERN_FLOW_PART:",
    # Structural scan records (structural_c.sc / joern_scan phase):
    # hit and error payloads quote scanned-repo code and exception
    # text, so the diagnostic scan must never read them; the sentinels
    # frame the final-expression echo exactly like JOERN_FLOWS_*.
    "JOERN_SCANHIT:", "JOERN_SCANERR:", "JOERN_SCAN_DONE:",
    "JOERN_SCAN_START", "JOERN_SCAN_END",
    # The audit verify channels' sentinel protocol (joern_verify):
    # sentinel payloads quote scanned-repo source — a payload
    # containing a "path:N: error:"-shaped string literal must never
    # veto the query's own evidence via the diagnostic scan.
    "RAPTOR_GD_", "RAPTOR_FLOW_", "RAPTOR_VERIFY_",
)

# Line-anchored compiler-diagnostic shapes: Scala 3 diagnostic headers
# (`-- [E006] ...`, `-- Error: ...`), Scala 2 `path:line: error: ...`,
# and bare `error:` / `Error:` lines, optionally behind the REPL
# prompt.  Mid-line matches are excluded on purpose — free-floating
# "error:" inside otherwise healthy output is content, not a verdict.
_SCALA_ERROR_LINE_RE = re.compile(
    r"^\s*(?:scala>\s*)?"
    r"(?:-- \[E"
    r"|-- Error:"
    r"|[^\s:]\S*:\d+: error:"
    r"|error:"
    r"|Error:)"
)
_RUNTIME_ERROR_LINE_RE = re.compile(
    r"^(?:[A-Za-z_$][\w$]*\.)*[A-Za-z_$][\w$]*(?:Exception|Error)(?::|$)"
)

_RESTARTING_ERROR = (
    "server restarting after stuck query — failing fast "
    "(no Joern evidence for this claim)"
)

# Graph-identity lease (shared-server graph-swap defence). The Joern
# server holds ONE ``cpg`` binding per REPL session, and the lifecycle
# layer shares one server across concurrent RAPTOR sessions: a
# sibling's importCpg silently replaces the graph THIS handle's
# queries run against — evidence-grade taint answers then describe the
# WRONG CODEBASE with no error anywhere (observed live: a raptor-repo
# CPG swapped under a kernel audit's queries). The lease pins graph
# identity: every import declares ``val raptorGraphLease = "<nonce>"``
# in the SAME compilation unit as the import (the REPL is
# single-threaded, so the unit is atomic — no window where the new
# graph carries the old lease), and every query() prepends a
# ``require`` on this handle's nonce. A sibling's import re-declares
# the val, the require fails with the marker below, and the handle
# re-imports its own CPG instead of returning wrong-graph evidence.
_LEASE_MISMATCH = "raptor-graph-lease-mismatch"
_LEASE_VAL = "raptorGraphLease"

# Per-handle cap on lease-triggered re-imports. Two sessions actively
# querying different graphs through one server would otherwise
# re-import forever, each swap-in costing a full CPG deserialise
# (minutes at kernel scale) — an import ping-pong livelock that burns
# the run's whole wall clock making no progress. At the cap the handle
# degrades LOUDLY (every later query fails with the conflict error)
# rather than silently: the operator sees the contention instead of
# paying for it. Higher tolerates more transient overlap (a sibling's
# one-off import) at more re-import cost; lower turns a single benign
# overlap into a dead Joern tier for the run. 3 covers the observed
# benign case (one sibling swapping once, plus margin) without funding
# a livelock.
_LEASE_REIMPORT_CAP = 3

_LEASE_CONFLICT_ERROR = (
    "graph-lease conflict: a concurrent session keeps replacing the "
    "shared Joern server's graph (re-import cap reached) — failing "
    "fast (no Joern evidence for this claim); re-run when the sibling "
    "finishes, or give this run a private server"
)

# Poll interval for taint-layer waiters riding out a restart window
# (see ``_retry_once_after_restart``). Pure polling on existing state —
# no lock a restart could wedge. Smaller burns CPU re-checking a
# minutes-long JVM boot; larger adds dead time between "restart done"
# and "evidence recovered" for every waiting sweep thread.
_RESTART_RETRY_POLL_S = 2.0

# Margin added on top of the restart's CPG re-import timeout when
# deriving the retry deadline. Covers the stop + JVM boot phases that
# precede the re-import. Too short re-loses the evidence the retry
# exists to save (gives up while the CPG is still deserialising); too
# long spends a bounded-wall-clock run's budget waiting on a server
# that may never come back.
_RESTART_RETRY_MARGIN_S = 60.0

# Bounded relaunch-on-death window (see ``ensure_alive``): at most one
# relaunch attempt per this many seconds. A relaunch costs a JVM boot
# + CPG reload (~1-2 min) — retrying faster than this would spend the
# run's wall clock on a server that keeps dying.
_RELAUNCH_COOLDOWN_S = 300.0


def _reap_in_background(proc) -> None:
    """Reap a SIGKILLed child whose exit outlived the foreground grace.

    A killed multi-GB JVM can spend >5s in kernel-side address-space
    teardown before it becomes reapable; ``stop()`` must not block a
    restart on that, but abandoning the handle leaks a zombie for the
    rest of the run. A daemon thread holds the ``wait()`` instead.
    """
    pid = getattr(proc, "pid", None)
    started = time.monotonic()

    def _wait() -> None:
        try:
            proc.wait()
        except Exception:  # noqa: BLE001 — reaper must never raise
            logger.debug("background reap failed for pid %s", pid,
                         exc_info=True)
            return
        logger.info(
            "Joern server (pid %s) reaped %.1fs after SIGKILL",
            pid, time.monotonic() - started,
        )

    threading.Thread(
        target=_wait, name=f"joern-reaper-{pid}", daemon=True,
    ).start()


# Byte ceiling for one query-sync response body, shared by all three
# transports. The query emitters carry per-traversal .take caps, but
# the echo SIZE is ultimately hostile-CPG-influenced (method lists,
# code snippets scale with the analysed input) — the same class
# health_check already caps at 1 MiB for its tiny reply. 64 MiB is
# far above any legitimate flow batch; an over-limit response is
# refused (None + classification) without materialising the rest.
_MAX_RESPONSE_BYTES = 64 * 1024 * 1024


# Bounded wait for the surviving-members escalation in
# ``_ensure_group_dead``: long enough for a TERM-honouring member to
# exit, short enough that a wedged JVM (TERM caught, shutdown hook
# blocked behind the stuck query) reaches SIGKILL without stalling
# the recovery it rides on.
_GROUP_KILL_GRACE_S = 5.0

# Per-phase wait for ``stop_fast``'s TERM → KILL ladder. The caller is
# a FORCED-exit path (SIGTERM grace already expired, or a second TERM)
# whose remaining latency budget is small: worst case is two bounded
# waits (TERM phase + KILL phase), so total added exit latency is
# ~2×this value. Trade-off, both directions: shorter (<~1s) gives a
# TERM-honouring JVM no time to run its shutdown hook, so every forced
# exit pays a SIGKILL (and the kernel-side address-space teardown of a
# multi-GB heap that follows); longer inflates the forced-exit stall —
# the operator/supervisor has already waited out the salvage grace,
# and each extra second here delays the process exit they demanded.
# 3s keeps the worst case ≈6s, under the ~8s forced-exit budget.
_FORCED_EXIT_KILL_GRACE_S = 3.0


def _pgid_alive(pgid: int | None) -> bool:
    """True while ANY member of *pgid* is actually RUNNING.

    A process group outlives its leader for as long as it has
    members — exactly the state a leader-only wait cannot see.
    ``killpg(pgid, 0)`` is the membership probe (a PermissionError
    still means "somebody is there"), but it also counts zombies:
    an already-killed member awaiting its parent's reap holds no
    memory and needs no further signal, so a positive probe is
    confirmed against procfs state before it reads as alive.
    """
    if not pgid or pgid <= 0:
        return False
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    try:
        entries = os.scandir("/proc")
    except OSError:
        # No procfs — accept the coarse killpg answer.
        return True
    with entries:
        for entry in entries:
            if not entry.name.isdigit():
                continue
            try:
                if os.getpgid(int(entry.name)) != pgid:
                    continue
                stat = Path(f"/proc/{entry.name}/stat").read_text()
                if stat.rsplit(")", 1)[-1].split()[0] != "Z":
                    return True
            except (OSError, ValueError, IndexError):
                continue
    return False


def _group_kill_corroborated(
    pgid: int,
    member_anchor: tuple[int | None, int | None] | None,
    *, strict_identity: bool = False,
) -> bool:
    """Does anything in *pgid* corroborate as OUR Joern server?

    The escalation ladder below signals a pgid recorded at SPAWN
    time; between the recording and a late escalation the whole group
    can die and the leader pid be recycled into an innocent same-uid
    group — the exact class the codebase's incarnation machinery
    (``_proc_starttime`` anchors, lifecycle's anchored member kill)
    exists for, which the escalation never consulted. Corroboration,
    strongest first:

    * member anchor — the boot-recorded ``(pid, starttime)`` pair
      still matches a live member of this group (starttime is
      assigned once per incarnation; a recycled pid cannot match);
    * comm shape — some live member's comm names java/joern (same
      fallback tier as ``_pid_is_our_server``; a same-uid stranger
      JVM inside a recycled group id remains a documented residual);
    * no procfs — accept the coarse killpg answer, exactly the
      pre-corroboration behaviour (off-Linux).

    Nothing corroborates → False; the caller refuses loudly instead
    of escalating into an unverified group.
    """
    if member_anchor is not None:
        pid, starttime = member_anchor
        if (isinstance(pid, int) and not isinstance(pid, bool) and pid > 0
                and starttime is not None
                and _proc_starttime(pid) == starttime):
            try:
                if os.getpgid(pid) == pgid:
                    return True
            except OSError:
                pass
    if strict_identity:
        return False
    try:
        entries = os.scandir("/proc")
    except OSError:
        return True
    with entries:
        for entry in entries:
            if not entry.name.isdigit():
                continue
            try:
                if os.getpgid(int(entry.name)) != pgid:
                    continue
                comm = Path(f"/proc/{entry.name}/comm").read_text(
                    encoding="utf-8", errors="replace",
                ).strip().lower()
            except OSError:
                continue
            if "java" in comm or "joern" in comm:
                return True
    return False


def _ensure_group_dead(
    pgid: int | None,
    *,
    label: str = "",
    grace_s: float | None = None,
    member_anchor: tuple[int | None, int | None] | None = None,
    corroborated: bool = False,
    strict_identity: bool = False,
) -> bool:
    """Verify the server's whole process GROUP is dead; escalate if not.

    The stop ladder's waits observe only the LEADER: on the strong
    tier that is the netns forwarder, and a JVM member survives it on
    several paths — a forwarder that died first reaps instantly and
    skips the SIGKILL branch, a non-parent handle fabricates an exit
    on ECHILD, and the leader-gated killpg fallback degrades to a
    wrapper-only terminate(). Survivors get TERM → bounded wait →
    SIGKILL → bounded wait, with a loud log either way. Returns True
    when the group is empty at exit. Never raises.

    Only ever called with a pgid this process recorded at spawn time;
    the own-group guard keeps a corrupted value from killing the
    caller's own session, and the escalation additionally requires
    the surviving group to CORROBORATE as ours (see
    ``_group_kill_corroborated``) — a spawn-time pgid whose every
    member died can be recycled into an innocent same-uid group by
    the time a late escalation fires. ``member_anchor`` is the
    boot-recorded JVM ``(pid, starttime)`` pair when the caller has
    one; ``corroborated=True`` asserts identity by other means (a
    still-unreaped ``Popen`` leader, whose pid cannot be recycled).
    """
    # Shape guard before any arithmetic: pgid reaches here from
    # process handles and lifecycle state files (``_proc.pid`` on a
    # test double, a corrupt state record), so int-ness is not
    # statically guaranteed — and ``<=`` on a non-int would raise,
    # breaking the never-raises contract. bool is rejected too:
    # ``True`` would otherwise read as pgid 1. A refused shape is
    # nothing verifiable to kill; report the group dead so cleanup
    # proceeds.
    if not isinstance(pgid, int) or isinstance(pgid, bool):
        return True
    # pgid 1 is refused alongside <= 0: killpg(1, sig) is kill(-1, sig)
    # at the kernel — a broadcast to every process this uid can signal,
    # and pid 1 even passes an "is its own group leader" check. A real
    # spawn-recorded pgid is always > 1 (it is a Popen child's pid), so
    # nothing legitimate is lost by the wider refusal.
    if pgid <= 1:
        return True
    try:
        if pgid == os.getpgrp():
            return False
    except OSError:
        return False
    if not _pgid_alive(pgid):
        return True
    grace = _GROUP_KILL_GRACE_S if grace_s is None else grace_s
    tag = label or f"pgid {pgid}"
    if not corroborated and not _group_kill_corroborated(
        pgid, member_anchor, strict_identity=strict_identity,
    ):
        logger.warning(
            "Joern server process group (%s) survived stop but NO "
            "member corroborates as the recorded server (pid "
            "recycled into an unrelated group?) — refusing the "
            "SIGTERM/SIGKILL escalation; anything genuinely ours "
            "is leaked, loudly, instead of killing a stranger",
            tag,
        )
        return False
    logger.warning(
        "Joern server process group survived stop (%s) — escalating",
        tag,
    )
    try:
        with contextlib.suppress(OSError):
            os.killpg(pgid, signal.SIGTERM)
        deadline = time.monotonic() + grace
        while time.monotonic() < deadline:
            if not _pgid_alive(pgid):
                return True
            time.sleep(0.1)
        with contextlib.suppress(OSError):
            os.killpg(pgid, signal.SIGKILL)
        deadline = time.monotonic() + grace
        while time.monotonic() < deadline:
            if not _pgid_alive(pgid):
                logger.info(
                    "Joern server process group (%s) killed after "
                    "escalation", tag,
                )
                return True
            time.sleep(0.1)
    except Exception:  # noqa: BLE001 — cleanup must never break the caller
        logger.debug("group kill escalation failed (%s)", tag,
                     exc_info=True)
    alive = _pgid_alive(pgid)
    if alive:
        logger.warning(
            "Joern server process group (%s) STILL alive after "
            "SIGKILL escalation — likely uninterruptible teardown; "
            "not blocking recovery on it", tag,
        )
    return not alive


def _proc_starttime(pid: int) -> int | None:
    """``/proc/<pid>/stat`` field 22 — starttime, clock ticks since boot.

    The (pid, starttime) pair names one process INCARNATION: the
    kernel assigns starttime once, at fork, so a recycled pid carries
    a different starttime and a recorded pair that still matches
    proves the recorded process — not a stranger that inherited its
    pid — is the one about to be signalled. Parsed after the last
    ``)`` because comm (field 2) may itself contain spaces and
    parentheses. None off-Linux and on any read/parse failure.
    """
    if sys.platform == "darwin":
        from .heap_ledger import _pid_starttime
        return _pid_starttime(pid)
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(
            encoding="ascii", errors="replace",
        )
        return int(stat.rsplit(")", 1)[-1].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def _find_jvm_member(pgid: int | None) -> tuple[int, int, str] | None:
    """Locate the sole JVM member of *pgid*, excluding the leader.

    Boot-time derivation for the lifecycle state file's member
    anchor: the spawned leader — the netns forwarder (strong tier) or
    the joern launcher wrapper, whose pid IS the group id
    (``start_new_session=True``) — is excluded; the JVM itself is a
    descendant this process never holds a handle on, so it is
    recovered from the process tree via the spawn-time group id.
    Returns ``(pid, starttime, comm)``, or None when procfs is
    unavailable or the java-comm member is not unambiguous (zero or
    several candidates, or one racing its own exit) — fail-safe:
    callers simply record no anchor and the kill path keeps its
    refuse-by-default behaviour.
    """
    if not isinstance(pgid, int) or isinstance(pgid, bool) or pgid <= 0:
        return None
    try:
        entries = os.scandir("/proc")
    except OSError:
        return None
    candidates: list[tuple[int, int, str]] = []
    with entries:
        for entry in entries:
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            if pid == pgid:
                continue
            try:
                if os.getpgid(pid) != pgid:
                    continue
                comm = Path(f"/proc/{pid}/comm").read_text(
                    encoding="utf-8", errors="replace",
                ).strip()
            except OSError:
                continue
            if "java" not in comm.lower():
                continue
            starttime = _proc_starttime(pid)
            if starttime is None:
                continue
            candidates.append((pid, starttime, comm))
    if len(candidates) != 1:
        return None
    return candidates[0]


def _has_scala_error(stdout: str) -> bool:
    """Detect Scala compilation errors in stdout.

    The Joern REPL returns success=True even when the Scala compiler
    emits errors. The error text appears in stdout with ANSI codes.

    Scans the FULL output line by line: the REPL echoes the submitted
    script before the compiler diagnostics, so a long batch script
    pushed the ``-- [E`` marker past a fixed 2000-byte prefix window
    and the failed query read as a successful zero-flow ("no taint")
    result.  Record/sentinel lines are excluded and only line-anchored
    diagnostic shapes count: record payloads reproduce the SCANNED
    repo's own strings, and a substring scan let a returned code
    snippet containing "error:" (routine C error handling) veto the
    whole query's evidence.
    """
    if not stdout:
        return False
    for raw_line in stdout.splitlines():
        line = strip_ansi(raw_line)
        if line.lstrip().startswith(_RECORD_LINE_MARKERS):
            continue
        if _SCALA_ERROR_LINE_RE.match(line) or _RUNTIME_ERROR_LINE_RE.match(line.lstrip()):
            return True
    return False


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _jvm_gc_flags() -> list[str]:
    """GC tuning flags adapted to the host JDK and Joern launcher.

    Newer joern-cli launchers (>= ~4.0.6xx) hardcode ``-XX:+UseG1GC``
    ahead of caller flags, so selecting ZGC alone dies with "Multiple
    garbage collectors selected" — explicitly disable G1 first (later
    ``-XX`` flags win).  ``ZGenerational`` exists only on JDK 21-23:
    JDK 24 removed the flag (ZGC is generational-only there).
    """
    from .prereqs import _java_version

    flags = ["-J-XX:-UseG1GC", "-J-XX:+UseZGC"]
    jdk = _java_version()
    if jdk is not None and 21 <= jdk < 24:
        flags.append("-J-XX:+ZGenerational")
    if jdk is not None and jdk >= 25:
        # JEP 519 (product in 25): 4-byte object headers. CPGs are
        # node/edge-dense — per-object savings compound on exactly
        # this workload. Verified compatible with the joern launcher
        # on this JDK; the flag-set retry below is the safety net
        # for JVMs that reject it.
        flags.append("-J-XX:+UseCompactObjectHeaders")
    flags.append("-J-XX:+UseStringDeduplication")
    return flags


def _repl_bridge_path() -> str | None:
    """Resolve repl-bridge — the real Joern server binary.

    The ``joern`` wrapper script may be a thin shell shim that
    doesn't pass ``--server`` through.  ``repl-bridge`` in the same
    directory as ``joern-cli`` is the actual JVM launcher.
    """
    joern = _joern_path()
    if joern is None:
        return None
    joern_dir = Path(joern).resolve().parent
    # Location moved across joern releases: next to the joern wrapper
    # in older builds, under bin/ in 4.x.
    for bridge in (joern_dir / _REPL_BRIDGE_NAME,
                   joern_dir / "bin" / _REPL_BRIDGE_NAME):
        if bridge.exists():
            return str(bridge)
    import shutil
    return shutil.which(_REPL_BRIDGE_NAME)


def _probe_environment():
    from core.config import RaptorConfig
    from .client import runtime_base
    environment = RaptorConfig.get_safe_env()
    environment["TMPDIR"] = str(runtime_base())
    return environment


def _netns_isolation_available() -> bool:
    """Probe whether the private-netns tier can engage on this host.

    Runs the forwarder's ``--self-probe`` (unshare into user+net
    namespaces, identity uid map, loopback up, TCP round-trip,
    unix-socket bind) in a subprocess — the exact mechanism a real
    boot uses, mirroring the sandbox's probe-the-actual-flag-set
    doctrine (``core.sandbox.probes.check_unshare_engages``). Cached
    per process; the probe costs one interpreter spawn.
    """
    global _NETNS_PROBE_CACHE
    with _NETNS_PROBE_LOCK:
        if _NETNS_PROBE_CACHE is not None:
            return _NETNS_PROBE_CACHE
        try:
            proc = subprocess.run(
                [sys.executable, str(_FORWARDER_SCRIPT), "--self-probe"],
                capture_output=True,
                text=True,
                timeout=_NETNS_PROBE_TIMEOUT_S,
                env=_probe_environment(),
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError, ValueError) as e:
            # Probe INFRASTRUCTURE failure (timeout under load, or a
            # test double on subprocess) — not a kernel verdict. Fall
            # back for this boot but do NOT cache, mirroring
            # core.sandbox.probes.check_unshare_engages.
            logger.debug("joern netns self-probe could not run: %s", e)
            return False
        ok = proc.returncode == 0
        if not ok:
            logger.debug(
                "joern netns self-probe failed: %s",
                (proc.stderr or "").strip()[:500],
            )
        _NETNS_PROBE_CACHE = ok
        return ok


def _pidns_supervision_available() -> bool:
    """Probe whether the pid-namespace supervision tier can engage.

    Runs the forwarder's ``--self-probe-pidns`` (the netns probe's
    mechanism plus ``CLONE_NEWPID`` in the same single unshare call,
    an in-namespace PID-1 check, a PDEATHSIG arm, and an in-namespace
    thread-creation check) in a subprocess — the exact mechanism a
    real ``--pidns`` boot uses. Cached per process; infrastructure
    failures fall back for this boot without caching, mirroring
    :func:`_netns_isolation_available`.
    """
    global _PIDNS_PROBE_CACHE
    with _PIDNS_PROBE_LOCK:
        if _PIDNS_PROBE_CACHE is not None:
            return _PIDNS_PROBE_CACHE
        try:
            proc = subprocess.run(
                [sys.executable, str(_FORWARDER_SCRIPT),
                 "--self-probe-pidns"],
                capture_output=True,
                text=True,
                timeout=_NETNS_PROBE_TIMEOUT_S,
                env=_probe_environment(),
                check=False,
            )
        except (subprocess.TimeoutExpired, OSError, ValueError) as e:
            # Probe INFRASTRUCTURE failure — not a kernel verdict.
            logger.debug("joern pidns self-probe could not run: %s", e)
            return False
        ok = proc.returncode == 0
        if not ok:
            logger.debug(
                "joern pidns self-probe failed: %s",
                (proc.stderr or "").strip()[:500],
            )
        _PIDNS_PROBE_CACHE = ok
        return ok


def _invalidate_pidns_probe() -> None:
    """Flip the cached pidns verdict to refused.

    Called when a ``--pidns`` boot is refused at runtime after a
    positive probe (host policy raced us): later boots in this
    process must pick the achievable tier directly instead of paying
    a refusal + relaunch each time.
    """
    global _PIDNS_PROBE_CACHE
    with _PIDNS_PROBE_LOCK:
        _PIDNS_PROBE_CACHE = False


def _read_achieved_tier(
    ready_r: int, timeout_s: float = _TIER_REPORT_TIMEOUT_S,
) -> str:
    """Read the forwarder's ACHIEVED-tier report from *ready_r*.

    The forwarder reports the supervision tier it actually
    established (``supervision_tier=pidns|group``); the caller records
    only that — never the flag it passed. A missing, truncated, or
    garbled report reads as ``"group"``: the safe direction, since a
    misstamped ``pidns`` would route later kills down the short path
    with the safety net absent (a leaked JVM presented as
    impossible), while a mis-read ``group`` merely keeps the full
    degraded kill ladder engaged.
    """
    deadline = time.monotonic() + timeout_s
    buf = b""
    poller = select.poll()
    poller.register(ready_r, select.POLLIN)
    while b"\n" not in buf:
        remaining_ms = (deadline - time.monotonic()) * 1000
        if remaining_ms <= 0 or not poller.poll(remaining_ms):
            break
        try:
            chunk = os.read(ready_r, 256)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
    if buf.split(b"\n", 1)[0].strip() == b"supervision_tier=pidns":
        return "pidns"
    return "group"


def _make_uds_dir() -> str:
    """Keep the selected private base even when the socket path is long.

    Linux uses a pinned descriptor-relative procfs address. Other platforms
    refuse paths beyond their kernel limit instead of choosing public /tmp.
    """
    from .client import runtime_base
    d = tempfile.mkdtemp(prefix="raptor-joern-uds-", dir=runtime_base())
    # Bytes, not characters — see the rationale at _SUN_PATH_MAX_SAFE.
    sock_bytes = len(os.fsencode(os.path.join(d, _UDS_SOCKET_NAME)))
    if sock_bytes <= _SUN_PATH_MAX_SAFE:
        return d
    if sys.platform == "linux":
        # Both listener and client use a pinned procfs directory alias.
        return d
    rmtree_hardened(d)
    raise ValueError("Joern socket path is too long; select a shorter private TMPDIR")


class _UnixHTTPConnection(HTTPConnection):
    """``http.client`` connection that dials a unix-domain socket.

    Used on the private-netns tier: the Joern server's TCP port only
    exists inside the namespace, so clients reach it through the
    forwarder's unix socket. Everything above the transport —
    request/response framing, the Authorization header, timeouts — is
    stock ``http.client``.
    """

    def __init__(self, socket_path: str, timeout: float) -> None:
        super().__init__("127.0.0.1", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            from .unix_socket import socket_address
            with socket_address(self._socket_path) as address:
                sock.connect(address)
        except BaseException:
            sock.close()
            raise
        self.sock = sock


def _guard_read_args(extra=()) -> list[str]:
    """What a guarded Joern process may read: the system, its installation, *extra*.

    The guard takes this list as it is, so a folder that leads to the models
    config or a signing key is refused here (``ConfigLocationError``).
    """
    from core.security.config_location import refuse_credential_grant
    from .prereqs import joern_tool_paths
    arguments: list[str] = []
    readable_paths = ["/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc",
                     "/sys", "/proc/cpuinfo", "/proc/meminfo", "/proc/stat",
                     *joern_tool_paths(), *extra]
    readable_paths = [path for path in readable_paths if Path(path).exists()]
    refuse_credential_grant(readable_paths)
    for readable in readable_paths:
        arguments.extend(["--read", readable])
    return arguments


def run_guarded_probe(command: list[str], environment: dict[str, str]):
    """Run a ``--help`` or ``--version`` call under the server's own guard.

    It reads the installation only and writes a private folder that is removed
    afterwards. Where the guard cannot engage the call fails: the persistent
    server could not start there either.
    """
    from .client import runtime_base
    with tempfile.TemporaryDirectory(prefix="raptor-joern-probe-", dir=runtime_base()) as scratch:
        return subprocess.run(
            [sys.executable, "-I", str(Path(__file__).with_name("worker_guard.py")),
             "--write", scratch, *_guard_read_args(), "--", *command],
            capture_output=True, text=True, timeout=60, check=False,
            env=environment, cwd=scratch,
        )


def _server_auth_supported(binary: str) -> bool:
    """Probe whether the launcher accepts ``--server-auth-*`` flags.

    Checks the ``--help`` output rather than trial-booting a server.
    Every joern release RAPTOR supports carries the flags, but an
    unexpected install must fail closed — the caller refuses to start
    an unauthenticated server when this returns False.
    """
    cached = _AUTH_SUPPORT_CACHE.get(binary)
    if cached is not None:
        return cached
    try:
        # NativePackager launchers need the same selected JDK as the actual
        # server. The safe environment strips JAVA_HOME, and Homebrew's outer
        # wrapper (which normally supplies it) has already been resolved away.
        from .prereqs import _java_path, _jdk_home
        environment = _probe_environment()
        java = _java_path()
        if java:
            environment["JAVACMD"] = java
            home = _jdk_home(java)
            if home is not None:
                environment["JAVA_HOME"] = str(home)
        proc = run_guarded_probe([binary, "--help"], environment)
        supported = "--server-auth-username" in (
            (proc.stdout or "") + (proc.stderr or "")
        )
    except (subprocess.TimeoutExpired, OSError):
        supported = False
    _AUTH_SUPPORT_CACHE[binary] = supported
    return supported


def _signal_owned_group(process, signum):
    """Keep Popen's reap lock across signal delivery so its PID cannot recycle.

    Never block behind a wait(): shutdown can retain resources if another
    reaper owns the handle. Cancellation retries while its request is active.
    """
    if not isinstance(process, _POPEN_TYPE) or process.pid <= 1:
        return False
    lock = process._waitpid_lock
    if not lock.acquire(blocking=False):
        return False
    try:
        if process.returncode is not None:
            return False
        with contextlib.suppress(ProcessLookupError):
            if os.getpgid(process.pid) == process.pid:
                os.killpg(process.pid, signum)
            else:
                os.kill(process.pid, signum)
        return True
    finally:
        lock.release()


def _managed_group_stopped(process, pgid):
    # While the leader is unreaped, its wait lock pins the group identity.
    # Once reaped, only observe: a numeric PGID or Java comm is not authority
    # to signal a group that could now belong to somebody else.
    if isinstance(process, _POPEN_TYPE) and process._waitpid_lock.acquire(blocking=False):
        try:
            if process.returncode is None:
                return _ensure_group_dead(pgid, corroborated=True, strict_identity=True)
        finally:
            process._waitpid_lock.release()
    deadline = time.monotonic() + _GROUP_KILL_GRACE_S
    while _pgid_alive(pgid):
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)
    return True


class JoernServer:
    """Manages a persistent ``joern --server`` process.

    The server listens on 127.0.0.1 with a random port.  Queries
    are submitted via ``POST /query-sync`` and return synchronously.

    This is the private process-owning backend. Public callers use
    ``packages.joern.JoernServer`` (a graph-bound lease client), not this
    class. Controller-created workers require filesystem and syscall
    confinement before Java starts. Raw internal/testing instances retain
    the historical unconfined mode when ``confined=False``.

    The preferred Linux transport is a private network namespace behind
    a Unix socket in a private directory. When namespaces are unavailable,
    the worker uses authenticated host-loopback TCP. Confined workers keep
    the full Java invocation in a mode-0600 argument file, including the
    per-boot credential, so process arguments do not expose that secret.
    Endpoint access remains a trusted same-user interface.

    If the installed joern does not support the auth flags,
    ``start()`` raises rather than exposing an unauthenticated
    server; callers fall back to the subprocess-per-query runner.
    """

    # Class-level default so ``__del__`` → ``stop()`` never raises
    # AttributeError on an instance whose ``__init__`` did not run to
    # the ``_proc`` assignment: a bad-signature ``TypeError`` fires
    # before the body executes at all, and tests build bare instances
    # via ``__new__``. ``stop()`` early-returns on None, so teardown
    # of such an instance is a no-op instead of an unraisable.
    _confined: bool = False
    _proc: subprocess.Popen | None = None
    # Same bare-instance safety for the strong-tier socket state:
    # ``stop()`` and ``health_check()`` consult these.
    _uds_path: str | None = None
    _uds_dir: str | None = None
    # ... and for the boot-derived JVM member anchor used by owned
    # process-group teardown. External endpoints never own that group.
    _member_pid: int | None = None
    _member_starttime: int | None = None
    _member_comm: str | None = None
    # ... and for the heap admission grant ``stop()`` releases.
    _heap_reservation: HeapReservation | None = None
    # ... and for the forwarder orphan-idle override (read on the
    # start() path; bare instances must not AttributeError there).
    _orphan_idle_ttl_s: float | None = None
    # ... and for the ACHIEVED supervision tier ("pidns" only when the
    # forwarder reported it — never the requested flag). Bare
    # instances, reuse handles, and pre-tier records read as "group":
    # the safe direction, keeping the full degraded kill ladder
    # engaged. The refusal reason feeds the per-boot posture log.
    _supervision_tier: str = "group"
    _tier_refusal_reason: str | None = None

    def __init__(
        self,
        *,
        heap_mb: int | None = None,
        heap_is_derived: bool = False,
        boot_timeout_s: int = _BOOT_TIMEOUT_S,
        query_timeout_s: int = _QUERY_TIMEOUT_S,
        orphan_idle_ttl_s: float | None = None,
        confined: bool = False,
        graph_read_paths: tuple[str, ...] = (),
    ) -> None:
        self._heap_mb = heap_mb
        self._external_endpoint = False
        self._confined = confined
        self._graph_read_paths = graph_read_paths
        self._stderr_tail = bytearray()
        self._heap_is_derived = heap_is_derived
        # Host-global heap admission grant (see
        # ``packages.joern.heap_ledger``). Held from start() until
        # stop(); reuse handles (``connect_existing``) never hold one
        # — the booting process registered the JVM, and the row is
        # rebound to the JVM member itself so it survives the booter.
        self._heap_reservation: HeapReservation | None = None
        self._boot_timeout_s = boot_timeout_s
        self._query_timeout_s = query_timeout_s
        # Forwarder orphan-idle horizon override (strong tier only):
        # None keeps the forwarder's own default, which matches the
        # lifecycle warm-handoff staleness horizon. A caller whose
        # server is NOT lifecycle-recorded (run-private: no state
        # file, never re-acquirable) passes a short value so an
        # orphaned pair is reaped in minutes, not the warm-handoff
        # hours.
        self._orphan_idle_ttl_s = orphan_idle_ttl_s
        self._port: int | None = None
        self._proc: subprocess.Popen | None = None
        # Process-group id recorded at spawn time (Popen used
        # start_new_session=True, so the child leads a fresh group
        # whose id equals its pid). Kept SEPARATELY from ``_proc``:
        # stop() must be able to address the group even after the
        # leader itself died and was reaped — ``getpgid`` on the dead
        # leader fails, and on the strong tier the leader is only the
        # netns forwarder while the JVM member lives on.
        self._pgid: int | None = None
        # JVM MEMBER identity anchor, derived from the process tree
        # once the server is ready (see ``_find_jvm_member``): the
        # leader above can die mid-stop while the JVM member lives
        # on, and a live member whose /proc starttime still matches
        # is the only pid-reuse-safe thing left to signal.
        self._member_pid: int | None = None
        self._member_starttime: int | None = None
        self._member_comm: str | None = None
        self._base_url: str | None = None
        self._cpg_loaded = False
        self._cpg_path: Path | None = None
        self._last_import_timeout: int | None = None
        # Per-THREAD post-failure classification (see the
        # _last_post_error property): sweep threads share this
        # instance, and instance-level state let a concurrent query's
        # entry-reset clobber a sibling's genuine timeout
        # classification — the stuck-REPL restart was then skipped
        # and the error text cross-attributed.
        self._post_error_local = threading.local()
        # Serialises start(): two threads passing the `_proc is None`
        # guard together would both spawn JVMs (both reserving heap),
        # and the second `_proc` assignment would orphan the first JVM
        # with no handle left to stop it. Every in-repo caller is
        # already serialized, but JoernServer is the public
        # process-owning class — the single-boot contract belongs here.
        self._start_lock = threading.Lock()
        self._restart_lock = threading.Lock()
        # Set while a restart is in progress so concurrent queries
        # fail fast instead of posting into a dead/booting server
        # (each such post would block for its full timeout).
        self._restarting = threading.Event()
        # Monotonic timestamp of the last relaunch-on-death attempt
        # (``ensure_alive``); None = never attempted. NOT 0.0: on
        # Linux ``time.monotonic()`` is seconds since boot, so on a
        # freshly booted host (CI runners, just-rebooted operator
        # boxes) ``now - 0.0 < cooldown`` held for the first five
        # minutes of uptime and the FIRST relaunch attempt was
        # silently refused.
        self._relaunch_last_attempt: float | None = None
        self._workdir: str | None = None
        self._auth_user: str | None = None
        self._auth_password: str | None = None
        # Achieved supervision tier for the CURRENT boot (see the
        # class-level default above); (re)stamped per boot attempt.
        self._supervision_tier: str = "group"
        self._tier_refusal_reason: str | None = None
        # Strong-tier state: the unix socket clients dial instead of
        # TCP, and its parent directory (owned by the process that
        # booted the server; None on the fallback tier and on
        # lifecycle-reuse handles).
        self._uds_path: str | None = None
        self._uds_dir: str | None = None
        # Learned FlowSemantic rows (packages.joern.semantics), applied
        # to the dataflow EngineContext of the tiered sweep and batch
        # taint queries. Instance-level: semantics describe the loaded
        # CPG's project.
        self._flow_semantics: list[Any] = []
        # Source tree loaded via ``import_code`` (None when the CPG
        # came from ``import_cpg``). ``restart()`` re-imports from
        # whichever of ``_cpg_path`` / ``_code_path`` is set — without
        # it a stuck-query restart brought an importCode session back
        # CPG-less while ensure_alive reported healthy.
        self._code_path: Path | None = None
        # Lineage token attached by packages.joern.lifecycle at
        # acquire time (None for privately booted servers): names the
        # borrower token associated with a managed client, so release-time
        # bookkeeping can refuse to touch a record that a concurrent
        # session replaced.
        self._lifecycle_token: str | None = None
        # Counts successful CPG loads (import_cpg / import_code, the
        # restart() re-import included). Consumers key per-graph memos
        # on it: entries computed against load N describe a graph that
        # no longer exists at load N+1 — a probe answered during a
        # restart window would otherwise stay memoised (as None)
        # across the recovery and silently remove its lane for the
        # rest of the run.
        self._cpg_load_epoch: int = 0
        # Graph-identity lease nonce for the graph THIS handle
        # imported (see the _LEASE_* constants). None until the first
        # successful import — pre-lease servers (a lifecycle-reused
        # server whose graph an OLD RAPTOR imported) run unguarded,
        # exactly today's behaviour.
        self._graph_lease: str | None = None
        # Lease-triggered re-imports consumed (cap:
        # _LEASE_REIMPORT_CAP) and the exhausted marker that fails
        # every later query fast instead of funding an import
        # ping-pong against a live sibling.
        self._lease_reimports: int = 0
        self._lease_exhausted = False
        # Serialises lease recovery across this process's sweep
        # threads: N threads observing the same swap must pay ONE
        # re-import, not N.
        self._lease_recover_lock = threading.Lock()

    def start(self) -> None:
        """Boot the Joern server and wait for readiness.

        Self-serializing: a concurrent ``start()`` waits for the
        in-flight boot and then returns via the ``_proc`` guard instead
        of double-booting (which would leak the first JVM — see the
        ``_start_lock`` comment in ``__init__``). The wait is bounded
        by the boot itself; callers that must not queue behind a boot
        already hold their own serialization.
        """
        with self._start_lock:
            self._start_locked()

    def _start_locked(self) -> None:
        """``start()`` body; runs under ``_start_lock`` only."""
        from core.config import RaptorConfig

        if self._proc is not None:
            return
        # Do not overwrite paths retained by a previous failed teardown.
        if ((self._workdir is not None or self._uds_dir is not None
                or self._heap_reservation is not None)
                and self.stop() is False):
            raise RuntimeError("previous Joern worker cleanup is incomplete")

        binary = _repl_bridge_path() or _joern_path() or "joern"

        # Fail closed on launchers without --server-auth-* support:
        # an unauthenticated /query-sync executes arbitrary Scala for
        # any local process.  Raising here routes callers onto the
        # subprocess-per-query fallback instead.
        if not _server_auth_supported(binary):
            logger.error(
                "installed joern (%s) does not support "
                "--server-auth-username/--server-auth-password; refusing "
                "to start an unauthenticated server — callers fall back "
                "to the subprocess-per-query runner", binary,
            )
            msg = (
                "joern launcher lacks --server-auth-* support; "
                "unauthenticated server mode is disabled"
            )
            raise RuntimeError(msg)

        # Fresh, empty working directory per boot. Joern treats
        # ``$CWD/workspace/`` as its project store and loads EVERY
        # entry at startup — inheriting the caller's cwd (the RAPTOR
        # repo) meant one corrupt entry left by a killed run (a
        # ``cpg.binN/`` with overlays but no project.json) wedged the
        # REPL bridge before it ever bound the port: every subsequent
        # server boot on the machine failed with "failed to start
        # within 120s". The workspace is incidental state (imports use
        # absolute CPG paths), so give each server a disposable one.
        try:
            self._workdir = _new_workspace()
            # Reclaim workspaces stranded by earlier hard-killed servers
            # (stop() cleanup is exit-path-only). Best-effort: the sweep
            # swallows and debug-logs its own failures.
            sweep_stale_workspaces(exclude=self._workdir)

            heap_flags: list[str] = []
            if self._heap_mb is not None:
                # Host-global admission BEFORE exec: N concurrent
                # sessions each deriving a near-host-sized -Xmx summed
                # past physical RAM and OOM-killed each other's servers.
                # The grant — not the derivation — is what this JVM may
                # claim; explicit operator heaps register but never
                # reduce (see packages.joern.heap_ledger).
                self._heap_reservation = reserve_heap_mb(
                    self._heap_mb, derived=self._heap_is_derived,
                    require_capacity=self._confined,
                )
                if self._heap_reservation.granted_mb != self._heap_mb:
                    logger.warning(
                        "Joern server: derived heap %d MB reduced to "
                        "%d MB by the host heap ledger (concurrent JVM "
                        "reservations)",
                        self._heap_mb, self._heap_reservation.granted_mb,
                    )
                    self._heap_mb = self._heap_reservation.granted_mb
                # Ceiling only — no -Xms pin (measured: no benefit at any
                # scale, boot-fragile at very large heaps).
                heap_flags.append(f"-J-Xmx{self._heap_mb}m")

            # Attempt tuned GC flags first; if the JVM rejects them (flag
            # sets drift across JDK releases and joern launcher versions),
            # the process dies within seconds — retry once with launcher
            # defaults rather than failing the whole run.
            parallelism = "-J-Djava.util.concurrent.ForkJoinPool.common.parallelism=6"
            flag_sets = [_jvm_gc_flags() + [parallelism], [parallelism]]
            if self._confined and sys.platform == "linux":
                # ZGC keeps its heap in a memory file. The guard refuses both
                # ways to make one, memfd_create and /dev/shm.
                flag_sets = [[parallelism]]

            # Isolation tier (see class docstring). On the fallback tier
            # the per-boot credential on the server's argv is the only
            # cross-user barrier — say so, loudly, like the sandbox does
            # when one of its layers cannot engage.
            use_netns = _netns_isolation_available()
            if not use_netns and self._confined:
                logger.info("Joern worker uses host-loopback TCP with a private credential argument file")
            elif not use_netns:
                logger.warning(
                    "Joern server: network-namespace isolation UNAVAILABLE "
                    "on this host (unprivileged user namespaces refused) — "
                    "the server listens on host-loopback TCP and its "
                    "per-boot credential is visible to other local users in "
                    "/proc/<pid>/cmdline for the server's lifetime. "
                    "Cross-user isolation of /query-sync is DEGRADED to "
                    "that credential alone."
                )
            # pid-namespace supervision rides ON TOP of the netns tier
            # (same forwarder, CLONE_NEWPID added to the same single
            # unshare call): the forwarder's death then collapses the
            # whole namespace tree mechanically, eliminating the
            # forwarder-dead-JVM-alive orphan class. Probed separately —
            # hosts commonly allow USER|NET while refusing NEWPID.
            use_pidns = use_netns and _pidns_supervision_available()
            tier_refusal_reason: str | None = None

            attempt = 0
            while True:
                tuning_flags = flag_sets[attempt]
                self._port = _find_free_port()
                self._base_url = f"http://127.0.0.1:{self._port}"

                # Per-boot-attempt state: stop() after a failed attempt
                # clears the credential and removes the workdir and
                # socket directory. The tier stamp resets with it: only
                # THIS attempt's achieved report may set "pidns" — a
                # relaunch must never inherit a prior attempt's tier.
                self._auth_user = _AUTH_USERNAME
                self._auth_password = secrets.token_urlsafe(32)
                self._supervision_tier = "group"
                self._tier_refusal_reason = None
                if self._workdir is None:
                    self._workdir = _new_workspace()

                joern_cmd = [binary] + heap_flags + tuning_flags + [
                    # RAPTOR strips ANSI from every response anyway
                    # (strip_ansi); emitting it just bloats payloads.
                    "--nocolors",
                    "--server",
                    "--server-host", "127.0.0.1",
                    "--server-port", str(self._port),
                    "--server-auth-username", self._auth_user,
                    "--server-auth-password", self._auth_password,
                ]
                if self._confined:
                    # Java expands the complete private invocation. The kernel
                    # command line therefore carries a private filename,
                    # rather than the loopback server's bearer credential.
                    joern_cmd = _private_java_command(
                        binary, heap_flags + tuning_flags,
                        joern_cmd[1 + len(heap_flags) + len(tuning_flags):], self._workdir,
                    )
                    prefix = [sys.executable, "-I", str(Path(__file__).with_name("worker_guard.py")),
                              "--write", self._workdir]
                    if not use_netns:
                        prefix.extend(["--parent", str(os.getpid())])
                    if self._heap_reservation is not None:
                        for descriptor in self._heap_reservation.pass_fds:
                            prefix.extend(["--keep-fd", str(descriptor)])
                    prefix.extend(_guard_read_args(self._graph_read_paths))
                    joern_cmd = [*prefix, "--", *joern_cmd]

                ready_r: int | None = None
                ready_w: int | None = None
                pass_fds = self._heap_reservation.pass_fds if self._heap_reservation is not None else ()
                if use_netns:
                    # mkdtemp gives the 0700 parent the forwarder requires;
                    # the forwarder binds the socket (also 0700) BEFORE it
                    # spawns joern, so the permission gate exists before
                    # the server can accept any traffic.
                    self._uds_dir = _make_uds_dir()
                    self._uds_path = os.path.join(self._uds_dir, _UDS_SOCKET_NAME)
                    # Achieved-tier report channel: the forwarder writes
                    # supervision_tier=<tier> here once supervision is
                    # actually armed. Parent-side write end is closed
                    # right after the spawn so a forwarder that dies
                    # (or a test double that inherits nothing) reads as
                    # EOF — i.e. the weaker tier — instead of blocking.
                    ready_r, ready_w = os.pipe()
                    pass_fds = (*pass_fds, ready_w)
                    cmd = self._forwarder_argv(
                        joern_cmd, pidns=use_pidns, ready_fd=ready_w,
                    )
                    logger.info(
                        "starting Joern server in a private network namespace "
                        "(in-ns port %d, unix socket %s%s)",
                        self._port, self._uds_path,
                        ", pid-ns supervised" if use_pidns else "",
                    )
                else:
                    cmd = joern_cmd
                    logger.info("starting Joern server on 127.0.0.1:%d",
                                self._port)

                # Confine JVM scratch (scala-repl-pp dirs, wrapped-script
                # launchers) to the disposable workspace: java.io.tmpdir
                # defaults to a hardcoded /tmp on Linux (TMPDIR is
                # ignored), the JVM's cleanup is exit-path-only, and a
                # killed server stranded its scratch there on every boot.
                # _JAVA_OPTIONS reaches every JVM under the launcher shell,
                # including nested ones, unlike a launcher argv flag.
                jvm_tmp = os.path.join(self._workdir, "jvm-tmp")
                os.makedirs(jvm_tmp, exist_ok=True)
                env = RaptorConfig.get_safe_env()
                env["_JAVA_OPTIONS"] = f"-Djava.io.tmpdir={_java_option_value(jvm_tmp)}"
                if self._confined:
                    env = RaptorConfig.strip_target_exec_markers(env)
                    env["HOME"] = self._workdir
                    env["TMPDIR"] = jvm_tmp
                    env["_JAVA_OPTIONS"] += f" -Duser.home={_java_option_value(self._workdir)}"
                    for name in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME"):
                        env.pop(name, None)

                # New session so stop() can signal the whole process group:
                # the joern launcher may be a shell wrapper that spawns the
                # JVM without exec — terminating just the wrapper orphans it.
                try:
                    self._proc = subprocess.Popen(
                        cmd,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.PIPE,
                        text=True,
                        env=env,
                        start_new_session=True,
                        cwd=self._workdir,
                        pass_fds=pass_fds,
                    )
                finally:
                    # Ours went across (or the spawn failed); either
                    # way the parent-side copy must go so the read end
                    # sees EOF once the forwarder's copy is gone.
                    if ready_w is not None:
                        os.close(ready_w)
                # start_new_session made the child the leader of a fresh
                # group whose id is its pid; record it while that is
                # guaranteed true so stop() can address the whole group
                # later, leader alive or not.
                self._pgid = self._proc.pid
                # Drain for the entire boot, not only after process exit. A
                # noisy JVM must not block when the stderr pipe fills.
                tail = bytearray()
                self._stderr_tail = tail
                stream = self._proc.stderr
                if stream is not None and isinstance(self._proc, _POPEN_TYPE):
                    def drain(source=stream, destination=tail):
                        try:
                            while chunk := source.read(4096):
                                data = chunk.encode(errors="replace") if isinstance(chunk, str) else chunk
                                destination.extend(data)
                                del destination[:-65536]
                        except (OSError, ValueError):
                            pass
                    threading.Thread(target=drain, name="joern-stderr", daemon=True).start()

                if self._wait_for_ready():
                    if ready_r is not None:
                        self._supervision_tier = _read_achieved_tier(ready_r)
                        os.close(ready_r)
                    self._tier_refusal_reason = tier_refusal_reason
                    break

                rc = self._proc.poll()
                died_during_boot = rc is not None
                if ready_r is not None:
                    os.close(ready_r)
                # Keep the heap admission across the flag-set retry:
                # the retry boots the same-sized JVM immediately, and
                # a release/re-reserve window would let a concurrent
                # admission double-book the heap this boot still
                # claims (stop() releases whatever it finds attached).
                reservation, self._heap_reservation = (
                    self._heap_reservation, None)
                try:
                    stopped = self.stop()
                finally:
                    self._heap_reservation = reservation
                if stopped is False:
                    raise RuntimeError("Joern boot retry cleanup is incomplete")
                if use_pidns and rc in (EXIT_PIDNS_UNSHARE_REFUSED,
                                        EXIT_PIDNS_WAITER_UNARMED):
                    # Runtime refusal after a positive probe (host
                    # policy raced us): the forwarder failed CLOSED
                    # before creating a listener or a child, so this
                    # attempt has no side effects to double. Relaunch
                    # exactly once without --pidns on the same tuning
                    # flags (use_pidns is now False, so these exit
                    # codes cannot re-trigger this branch), and flip
                    # the cached probe verdict so later boots in this
                    # process pick the achievable tier directly.
                    _invalidate_pidns_probe()
                    use_pidns = False
                    tier_refusal_reason = (
                        "unshare(USER|NET|PID) refused at runtime"
                        if rc == EXIT_PIDNS_UNSHARE_REFUSED
                        else "ns-init waiter failed to arm PDEATHSIG"
                    )
                    logger.warning(
                        "Joern server: pid-namespace supervision refused "
                        "at runtime (forwarder exit %d: %s) after a "
                        "positive probe — relaunching once without "
                        "--pidns; supervision for this server is "
                        "DEGRADED to process-group tier",
                        rc, tier_refusal_reason,
                    )
                    continue
                if died_during_boot and attempt + 1 < len(flag_sets):
                    logger.warning(
                        "Joern server died with tuned JVM flags; "
                        "retrying with launcher defaults"
                    )
                    attempt += 1
                    continue
                msg = ("Joern server failed to start: it ended early" if died_during_boot else
                       f"Joern server failed to start within {self._boot_timeout_s}s. A busy "
                       "computer makes the start slow: try again when it has less to do")
                raise RuntimeError(msg)

            logger.info("Joern server ready on port %d (pid %d)",
                         self._port, self._proc.pid)
            # One loud posture line per boot: run artifacts must show
            # which supervision world this server ran in without log
            # archaeology.
            logger.info(
                "Joern server supervision tier: %s%s",
                self._supervision_tier,
                (f" (pidns refused: {tier_refusal_reason})"
                 if tier_refusal_reason else ""),
            )

            if self._supervision_tier == "pidns":
                # Strong tier: group death is proven by waitpid on the
                # forwarder (the kernel blocks a pid-ns init's exit
                # until the namespace is reaped, and the forwarder's
                # death collapses the namespace), so the /proc-derived
                # member anchor is never consulted — don't scan /proc
                # to derive one.
                member = None
            else:
                # Derive the JVM member anchor now that the server
                # answered: the JVM provably exists at this point, so a
                # missing/ambiguous result means "no anchor"
                # (fail-safe), not "too early".
                member = _find_jvm_member(self._pgid)
            if member is not None:
                (self._member_pid, self._member_starttime,
                 self._member_comm) = member
            else:
                self._member_pid = None
                self._member_starttime = None
                self._member_comm = None

            if self._heap_reservation is not None:
                # Re-key the admission row to the JVM member: the
                # shared server outlives its spawner (refcounted
                # state file), so the reservation must live and die
                # with the JVM itself, not with whichever session
                # happened to boot it. No anchor → the row stays on
                # this process (under-counts after this session
                # exits; eviction still self-heals when the JVM dies).
                self._heap_reservation.rebind(self._member_pid or self._proc.pid)

            self._warmup_imports()
        except BaseException:
            # Setup, capability probes and launched workers all share one
            # owner. Stop verifies process death before releasing resources.
            try:
                self.stop()
            except Exception:
                logger.warning("failed Joern boot cleanup incomplete", exc_info=True)
            raise

    def _wait_for_ready(self) -> bool:
        deadline = time.monotonic() + self._boot_timeout_s
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:  # type: ignore[union-attr]
                stderr = bytes(self._stderr_tail).decode(errors="replace")
                logger.error("Joern server exited during boot: %s",
                             stderr[-1000:])
                return False
            # _post_sync returns None on every transport failure
            # (both httpx and urllib paths catch their own errors),
            # so a not-ready server just polls again — no suppression
            # needed, and a wiring bug here should surface.
            resp = self._post_sync(_HEALTH_QUERY, timeout=5)
            if resp is not None:
                return True
            time.sleep(_BOOT_POLL_INTERVAL_S)
        return False

    def _warmup_imports(self) -> None:
        """Pre-compile dataflow engine imports in the persistent REPL.

        The REPL session carries state across queries, so imports compiled
        here avoid re-compilation in every subsequent query script.
        """
        warmup = (
            "import io.joern.dataflowengineoss.queryengine._\n"
            "import io.joern.dataflowengineoss.language._\n"
            "import io.shiftleft.semanticcpg.language._\n"
            "import io.shiftleft.codepropertygraph.generated.nodes.CfgNode\n"
            "import scala.util.Try\n"
            '"warmup-ok"'
        )
        try:
            self._post_sync(warmup, timeout=30)
        except Exception as e:  # noqa: BLE001 — warmup is best-effort
            logger.debug("Joern warmup imports failed: %s", e)

    def _warmup_dataflow(self) -> None:
        """Initialize the dataflow engine after CPG load.

        Fires a reachableBy against non-existent method names.  This
        compiles all dataflow imports, initializes EngineContext, and
        returns immediately (empty input = no work).  Cost: ~2-3s for
        import compilation, near-zero for the actual query.
        """
        warmup = (
            'import io.joern.dataflowengineoss.language._\n'
            'import io.joern.dataflowengineoss.queryengine._\n'
            'import io.shiftleft.semanticcpg.language._\n'
            'cpg.method.name("__RAPTOR_WARMUP_NONEXISTENT__").parameter'
            '.reachableBy(cpg.call.name("__RAPTOR_WARMUP_NONEXISTENT__")'
            '.argument).l'
        )
        try:
            self._post_sync(warmup, timeout=30)
        except Exception as e:  # noqa: BLE001 — warmup is best-effort
            logger.debug("Joern dataflow warmup failed: %s", e)

    def _forwarder_argv(
        self,
        joern_cmd: list[str],
        *,
        pidns: bool = False,
        ready_fd: int | None = None,
    ) -> list[str]:
        """Build the netns-forwarder command line for *joern_cmd*.

        Requires ``_uds_path``/``_port`` to be assigned (start() sets
        both before calling). The orphan-idle override rides as a CLI
        flag because the horizon is enforced by the FORWARDER process,
        which outlives this one by design. ``pidns`` opts the boot in
        to pid-namespace supervision (only after a positive probe);
        ``ready_fd`` is the inherited fd for the forwarder's
        achieved-tier report.
        """
        argv = [
            sys.executable, str(_FORWARDER_SCRIPT),
            "--socket", str(self._uds_path),
            "--port", str(self._port),
        ]
        if pidns:
            argv.append("--pidns")
        if ready_fd is not None:
            argv += ["--ready-fd", str(ready_fd)]
        if self._orphan_idle_ttl_s is not None:
            argv += ["--orphan-idle-ttl", str(self._orphan_idle_ttl_s)]
        if self._heap_reservation is not None:
            for descriptor in self._heap_reservation.pass_fds:
                argv += ["--keep-fd", str(descriptor)]
        argv += ["--", *joern_cmd]
        return argv

    def interrupt(self) -> None:
        """Abort this owned worker without consulting persisted process IDs.

        Called only while the controller pins the active request. Recovery
        runs later in the serialized execution lane.
        """
        process = self._proc
        if process is not None:
            _signal_owned_group(process, signal.SIGKILL)

    def stop(self) -> bool | None:
        """Shut down the Joern server."""
        if self._proc is None:
            # Admission/capability failures can happen after scratch was
            # allocated but before Popen. They still own cleanup obligations.
            cleaned = self._cleanup_scratch()
            self._release_heap_reservation()
            return None if cleaned else False

        pid = self._proc.pid
        pgid = self._pgid or pid
        logger.info("stopping Joern server (pid %d)", pid)

        def _signal_group(sig: int) -> None:
            if self._confined:
                _signal_owned_group(self._proc, sig)
                return
            # The launcher may be a shell wrapper whose JVM child would
            # survive a plain terminate() — signal the whole group.  Only
            # killpg when pid is the leader of its own group: Popen used
            # start_new_session=True, so anything else means the pid was
            # reused (or mocked) and the group is not ours to signal.
            # pid ≤ 1 is refused up front: pid 1 PASSES the own-leader
            # check (init leads group 1), and killpg(1, sig) is
            # kill(-1, sig) at the kernel — a same-uid broadcast. A
            # real Popen child pid is always > 1, so only a corrupted
            # or fabricated handle can carry one; route it to the
            # per-process terminate()/kill() fallback below.
            try:
                if pid <= 1 or os.getpgid(pid) != pid:
                    raise ProcessLookupError
                os.killpg(pid, sig)
            except (ProcessLookupError, PermissionError, OSError):
                if sig == signal.SIGTERM:
                    self._proc.terminate()  # type: ignore[union-attr]
                else:
                    self._proc.kill()  # type: ignore[union-attr]

        # Pid-ns supervised boot: the leader is the forwarder, which
        # forwards signals down the supervision chain, and the kernel
        # blocks the namespace init's exit until every member is
        # reaped — so the leader's reap completing IS the group-death
        # proof, and the group-kill ladder below is not consulted. A
        # SIGKILLed forwarder instead collapses the namespace via the
        # PDEATHSIG chain (kernel-guaranteed delivery, asynchronous),
        # and a stalled collapse (D-state member) falls through to
        # the background reaper plus the ladder as belt-and-braces.
        pidns_tier = self._supervision_tier == "pidns"
        group_death_proven = False

        try:
            if pidns_tier and not self._confined:
                self._proc.terminate()
            else:
                _signal_group(signal.SIGTERM)
            self._proc.wait(timeout=_SHUTDOWN_GRACE_S)
            returncode = getattr(self._proc, "returncode", None)
            group_death_proven = (pidns_tier and isinstance(returncode, int)
                                  and returncode >= 0)
        except subprocess.TimeoutExpired:
            if pidns_tier and not self._confined:
                self._proc.kill()
            else:
                _signal_group(signal.SIGKILL)
            try:
                self._proc.wait(timeout=5)
                # A SIGKILLed forwarder never waited for its ns-init:
                # the namespace collapses via the PDEATHSIG chain —
                # kernel-guaranteed delivery, but ASYNCHRONOUS — so
                # unlike the terminate path above, this reap proves
                # only the leader. Probe the group (signal 0 plus
                # procfs state, never a kill) before claiming proof:
                # a running/D-state survivor stays LOUD by routing to
                # the ladder below, whose corroboration gate decides
                # whether escalation is safe.
                group_death_proven = pidns_tier and not _pgid_alive(pgid)
            except subprocess.TimeoutExpired:
                # SIGKILL is delivered but the process may legitimately
                # take longer than 5s to reach the zombie state: a
                # multi-GB JVM's exit path tears down its whole address
                # space (page tables + anonymous heap pages) BEFORE the
                # parent can reap it, and uninterruptible (D-state)
                # I/O — e.g. CPG pages being written back — pins it
                # further. The process cannot execute anything after
                # SIGKILL, so cleanup proceeds; blocking a restart on
                # kernel teardown would just serialise the recovery
                # behind memory unmapping.
                #
                # But the child must still be wait()ed eventually:
                # pre-fix nothing ever reaped it, so every slow-exit
                # kill leaked a zombie (and its pid) until interpreter
                # exit. Hand the handle to a background reaper.
                logger.warning(
                    "Joern server (pid %d) did not reap within 5s of "
                    "SIGKILL — proceeding with cleanup (multi-GB JVM "
                    "address-space teardown can exceed the grace); "
                    "background reaper attached",
                    pid,
                )
                _reap_in_background(self._proc)
        except OSError:
            pass

        # The waits above observed only the LEADER; on the group tier
        # (and on a pidns-tier collapse that stalled past both bounded
        # waits) verify the whole group actually died (and escalate if
        # not) BEFORE the uds/workdir teardown below destroys the only
        # handles that point at a survivor. A still-unreaped Popen
        # leader proves the group ours by itself (its pid cannot be
        # recycled while we hold the handle); the boot-time JVM member
        # anchor covers the leader-already-reaped case. On a proven
        # pidns-tier stop the ladder is skipped: the reap already
        # proved the namespace empty, and no /proc scanning belongs on
        # that tier.
        if not group_death_proven:
            if self._confined:
                group_death_proven = _managed_group_stopped(self._proc, pgid)
            else:
                group_death_proven = _ensure_group_dead(
                    pgid, label=f"stop of pid {pid}",
                    member_anchor=(self._member_pid, self._member_starttime),
                    corroborated=self._proc.poll() is None,
                )
        if self._confined and not group_death_proven:
            self._cpg_loaded = False
            logger.error("Joern teardown unverified; retaining worker scratch and reservation")
            return False

        self._proc = None
        self._pgid = None
        self._member_pid = None
        self._member_starttime = None
        self._member_comm = None
        self._port = None
        self._base_url = None
        self._cpg_loaded = False
        self._graph_lease = None
        # Per-boot credential — a fresh one is generated on start().
        self._auth_user = None
        self._auth_password = None
        self._uds_path = None
        # Tier state dies with the boot it described; the next start()
        # stamps a fresh achieved tier.
        self._supervision_tier = "group"
        self._tier_refusal_reason = None

        cleaned = self._cleanup_scratch()

        # The JVM the group-kill above just verified dead no longer
        # holds its heap — return the admission. Sessions that never
        # reach stop() (hard kill, refcount-zero kill by ANOTHER
        # session via the lifecycle state file) are covered by the
        # ledger's dead-row eviction instead.
        self._release_heap_reservation()
        return None if cleaned else False

    def _cleanup_scratch(self) -> bool:
        cleaned = True
        for attribute in ("_workdir", "_uds_dir"):
            directory = getattr(self, attribute, None)
            if directory is None:
                continue
            if rmtree_hardened(directory):
                setattr(self, attribute, None)
            else:
                cleaned = False
                logger.warning("Joern scratch cleanup incomplete: %r", directory)
        return cleaned

    def _release_heap_reservation(self) -> None:
        if self._heap_reservation is not None:
            self._heap_reservation.release()
            self._heap_reservation = None

    def stop_fast(
        self, grace_s: float = _FORCED_EXIT_KILL_GRACE_S,
    ) -> bool:
        """Bounded teardown of the server's process group for forced exits.

        ``stop()`` is the orderly path (leader SIGTERM, reap wait,
        workspace/socket-dir cleanup) and can legitimately block for
        tens of seconds; a forced-exit hook (SIGTERM grace expiry,
        second TERM) cannot afford that — the process is about to
        ``os._exit`` and anything not killed NOW detaches to init with
        its multi-GB JVM. This entry does only the process teardown,
        through the existing spawn-corroborated group-kill ladder
        (:func:`_ensure_group_dead`): TERM the recorded group, bounded
        wait, KILL, bounded wait — never longer than ~2×*grace_s*, and
        never signalling a group that fails corroboration (pid-reuse
        defence). Disk cleanup is deliberately skipped: the boot-time
        workspace sweep and the forwarder's own socket-dir removal
        reclaim it, exactly as after a SIGKILL of this process.

        Instance state is NOT mutated, so a concurrently running
        graceful ``stop()`` keeps its full cleanup; double delivery is
        harmless — signalling an already-dead corroborated group is a
        no-op and ``stop()``/``stop_fast()`` both early-return once
        ``_proc`` is cleared. Returns True when the group is verified
        dead (or there was nothing of ours to kill). Never raises.
        """
        proc = self._proc
        if proc is None:
            # Reuse handle or already stopped — never our process to
            # signal (same contract as stop()).
            return True
        try:
            if self._supervision_tier == "pidns":
                # One verified kill of our own child: the forwarder's
                # death collapses the whole namespace via the
                # PDEATHSIG chain (kernel-guaranteed), so the bounded
                # budget here is honest rather than best-effort. A
                # reap that outlasts the grace (D-state teardown)
                # goes to the background reaper.
                with contextlib.suppress(OSError):
                    proc.kill()
                try:
                    proc.wait(timeout=grace_s)
                except subprocess.TimeoutExpired:
                    _reap_in_background(proc)
                    return False
                # The kill above reaped only the leader; the
                # namespace collapse behind it is asynchronous.
                # Signal-0 group probe before reporting the group
                # verified dead — a stalled (D-state) member must be
                # loud, not silently claimed collapsed.
                if _pgid_alive(self._pgid or proc.pid):
                    logger.warning(
                        "Joern server group (forced-exit stop of pid "
                        "%d) still has a running member after the "
                        "namespace collapse — likely uninterruptible "
                        "teardown; reporting it, not blocking on it",
                        proc.pid,
                    )
                    return False
                return True
            return _ensure_group_dead(
                self._pgid or proc.pid,
                label=f"forced-exit stop of pid {proc.pid}",
                grace_s=grace_s,
                member_anchor=(self._member_pid, self._member_starttime),
                corroborated=proc.poll() is None,
            )
        except Exception:  # noqa: BLE001 — forced-exit path must not raise
            logger.debug("stop_fast failed", exc_info=True)
            return False

    def is_alive(self) -> bool:
        if self._proc is None:
            return self.health_check() if self._base_url is not None else False
        if self._proc.poll() is not None:
            return False
        try:
            resp = self._post_sync(_HEALTH_QUERY, timeout=5)
            return resp is not None
        except Exception:  # noqa: BLE001 — any failure means not alive
            return False

    @property
    def cpg_load_epoch(self) -> int:
        """Successful CPG loads so far (see ``_cpg_load_epoch``).

        Per-graph memo key for consumers that cache answers computed
        against the loaded CPG: a changed epoch means every cached
        entry describes a dead graph.
        """
        return self._cpg_load_epoch

    @property
    def restarting(self) -> bool:
        """True while a restart (stop → boot → CPG reload) is running."""
        return self._restarting.is_set()

    def health_check(self, *, timeout: float = 5.0) -> bool:
        """Cheap endpoint-liveness probe (``1+1`` via /query-sync).

        The authoritative check for handles that don't own their
        process (lifecycle reuse): ``poll()`` has nothing to say
        there. Mirrors ``lifecycle._health_check``. False on any
        transport/parse failure, and when the handle has no endpoint.
        """
        if not self._base_url:
            return False
        if self._uds_path is not None:
            data = self._uds_request(
                "POST", "/query-sync", {"query": "1+1"}, timeout,
            )
            return data is not None and data.get("success", False) is not False
        from urllib.error import URLError
        from urllib.request import Request

        url = f"{self._base_url}/query-sync"
        payload = json.dumps({"query": "1+1"}).encode("utf-8")
        req = Request(
            url, data=payload,
            headers={"Content-Type": "application/json",
                     **self._auth_headers()},
            method="POST",
        )
        try:
            with _NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
                data = json.loads(resp.read(1024 * 1024).decode("utf-8"))
                return data.get("success", False) is not False
        except (URLError, OSError, json.JSONDecodeError,
                TimeoutError, ValueError):
            return False

    def ensure_alive(
        self, *, cooldown_s: float = _RELAUNCH_COOLDOWN_S,
    ) -> bool:
        """Process-liveness probe with bounded relaunch-on-death.

        The review loop calls this at dispatch time (the orchestrator's
        joern tick). ``restart()`` is otherwise reachable only from
        query-TIMEOUT branches — but a dead server process fails fast
        BEFORE any HTTP post can time out, so death used to be
        terminal: every subsequent query returned
        ``["server process exited"]`` for the rest of the run and the
        taint tier silently stayed down.

        Bounded: at most one relaunch attempt per ``cooldown_s``
        window, loudly logged both ways. Between attempts — and when
        the relaunch itself fails — the tier stays down and queries
        keep failing fast; the degradation is reported, not silent.

        Returns True when the server is alive (or just came back).
        """
        if self._restarting.is_set():
            return False
        proc = self._proc
        if proc is not None and proc.poll() is None:
            return True
        if proc is None:
            # This object doesn't own a process (lifecycle-reused
            # handle) or a previous relaunch died inside start().
            # poll() can't answer liveness for a reused handle —
            # probe the HTTP endpoint instead. Pre-fix a healthy
            # shared server was judged dead here on the first
            # orchestrator tick after import_cpg, and the relaunch
            # spawned a DUPLICATE multi-GB JVM beside it (with a pid
            # the lifecycle state file never learned about).
            if self.health_check():
                return True
            # Endpoint dead too. Only revive handles that actually
            # served a CPG — a never-started client has nothing to
            # relaunch. Both import sources count: restart() re-imports
            # from whichever of _cpg_path / _code_path is set, and
            # gating on _cpg_path alone left dead import_code sessions
            # unrevivable (asymmetric with the restart it delegates to).
            if self._cpg_path is None and self._code_path is None:
                return False
        now = time.monotonic()
        if (
            self._relaunch_last_attempt is not None
            and now - self._relaunch_last_attempt < cooldown_s
        ):
            return False
        self._relaunch_last_attempt = now
        logger.warning(
            "Joern server process is dead — attempting relaunch "
            "(bounded: at most one attempt per %.0fs)",
            cooldown_s,
        )
        ok = False
        try:
            ok = self.restart()
        except Exception:  # noqa: BLE001 — probe must not kill the loop
            logger.warning("Joern relaunch raised", exc_info=True)
        if ok:
            logger.warning(
                "Joern server relaunched — taint tier restored",
            )
        else:
            logger.warning(
                "Joern relaunch failed — taint tier remains DOWN "
                "(queries fail fast; next relaunch attempt in %.0fs)",
                cooldown_s,
            )
        return ok

    def restart(self) -> bool:
        """Stop, restart, and reload the CPG.

        Used after a query timeout leaves the single-threaded REPL
        saturated — subsequent queries would queue behind the stuck
        query indefinitely.  Returns True if the server came back and
        the CPG was reloaded successfully.

        Bounded: exactly ONE restarter proceeds. Concurrent callers
        fail fast (return False) instead of queueing behind the
        restart — pre-fix they blocked on ``_restart_lock`` for the
        full boot + CPG reload (minutes), serialising every worker
        that had a query time out during the recovery window. Their
        queries return an error result; the run degrades to
        "no Joern evidence for this claim" instead of stalling.
        """
        if self._external_endpoint:
            logger.warning("an endpoint client cannot replace a worker it does not own")
            return False
        if not self._restart_lock.acquire(blocking=False):
            logger.warning(
                "Joern restart already in progress — failing fast "
                "instead of queueing behind it",
            )
            return False
        self._restarting.set()
        try:
            cpg_path = self._cpg_path
            code_path = self._code_path
            old_pid = self._proc.pid if self._proc is not None else None
            old_pgid = self._pgid
            # Captured before stop() clears the member fields — the
            # second grace window below needs the identity anchor.
            # The tier is captured with them: stop() resets it, and
            # the grace window belongs to the group tier only.
            old_anchor = (self._member_pid, self._member_starttime)
            old_tier = self._supervision_tier
            logger.info("restarting privately owned Joern worker")
            if self.stop() is False:
                return False
            # Reap before replacing: stop() already ran the identical
            # group verification, so this re-check is the DELIBERATE
            # second grace window — it only bites when stop()'s own
            # escalation timed out (SIGKILLed multi-GB JVM still in
            # kernel address-space teardown). stop() rightly does not
            # block its cleanup on that; the one caller about to boot
            # a replacement JVM is where waiting again is worth it: a
            # survivor holds gigabytes and would accumulate one leaked
            # JVM per recovery. Group tier only: a pidns-tier stop()
            # already proved namespace death by reaping the forwarder
            # (or handed a stalled collapse to the background reaper
            # plus the ladder), and no /proc-based group verification
            # belongs on that tier.
            if old_tier != "pidns" and not self._confined:
                _ensure_group_dead(
                    old_pgid, label=f"restart of pid {old_pid}",
                    member_anchor=old_anchor,
                )
            try:
                self.start()
            except RuntimeError:
                logger.error("Joern server failed to restart")
                return False
            if cpg_path is not None:
                if not cpg_path.exists():
                    # Pre-fix this returned True with _cpg_loaded
                    # False: ensure_alive kept reporting healthy while
                    # every query failed "no CPG loaded" — a
                    # fabricated-healthy wedge.
                    logger.error(
                        "CPG vanished during restart: %s — reporting "
                        "restart failure (queries would have no CPG)",
                        cpg_path,
                    )
                    return False
                return self.import_cpg(
                    cpg_path, timeout=self._last_import_timeout,
                )
            if code_path is not None:
                # importCode session: same fabricated-healthy wedge —
                # a restart that skips re-import comes back CPG-less
                # while ensure_alive reports healthy.
                if not code_path.is_dir():
                    logger.error(
                        "importCode source vanished during restart: %s "
                        "— reporting restart failure (queries would "
                        "have no CPG)", code_path,
                    )
                    return False
                timeout = self._last_import_timeout
                if timeout is not None:
                    return self.import_code(code_path, timeout=timeout)
                return self.import_code(code_path)
            return True
        finally:
            self._restarting.clear()
            self._restart_lock.release()

    def _stop_for_cancel(self) -> None:
        """Stop the worker after a query cancellation, under the
        restart interlock.

        The cancel path tears down a server that concurrent queries
        may be mid-flight against: raising ``_restarting`` for the
        stop's duration makes them fail fast with
        ``_RESTARTING_ERROR`` instead of surfacing raw connection
        errors from a half-stopped REPL — the same contract
        ``restart()`` provides. Non-blocking: a contended
        ``_restart_lock`` means a restart (or another cancellation)
        already owns the teardown, and a duplicate ``stop()`` here
        would race its replacement boot — skipping it is safe because
        the holder's own stop covers this cancellation too.
        """
        if not self._restart_lock.acquire(blocking=False):
            logger.debug(
                "cancel-path stop skipped — a concurrent restart "
                "already owns the teardown",
            )
            return
        self._restarting.set()
        try:
            self.stop()
        finally:
            self._restarting.clear()
            self._restart_lock.release()

    def cpg_size_bytes(self) -> int | None:
        """Serialized size of the loaded CPG file, or None.

        The only mechanical graph-size signal available client-side —
        callers use it to scale query budgets. None when the CPG was
        built in-JVM (``import_code``) or nothing is loaded.
        """
        path = self._cpg_path
        if path is None:
            return None
        try:
            return path.stat().st_size
        except OSError:
            return None

    def import_cpg(
        self, cpg_path: Path, *, timeout: int | None = None,
    ) -> bool:
        """Load a pre-built CPG into the running server.

        Returns True on success, False on failure.

        ``timeout`` defaults to ``JoernTunables.import_timeout_s`` — the
        JVM-side deserialise of a large CPG routinely needs several
        minutes (an observed ~575k-SLOC import took ~610s), so a short
        per-call default silently kills the whole Joern tier for big
        targets. Callers that resolved tunables still pass their value
        explicitly; the resolved value is remembered so a mid-run
        ``restart()`` re-import inherits it instead of a default.
        """
        if timeout is None:
            from .tunables import JoernTunables
            timeout = JoernTunables.import_timeout_s
        cpg_path = Path(cpg_path).resolve()
        if not cpg_path.exists():
            logger.error("CPG file not found: %s", cpg_path)
            return False

        safe_path = escape_scala_string(str(cpg_path))
        # Import and lease declaration in ONE compilation unit: the
        # REPL executes units atomically, so there is no window where
        # the new graph is bound while the val still carries a
        # sibling's nonce (or vice versa). A separate follow-up post
        # would leave exactly that window.
        lease = secrets.token_hex(16)
        query = (
            f'importCpg("{safe_path}")\n'
            f'val {_LEASE_VAL} = "{lease}"'
        )

        logger.info("loading CPG: %s", cpg_path)
        t0 = time.monotonic()

        resp = self._post_sync(query, timeout=timeout)
        if resp is None:
            detail = self._last_post_error or "no response"
            logger.error("importCpg failed (%s)", detail)
            return False

        elapsed = time.monotonic() - t0
        # Strict: a missing "success" key is a malformed response, not
        # a success — pre-fix it defaulted to True.
        if resp.get("success") is not True or _has_scala_error(str(resp.get("stdout", ""))):
            logger.error("importCpg failed: %s",
                         (resp.get("stderr") or str(resp))[:500])
            return False

        if not self._verify_cpg_binding("importCpg"):
            return False

        # "imported into the server", not "loaded": this is the REPL
        # importCpg round-trip for an already-built CPG file — a fast
        # line here does NOT contradict an earlier cache-stale/rebuild
        # message from a CPG *build* cache.
        logger.info("CPG imported into Joern server in %.1fs", elapsed)
        self._cpg_loaded = True
        self._cpg_load_epoch += 1
        self._graph_lease = lease
        self._cpg_path = cpg_path
        # The session now holds this file's graph, not any earlier
        # importCode tree — restart() must re-import from cpg_path.
        self._code_path = None
        # Remembered ONLY on success, alongside _cpg_path: restart()
        # re-imports the last SUCCESSFUL CPG, so it must reuse the
        # timeout that import proved sufficient — a failed probe
        # import with a short timeout must not poison it.
        self._last_import_timeout = timeout

        self._warmup_dataflow()

        return True

    def _verify_cpg_binding(self, op: str) -> bool:
        """Prove the ``cpg`` binding exists after an import round-trip.

        The ReplBridge can answer importCpg/importCode affirmatively
        while ``cpg`` never binds in the session (observed live after
        a stuck-query restart: a 0.1s "imported" line, then every
        taint query for the rest of the run failed to compile with
        "Not found: cpg" — the tier was dead with nothing but
        per-query warnings). A cheap metaData probe proves the binding
        before success is reported. Clears ``_cpg_loaded`` on failure.
        """
        probe = self._post_sync("cpg.metaData.size.toString", timeout=30)
        probe_out = (
            "" if probe is None
            else str(probe.get("stdout", "")) + str(probe.get("stderr", ""))
        )
        if (
            probe is None
            or probe.get("success") is not True
            or "Not found: cpg" in probe_out
            or _has_scala_error(probe_out)
        ):
            logger.error(
                "%s reported success but the `cpg` binding is "
                "absent (probe: %s) — reporting import failure so the "
                "caller retries or degrades loudly instead of running "
                "every later query against an empty session",
                op,
                (self._last_post_error or probe_out or "no response")[:300],
            )
            self._cpg_loaded = False
            # The failed import's compilation unit may still have
            # re-declared the lease val server-side; this handle's
            # remembered nonce no longer describes anything. Cleared
            # so the (already-gated) handle doesn't later misread the
            # situation as a sibling swap.
            self._graph_lease = None
            return False
        return True

    def import_code(self, target_path: Path, *, timeout: int = 300) -> bool:
        """Build and load a CPG from source code.

        Slower than import_cpg (builds the CPG inside the JVM) but
        doesn't require a separate joern-parse step. Mirrors
        ``import_cpg``'s hardening: strict success check, binding
        probe, and import-source bookkeeping so ``restart()`` can
        re-import.
        """
        target_path = Path(target_path).resolve()
        if not target_path.is_dir():
            logger.error("target not a directory: %s", target_path)
            return False

        safe_path = escape_scala_string(str(target_path))
        # One compilation unit with the lease declaration — see
        # import_cpg for the atomicity argument.
        lease = secrets.token_hex(16)
        query = (
            f'importCode("{safe_path}")\n'
            f'val {_LEASE_VAL} = "{lease}"'
        )

        logger.info("importing code: %s", target_path)
        t0 = time.monotonic()

        resp = self._post_sync(query, timeout=timeout)
        if resp is None:
            detail = self._last_post_error or "no response"
            logger.error("importCode failed (%s)", detail)
            return False

        elapsed = time.monotonic() - t0
        # Strict: a missing "success" key is a malformed response, not
        # a success — pre-fix it defaulted to True, so a keyless
        # response set _cpg_loaded and every later query failed
        # "Not found: cpg" with only per-query warnings.
        if resp.get("success") is not True or _has_scala_error(str(resp.get("stdout", ""))):
            logger.error("importCode failed: %s",
                         (resp.get("stderr") or str(resp))[:500])
            return False

        if not self._verify_cpg_binding("importCode"):
            return False

        logger.info("code imported in %.1fs", elapsed)
        self._cpg_loaded = True
        self._cpg_load_epoch += 1
        self._graph_lease = lease
        self._code_path = target_path
        self._cpg_path = None
        self._last_import_timeout = timeout
        return True

    def query(
        self,
        cpgql: str,
        *,
        timeout: int | None = None,
        validate: bool = True,
        check_length: bool = True,
        no_restart: bool = False,
        isolate_scope: bool = False,
    ) -> JoernResult:
        """Execute a CPGQL query and return parsed results.

        ``no_restart``: opt out of the timeout-triggered ``restart()``
        below. For cheap SIDE-CHANNEL queries (coverage probes): the
        restart ladder is the stuck-REPL recovery mechanism, and only
        queries whose timeout actually evidences a stuck REPL should
        wield it — a short probe queued behind a sibling's
        minutes-long taint query times out on a HEALTHY server, and
        restarting then SIGKILLs the shared JVM, destroys the
        sibling's in-flight evidence, and pays a boot + CPG re-import
        for nothing.
        """
        if timeout is None:
            timeout = self._query_timeout_s

        # Fail fast while a restart is in progress: posting into the
        # dead/booting server would block for the full query timeout
        # and every waiter would then queue on the single-threaded
        # REPL behind the reloading CPG.
        if self._restarting.is_set():
            return JoernResult(
                query=cpgql,
                errors=[_RESTARTING_ERROR],
            )

        # Fast check: if the server process is dead, fail immediately
        # rather than blocking on a stale HTTP connection.
        if self._proc is not None and self._proc.poll() is not None:
            return JoernResult(
                query=cpgql,
                errors=["server process exited"],
            )

        if not self._cpg_loaded:
            return JoernResult(
                query=cpgql,
                errors=["no CPG loaded (call import_cpg first)"],
            )

        if self._lease_exhausted:
            return JoernResult(query=cpgql, errors=[_LEASE_CONFLICT_ERROR])

        if validate:
            err = _validate_query(cpgql, check_length=check_length)
            if err:
                return JoernResult(query=cpgql, errors=[err])

        # Two attempts at most: attempt 0 runs against the current
        # lease; a detected swap pays ONE bounded recovery re-import
        # and attempt 1 re-runs under the fresh lease. A swap on
        # attempt 1 falls through to the ordinary failure path — a
        # sibling that actively keeps importing gets an error result,
        # never wrong-graph evidence and never an unbounded loop here.
        payload = f"locally {{\n{cpgql}\n}}" if isolate_scope else cpgql
        seen_epoch = self._cpg_load_epoch
        for attempt in (0, 1):
            t0 = time.monotonic()
            resp = self._post_sync(
                self._lease_guard_prefix() + payload, timeout=timeout,
            )
            elapsed_ms = int((time.monotonic() - t0) * 1000)

            if resp is None:
                detail = self._last_post_error or "server did not respond"
                # A timeout means the single-threaded REPL is stuck on
                # this query (or a prior one).  Restart so subsequent
                # queries don't queue behind the stuck one indefinitely.
                if "timed out" in detail and not no_restart:
                    self.restart()
                return JoernResult(
                    query=cpgql,
                    errors=[detail],
                    execution_incomplete=True,
                    elapsed_ms=elapsed_ms,
                )

            if (not isinstance(resp, dict) or type(resp.get("success")) is not bool
                    or not isinstance(resp.get("stdout", ""), str)
                    or not isinstance(resp.get("stderr", ""), str)):
                return JoernResult(query=cpgql, errors=["malformed Joern query response"],
                                   execution_incomplete=True, elapsed_ms=elapsed_ms)
            stdout = resp.get("stdout", "")
            stderr = resp.get("stderr", "")
            success = resp["success"]

            if attempt == 0 and self._lease_swapped(stdout, stderr):
                if not self._recover_graph_lease(seen_epoch):
                    return JoernResult(
                        query=cpgql,
                        errors=[_LEASE_CONFLICT_ERROR],
                        elapsed_ms=elapsed_ms,
                    )
                seen_epoch = self._cpg_load_epoch
                continue

            errors: list[str] = []
            if not success:
                detail = stderr[:500] or stdout[:500]
                errors.append(f"query failed: {detail}")
            elif _has_scala_error(stdout + "\n" + stderr):
                errors.append(f"query failed: {strip_ansi(stdout)[:500]}")

            flows, parse_errors = _parse_output(stdout)
            errors.extend(parse_errors)
            dark = _parse_dark_methods(stdout)

            return JoernResult(
                query=cpgql,
                flows=flows,
                raw_output=stdout,
                errors=errors,
                elapsed_ms=elapsed_ms,
                dark_methods=dark,
            )
        raise AssertionError("unreachable: query attempt loop")

    def query_script(
        self,
        script_path: Path,
        *,
        timeout: int | None = None,
        cancel_check: Callable[[], bool] | None = None,
        substitutions: dict[str, str] | None = None,
    ) -> JoernResult:
        """Execute a .sc script file via the server.

        Reads the script content and submits it as an inline query.
        When *cancel_check* is provided, uses the async submit+poll
        path so the caller can abort mid-query.  *substitutions* maps
        template-slot markers (e.g. ``__SINK_NAMES__``) to replacement
        text, applied to the script body before submission.
        """
        script_path = Path(script_path)
        if not script_path.exists():
            return JoernResult(
                query=str(script_path),
                errors=[f"script not found: {script_path}"],
            )

        content = script_path.read_text(encoding="utf-8")
        for marker, replacement in (substitutions or {}).items():
            content = content.replace(marker, replacement)
        if cancel_check is not None:
            return self.query_cancellable(
                content, timeout=timeout, cancel_check=cancel_check,
                validate=True, check_length=False,
            )
        return self.query(content, timeout=timeout, validate=True, check_length=False)

    def _lease_guard_prefix(self) -> str:
        """The ``require`` line pinning this handle's graph identity.

        Empty when no lease is held (nothing imported through this
        handle yet, or a pre-lease server) — those queries run
        unguarded, exactly the pre-lease behaviour.
        """
        if self._graph_lease is None:
            return ""
        return (
            f'require({_LEASE_VAL} == "{self._graph_lease}", '
            f'"{_LEASE_MISMATCH}")\n'
        )

    @staticmethod
    def _lease_swapped(stdout: str, stderr: str) -> bool:
        """True when a response shows the lease guard fired.

        Matches the THROWN forms only — ``requirement failed: <marker>``
        (the guard's IllegalArgumentException) and ``Not found:
        raptorGraphLease`` (a sibling running a pre-lease RAPTOR
        imported without declaring the val). The bare marker is NOT
        matched: compile errors in the guarded query can echo the
        require line itself, and matching the echo would misclassify
        every such error as a swap and pay a re-import for it.

        Record/sentinel lines are excluded before matching (the same
        rule ``_has_scala_error`` applies): record payloads reproduce
        the SCANNED repo's own strings, and a target file carrying a
        thrown-form string that surfaces in a flow record would
        otherwise classify every query on it as a swap — paying up to
        the re-import cap in full CPG imports and then failing the
        tier, from one string constant in the analysed code.
        """
        for raw_line in f"{stdout}\n{stderr}".splitlines():
            line = strip_ansi(raw_line)
            if any(marker in line for marker in _RECORD_LINE_MARKERS):
                continue
            if (
                f"requirement failed: {_LEASE_MISMATCH}" in line
                or f"Not found: {_LEASE_VAL}" in line
            ):
                return True
        return False

    def _recover_graph_lease(self, seen_epoch: int) -> bool:
        """Re-import this handle's graph after a detected swap.

        Returns True when the handle's graph is loaded again (by this
        thread's re-import, or by a sibling thread that recovered
        first — detected via the load epoch). False when the re-import
        cap is exhausted or the re-import itself failed; the caller
        returns an error result, never wrong-graph evidence.
        """
        with self._lease_recover_lock:
            if self._lease_exhausted:
                return False
            if self._cpg_load_epoch != seen_epoch:
                # A sibling thread of THIS process already recovered
                # (or a fresh import happened) — don't pay a second
                # deserialise for the same swap.
                return True
            if self._lease_reimports >= _LEASE_REIMPORT_CAP:
                self._lease_exhausted = True
                logger.error(
                    "graph-lease conflict: the shared Joern server's "
                    "graph was replaced by a concurrent session %d "
                    "times — degrading this handle (every later query "
                    "fails fast). Re-run when the sibling finishes, "
                    "or give this run a private server.",
                    _LEASE_REIMPORT_CAP,
                )
                return False
            self._lease_reimports += 1
            logger.warning(
                "graph-lease mismatch: a concurrent session replaced "
                "the shared Joern server's graph — re-importing this "
                "handle's CPG (recovery %d/%d)",
                self._lease_reimports, _LEASE_REIMPORT_CAP,
            )
            if self._cpg_path is not None:
                cpg_path = self._cpg_path
                if self._last_import_timeout is not None:
                    ok = self.import_cpg(
                        cpg_path, timeout=self._last_import_timeout)
                else:
                    ok = self.import_cpg(cpg_path)
            elif self._code_path is not None:
                code_path = self._code_path
                if self._last_import_timeout is not None:
                    ok = self.import_code(
                        code_path, timeout=self._last_import_timeout)
                else:
                    ok = self.import_code(code_path)
            else:
                ok = False
            if not ok:
                logger.error(
                    "graph-lease recovery re-import failed — Joern "
                    "evidence unavailable for this claim",
                )
            return ok

    @property
    def _last_post_error(self) -> str:
        """This THREAD's classification of its last ``_post_sync``.

        ``query()`` reads it after a None response to decide whether
        the failure was a timeout (→ restart) — that read must see
        the classification of THIS thread's post, not whichever
        sibling reset or overwrote a shared slot last. Thread-local
        storage keeps every assignment site unchanged while making
        the classification race-free.
        """
        return getattr(self._post_error_local, "detail", "")

    @_last_post_error.setter
    def _last_post_error(self, value: str) -> None:
        self._post_error_local.detail = value

    def _auth_headers(self) -> dict[str, str]:
        """HTTP Basic Authorization header for the per-boot credential.

        Empty when no credential is set (e.g. a unit test poking a
        bare instance) — the server rejects such requests with 401
        rather than executing them.
        """
        if not self._auth_user or not self._auth_password:
            return {}
        token = base64.b64encode(
            f"{self._auth_user}:{self._auth_password}".encode()
        ).decode("ascii")
        return {"Authorization": f"Basic {token}"}

    def _post_sync(
        self,
        query_str: str,
        *,
        timeout: int = 30,
    ) -> dict[str, Any] | None:
        """POST to /query-sync and return the parsed JSON response.

        On the strong tier, dials the forwarder's unix socket via
        ``http.client``. Otherwise uses httpx with connection pooling
        when available (~50ms saved per query vs new-TCP-per-request
        urllib), falling back to urllib.
        """
        if self._base_url is None:
            return None

        url = f"{self._base_url}/query-sync"
        payload = {"query": query_str}

        self._last_post_error = ""
        if self._uds_path is not None:
            return self._uds_request("POST", "/query-sync", payload, timeout)
        if _httpx is not None:
            return self._post_httpx(url, payload, timeout)
        return self._post_urllib(url, payload, timeout)

    def _uds_request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None,
        timeout: float,
    ) -> dict[str, Any] | None:
        """One HTTP round-trip over the strong tier's unix socket.

        Preserves the TCP paths' contract: Authorization header on
        every request, parsed-JSON-or-None result, and the same
        ``_last_post_error`` classification strings — ``query()``'s
        timeout-triggered restart keys on "timed out".
        """
        if self._uds_path is None:
            return None
        conn = _UnixHTTPConnection(self._uds_path, timeout=timeout)
        try:
            body: bytes | None = None
            headers = dict(self._auth_headers())
            if payload is not None:
                body = json.dumps(payload).encode("utf-8")
                headers["Content-Type"] = "application/json"
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(_MAX_RESPONSE_BYTES + 1)
            if len(raw) > _MAX_RESPONSE_BYTES:
                self._last_post_error = (
                    f"response exceeds {_MAX_RESPONSE_BYTES} bytes"
                )
                logger.warning("query (unix socket) response over the "
                               "%d-byte ceiling — refused",
                               _MAX_RESPONSE_BYTES)
                return None
            return json.loads(raw.decode("utf-8"))
        except (OSError, HTTPException, json.JSONDecodeError,
                ValueError) as e:
            if isinstance(e, TimeoutError) or "timed out" in str(e).lower():
                self._last_post_error = f"query timed out after {timeout}s"
            elif (isinstance(e, (ConnectionRefusedError, FileNotFoundError))
                  or "refused" in str(e).lower()):
                self._last_post_error = f"connection failed: {e}"
            else:
                self._last_post_error = str(e)
            logger.debug("query (unix socket) failed: %s", e)
            return None
        finally:
            conn.close()

    def _post_httpx(
        self,
        url: str,
        payload: dict,
        timeout: int,
    ) -> dict[str, Any] | None:
        # Fresh client per request.  The Joern REPL is single-threaded;
        # a timed-out query leaves stale state in the connection pool
        # that blocks all subsequent queries on the reused socket.  The
        # ~50ms TCP setup overhead is negligible vs query execution time.
        client = _httpx.Client(
            timeout=_httpx.Timeout(timeout, connect=5.0),
            trust_env=False,
        )
        try:
            with client.stream("POST", url, json=payload,
                               headers=self._auth_headers()) as resp:
                chunks: list[bytes] = []
                total = 0
                for chunk in resp.iter_bytes():
                    total += len(chunk)
                    if total > _MAX_RESPONSE_BYTES:
                        self._last_post_error = (
                            f"response exceeds {_MAX_RESPONSE_BYTES} bytes"
                        )
                        logger.warning(
                            "query-sync (httpx) response over the "
                            "%d-byte ceiling — refused",
                            _MAX_RESPONSE_BYTES,
                        )
                        return None
                    chunks.append(chunk)
            return json.loads(b"".join(chunks).decode("utf-8"))
        except Exception as e:  # noqa: BLE001 — classified below by message
            if "timed out" in str(e).lower() or "timeout" in type(e).__name__.lower():
                self._last_post_error = f"query timed out after {timeout}s"
            elif "connect" in str(e).lower() or "refused" in str(e).lower():
                self._last_post_error = f"connection failed: {e}"
            else:
                self._last_post_error = str(e)
            logger.debug("query-sync (httpx) failed: %s", e)
            return None
        finally:
            client.close()

    def _post_urllib(
        self,
        url: str,
        payload: dict,
        timeout: int,
    ) -> dict[str, Any] | None:
        body = json.dumps(payload).encode("utf-8")
        req = Request(
            url,
            data=body,
            headers={"Content-Type": "application/json",
                     **self._auth_headers()},
            method="POST",
        )
        try:
            with _NO_PROXY_OPENER.open(req, timeout=timeout) as resp:
                raw = resp.read(_MAX_RESPONSE_BYTES + 1)
                if len(raw) > _MAX_RESPONSE_BYTES:
                    self._last_post_error = (
                        f"response exceeds {_MAX_RESPONSE_BYTES} bytes"
                    )
                    logger.warning(
                        "query-sync (urllib) response over the "
                        "%d-byte ceiling — refused", _MAX_RESPONSE_BYTES,
                    )
                    return None
                return json.loads(raw.decode("utf-8"))
        except (URLError, OSError, json.JSONDecodeError, TimeoutError) as e:
            if isinstance(e, TimeoutError) or "timed out" in str(e).lower():
                self._last_post_error = f"query timed out after {timeout}s"
            elif "refused" in str(e).lower():
                self._last_post_error = f"connection refused: {e}"
            else:
                self._last_post_error = str(e)
            logger.debug("query-sync (urllib) failed: %s", e)
            return None

    # ── Async query (submit + poll) ──────────────────────────────────

    def _post_async(self, query_str: str) -> str | None:
        """POST to /query (non-blocking). Returns UUID or None."""
        if self._base_url is None:
            return None
        url = f"{self._base_url}/query"
        payload = {"query": query_str}
        if self._uds_path is not None:
            data = self._uds_request("POST", "/query", payload, 10)
            if data is None:
                return None
            return data.get("uuid") or data.get("id")
        try:
            body = json.dumps(payload).encode("utf-8")
            req = Request(url, data=body,
                          headers={"Content-Type": "application/json",
                                   **self._auth_headers()},
                          method="POST")
            with _NO_PROXY_OPENER.open(req, timeout=10) as resp:
                raw = resp.read(_MAX_RESPONSE_BYTES + 1)
                if len(raw) > _MAX_RESPONSE_BYTES:
                    logger.debug("async submit response over %d-byte "
                                 "ceiling — refused", _MAX_RESPONSE_BYTES)
                    return None
                data = json.loads(raw.decode("utf-8"))
            return data.get("uuid") or data.get("id")
        except Exception as e:  # noqa: BLE001 — submit is best-effort
            logger.debug("async query submit failed: %s", e)
            return None

    def _get_result(self, uuid: str) -> dict[str, Any] | None:
        """GET /result/<uuid>. Returns response dict if ready, None if pending."""
        if self._base_url is None:
            return None
        url = f"{self._base_url}/result/{uuid}"
        if self._uds_path is not None:
            data = self._uds_request("GET", f"/result/{uuid}", None, 5)
            if data is not None and data.get("success") is not None:
                return data
            return None
        try:
            req = Request(url, method="GET",
                          headers=self._auth_headers())
            with _NO_PROXY_OPENER.open(req, timeout=5) as resp:
                raw = resp.read(_MAX_RESPONSE_BYTES + 1)
                if len(raw) > _MAX_RESPONSE_BYTES:
                    logger.warning("async result response over the "
                                   "%d-byte ceiling — refused",
                                   _MAX_RESPONSE_BYTES)
                    return None
                data = json.loads(raw.decode("utf-8"))
            if data.get("success") is not None:
                return data
            return None
        except Exception:  # noqa: BLE001 — poll is best-effort
            return None

    def query_cancellable(
        self,
        cpgql: str,
        *,
        timeout: int | None = None,
        cancel_check: Callable[[], bool] | None = None,
        poll_interval: float = 2.0,
        validate: bool = True,
        check_length: bool = True,
        isolate_scope: bool = False,
    ) -> JoernResult:
        """Submit a query asynchronously and poll until done or cancelled.

        ``cancel_check`` is called every ``poll_interval`` seconds.
        When it returns True the poll loop exits immediately with an
        error result.  Falls back to the blocking ``query()`` path if
        the async endpoint is unavailable.
        """
        if timeout is None:
            timeout = self._query_timeout_s

        # Same fail-fast as ``query()`` — see comment there.
        if self._restarting.is_set():
            return JoernResult(
                query=cpgql,
                errors=[_RESTARTING_ERROR],
            )

        if self._proc is not None and self._proc.poll() is not None:
            return JoernResult(
                query=cpgql,
                errors=["server process exited"],
            )

        if not self._cpg_loaded:
            return JoernResult(
                query=cpgql,
                errors=["no CPG loaded (call import_cpg first)"],
            )

        if self._lease_exhausted:
            return JoernResult(query=cpgql, errors=[_LEASE_CONFLICT_ERROR])

        if validate:
            err = _validate_query(cpgql, check_length=check_length)
            if err:
                return JoernResult(query=cpgql, errors=[err])

        seen_epoch = self._cpg_load_epoch
        payload = f"locally {{\n{cpgql}\n}}" if isolate_scope else cpgql
        uuid = self._post_async(self._lease_guard_prefix() + payload)
        if uuid is None:
            if isolate_scope:
                return JoernResult(query=cpgql, errors=["Joern async submission acknowledgement lost"],
                                   execution_incomplete=True)
            return self.query(cpgql, timeout=timeout, validate=False,
                              check_length=False, isolate_scope=isolate_scope)

        t0 = time.monotonic()
        deadline = t0 + timeout
        while time.monotonic() < deadline:
            if cancel_check is not None and cancel_check():
                # Poll cancellation alone leaves the REPL running the query.
                # A controller serializes this generation change and reports
                # queued requests as interrupted rather than replaying them.
                # Direct JoernServer users get the same fail-fast
                # contract via the restart interlock inside the helper.
                if not isolate_scope:
                    self._stop_for_cancel()
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                return JoernResult(
                    query=cpgql, errors=["cancelled"],
                    elapsed_ms=elapsed_ms,
                )

            resp = self._get_result(uuid)
            if resp is not None:
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                stdout = resp.get("stdout", "")
                stderr = resp.get("stderr", "")
                if (type(resp.get("success")) is not bool
                        or not isinstance(stdout, str) or not isinstance(stderr, str)):
                    return JoernResult(query=cpgql, errors=["malformed Joern query response"],
                                       execution_incomplete=True, elapsed_ms=elapsed_ms)
                success = resp["success"]

                if not success and not stdout and not stderr:
                    if isolate_scope:
                        return JoernResult(query=cpgql, errors=["Joern async query failed"], elapsed_ms=elapsed_ms)
                    logger.debug(
                        "async query returned empty failure; "
                        "falling back to sync path",
                    )
                    return self.query(
                        cpgql, timeout=max(1, timeout - int(time.monotonic() - t0)),
                        validate=False, check_length=False, isolate_scope=isolate_scope,
                    )

                if self._lease_swapped(stdout, stderr):
                    # A sibling session swapped the graph mid-poll.
                    # One bounded recovery, then retry on the SYNC
                    # path (query() carries its own single-retry
                    # bound) with the remaining budget.
                    if not self._recover_graph_lease(seen_epoch):
                        return JoernResult(
                            query=cpgql,
                            errors=[_LEASE_CONFLICT_ERROR],
                            elapsed_ms=elapsed_ms,
                        )
                    return self.query(
                        cpgql,
                        timeout=max(
                            1, timeout - int(time.monotonic() - t0)),
                        validate=False, check_length=False, isolate_scope=isolate_scope,
                    )
                errors: list[str] = []
                if not success:
                    detail = stderr[:500] or stdout[:500]
                    errors.append(f"query failed: {detail}")
                elif _has_scala_error(stdout + "\n" + stderr):
                    errors.append(f"query failed: {strip_ansi(stdout)[:500]}")
                flows, parse_errors = _parse_output(stdout)
                errors.extend(parse_errors)
                dark = _parse_dark_methods(stdout)
                return JoernResult(
                    query=cpgql, flows=flows, raw_output=stdout,
                    errors=errors, elapsed_ms=elapsed_ms,
                    dark_methods=dark,
                )

            time.sleep(poll_interval)

        elapsed_ms = int((time.monotonic() - t0) * 1000)
        # The server is stuck on this query.  Restart so subsequent
        # queries don't queue behind it.
        if not isolate_scope:
            self.restart()
        return JoernResult(
            query=cpgql, errors=["timeout (async poll)"], execution_incomplete=True,
            elapsed_ms=elapsed_ms,
        )

    def set_flow_semantics(self, rows: list[Any]) -> int:
        """Install learned FlowSemantic rows for subsequent taint queries.

        *rows* are ``packages.joern.semantics.SemanticRow`` items (or
        vocabulary-shaped strings/dicts, converted via
        ``rows_from_vocab``). Invalid rows and ``llm_prior``-provenance
        rows are dropped loudly by the semantics module. Returns the
        number of rows retained. Passing an empty list clears the
        installed semantics.
        """
        from .semantics import SemanticRow, filter_valid_rows, rows_from_vocab

        if rows and not isinstance(rows[0], SemanticRow):
            valid = rows_from_vocab(rows)
        else:
            valid, _rejected = filter_valid_rows(rows)
        self._flow_semantics = valid
        if valid:
            logger.info(
                "flow semantics installed: %d row(s) (%s)",
                len(valid),
                ", ".join(r.method for r in valid[:8]),
            )
        return len(valid)

    def close_workspace(self) -> None:
        """Close the active CPG and free memory."""
        resp = self._post_sync("workspace.reset", timeout=30)
        self._cpg_loaded = False
        self._graph_lease = None
        if resp and not resp.get("success", True):
            logger.warning("workspace.reset failed: %s",
                           resp.get("stderr", "")[:200])

    def retry_once_after_restart(
        self, call: Callable[[], JoernResult],
        *, max_wait_s: float | None = None,
    ) -> JoernResult:
        """Run *call*; retry exactly once if it hit a restart window.

        ``query()`` fails fast with ``_RESTARTING_ERROR`` while a
        restart is in flight — load-bearing at that layer (pre-fix,
        callers piled up on the restart lock for the whole boot + CPG
        reload). But at the taint-consumer layer a fail-fast is lost
        evidence: every claim whose query lands in the restart window
        books "no Joern evidence". So here we wait boundedly for the
        restart to finish and retry ONCE. The wait is pure polling on
        existing state (``restarting`` / ``_cpg_loaded``) — concurrent
        sweep threads wait independently, no new lock. One retry only,
        so the worst case is one restart-length wait per restart
        window, not per query — queries arriving after the first
        waiter proceed immediately once the restart completes.

        Only the restarting marker triggers the retry; timeouts,
        scala errors, and every other failure keep their existing
        fail-fast behavior. On deadline expiry, or when the retry
        fails too, the caller gets that failure as-is — never a loop.
        """
        result = call()
        if result.errors != [_RESTARTING_ERROR]:
            return result
        # Deadline derives from the import timeout the restart's CPG
        # re-import will use (the dominant phase of a restart), plus a
        # margin for stop + JVM boot. Trade-off on both constants at
        # their definitions.
        wait_s = (
            self._last_import_timeout or JoernTunables.import_timeout_s
        ) + _RESTART_RETRY_MARGIN_S
        # The caller's own time budget caps the wait: a query whose
        # remaining run budget was clamped to seconds must not block
        # minutes for the restart — it re-loses this one claim's
        # evidence but protects the run's wall clock and its sibling
        # workers.
        if max_wait_s is not None:
            wait_s = min(wait_s, max(0.0, max_wait_s))
        deadline = time.monotonic() + wait_s
        logger.info(
            "taint query hit restart window — waiting up to %.0fs "
            "for the restart, then retrying once", wait_s,
        )
        while time.monotonic() < deadline:
            if not self.restarting:
                # Restart concluded. Retry only if it actually
                # produced a loaded CPG — a FAILED restart clears
                # ``restarting`` with ``_cpg_loaded`` False, and
                # waiting further (or retrying) can only stall every
                # waiter for the full deadline on a server that
                # already reported failure.
                if not self._cpg_loaded:
                    return result
                retried = call()
                if retried.ok:
                    logger.info(
                        "taint query retried after server restart",
                    )
                return retried
            time.sleep(_RESTART_RETRY_POLL_S)
        return result

    # Back-compat alias: the retry seam predates its public name.
    _retry_once_after_restart = retry_once_after_restart

    def run_taint_query(
        self,
        source_method: str,
        sink_call: str,
        *,
        source_param: str | None = None,
        timeout: int | None = None,
        max_call_depth: int = 2,
        errors_out: list | None = None,
    ) -> list[TaintFlow]:
        """Run a source-to-sink taint query via the server.

        ``errors_out``: optional caller-supplied list that receives the
        underlying query errors.  An empty flow list is AMBIGUOUS
        without it — "no taint path exists" and "the query never ran
        (server restarting / timed out)" both return ``[]``, so a
        verdict-bearing caller would book a degraded query as a
        refutation.
        """
        if timeout is None:
            timeout = self._query_timeout_s
        from .escaping import escape_scala_string, validate_substitution_value
        from .runner import _build_taint_query

        if not validate_substitution_value(source_method):
            return []
        if not validate_substitution_value(sink_call):
            return []
        if source_param and not validate_substitution_value(source_param):
            return []

        safe_source = escape_scala_string(source_method)
        safe_sink = escape_scala_string(sink_call)
        query = _build_taint_query(safe_source, safe_sink, source_param,
                                   max_call_depth=max_call_depth)

        result = self.retry_once_after_restart(
            lambda: self.query(query, timeout=timeout, validate=True),
            max_wait_s=timeout,
        )
        if result.errors:
            logger.warning("server taint query errors: %s", result.errors)
            if errors_out is not None:
                errors_out.extend(result.errors)
        return result.flows

    def run_taint_exists_query(
        self,
        source_method: str,
        sink_call: str,
        *,
        timeout: int | None = None,
        max_call_depth: int = 2,
        errors_out: list | None = None,
    ) -> bool:
        """Check if a taint flow exists without full path reconstruction.

        Uses reachableBy (existence) instead of reachableByFlows (path
        reconstruction). Cheaper for callers that only need a yes/no answer.

        ``errors_out``: optional list receiving the underlying query
        errors (same contract as ``run_taint_query``). A bare False is
        AMBIGUOUS without it — "no flow exists" and "the query never
        ran" are indistinguishable, so a refutation-direction caller
        would book a degraded query as evidence of absence. Today's
        consumers are promotion-direction only; the channel exists so
        the next caller does not have to widen the return type.
        """
        if timeout is None:
            timeout = self._query_timeout_s
        from .escaping import escape_scala_string, validate_substitution_value
        from .runner import _build_taint_exists_query

        if not validate_substitution_value(source_method):
            return False
        if not validate_substitution_value(sink_call):
            return False

        safe_source = escape_scala_string(source_method)
        safe_sink = escape_scala_string(sink_call)
        query = _build_taint_exists_query(safe_source, safe_sink,
                                          max_call_depth=max_call_depth)

        result = self.retry_once_after_restart(
            lambda: self.query(query, timeout=timeout, validate=True),
            max_wait_s=timeout,
        )
        if errors_out is not None and result.errors:
            errors_out.extend(result.errors)
        if not result.ok:
            return False
        return "JOERN_EXISTS:true" in (result.raw_output or "")

    def run_taint_queries_batch(
        self,
        pairs: list[tuple[str, str]],
        *,
        timeout: int | None = None,
        max_call_depth: int = 2,
        errors_out: list | None = None,
    ) -> list[TaintFlow]:
        """Run multiple source→sink taint queries in a single REPL submission.

        Each pair is (source_method, sink_call).  Saves ~3-5s per pair by
        avoiding repeated Scala compilation overhead — imports are already
        in the persistent REPL session from warmup.

        ``errors_out``: optional caller-supplied list that receives the
        underlying query errors — same contract as
        :meth:`run_taint_query`: an empty flow list is AMBIGUOUS without
        it ("no taint path" and "the batch never ran" both return
        ``[]``), and a verdict-bearing caller must not book a degraded
        batch as a refutation.
        """
        if timeout is None:
            timeout = self._query_timeout_s
        if not pairs:
            return []

        from .escaping import escape_scala_string, validate_substitution_value

        valid_pairs = []
        for src, sink in pairs:
            if validate_substitution_value(src) and validate_substitution_value(sink):
                valid_pairs.append((escape_scala_string(src), escape_scala_string(sink)))
            else:
                logger.warning("batch: skipping invalid pair (%r, %r)", src[:40], sink[:40])

        if not valid_pairs:
            return []

        from .runner import SCALA_FLOW_EMIT_DEF, SCALA_JSON_ESC_DEF
        from .semantics import render_context_arg, render_semantics_decl
        sem_decl = render_semantics_decl(self._flow_semantics)
        sem_arg = render_context_arg(self._flow_semantics)
        lines = [
            "import io.joern.dataflowengineoss.queryengine._",
            "import io.joern.dataflowengineoss.language._",
            "import io.shiftleft.semanticcpg.language._",
            "import io.shiftleft.codepropertygraph.generated.nodes.CfgNode",
            "import scala.util.Try",
            # Shared escape helper for every JSON-string interpolation
            # below (visible inside the per-pair locally{} blocks).
            SCALA_JSON_ESC_DEF,
            # Shared record emitter: one classic JOERN_FLOW line for a
            # short record, ordered JOERN_FLOW_PART chunk lines for an
            # oversized one — REPL rendering caps wrap/truncate a
            # single overlong line and the record is lost in transit.
            SCALA_FLOW_EMIT_DEF,
        ]
        if sem_decl:
            lines.append(sem_decl.rstrip("\n"))
        lines += [
            f"val batchConfig = EngineConfig(maxCallDepth = {max_call_depth})",
            (
                "implicit val batchContext: EngineContext = "
                f"EngineContext({sem_arg}config = batchConfig)"
            ),
        ]

        # Transport and echo discipline (three interacting REPL facts,
        # all observed on the supported joern line):
        # * println output does NOT come back through /query-sync —
        #   flows must ride the FINAL EXPRESSION's string echo, exactly
        #   like tiered_taint.sc / _build_taint_query do.
        # * a bare `val flowsN = ....l` at top level echoes the fully
        #   pretty-printed node list, flooding (and truncating) the
        #   response — each pair runs inside locally{} so intermediate
        #   vals never echo.
        # * interpolator dollars are single ($ln): a doubled $$ is
        #   Scala's ESCAPED literal dollar and would emit the JSON
        #   un-interpolated.
        lines.append(
            "val raptorBatchLines = "
            "scala.collection.mutable.ListBuffer.empty[String]"
        )
        for i, (src, sink) in enumerate(valid_pairs):
            lines.append(
                f'locally {{\n'
                f'val src{i} = cpg.method.name("{src}").parameter\n'
                f'val snk{i} = cpg.call.name("{sink}").argument\n'
                f'val flows{i} = snk{i}.reachableByFlows(src{i}).take(50).l\n'
                f'flows{i}.foreach {{ flow =>\n'
                f'  val steps = flow.elements.map {{ e =>\n'
                f'    val ln = e.lineNumber.getOrElse(0)\n'
                f'    val cd = jsonEsc(e.code.take(200))\n'
                f'    val (fn, fl) = e match {{\n'
                f'      case n: CfgNode =>\n'
                f'        (Try(n.method.name).getOrElse(""), Try(n.method.filename).getOrElse(""))\n'
                f'      case _ => ("", "")\n'
                f'    }}\n'
                f'    val fnEsc = jsonEsc(fn)\n'
                f'    val flEsc = jsonEsc(fl)\n'
                f'    s"""{{"line":$ln,"code":"$cd","function":"$fnEsc","file":"$flEsc"}}"""\n'
                f'  }}.mkString(",")\n'
                '  raptorBatchLines ++= flowRecordLines(steps)\n'
                f'}}\n'
                f'}}'
            )

        lines.append(
            '"JOERN_FLOWS_START\\n" + raptorBatchLines.mkString("\\n") '
            '+ "\\nJOERN_FLOWS_END"'
        )
        query = "\n".join(lines)

        result = self.retry_once_after_restart(
            lambda: self.query(
                query, timeout=timeout, validate=True, check_length=False,
            ),
            max_wait_s=timeout,
        )
        if result.errors:
            logger.warning("batch taint query errors: %s", result.errors)
            if errors_out is not None:
                errors_out.extend(result.errors)
        return result.flows

    def _submit_query(
        self,
        content: str,
        *,
        timeout: int = 300,
        cancel_check: Callable[[], bool] | None = None,
    ) -> JoernResult:
        if cancel_check is not None:
            return self.query_cancellable(
                content, timeout=timeout, cancel_check=cancel_check,
                validate=True, check_length=False,
            )
        return self.query(
            content, timeout=timeout, validate=True, check_length=False,
        )

    def run_tiered_sweep(
        self,
        *,
        timeout: int | None = None,
        lang_profile: Any | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> JoernResult:
        """Run the tiered taint sweep with per-language tuning.

        Reads tiered_taint.sc, substitutes placeholders from the
        lang_profile (or defaults to Python profile), and submits.
        When *cancel_check* is provided, uses the async submit+poll
        path so the caller can abort mid-query.
        """
        if timeout is None:
            timeout = self._query_timeout_s

        script_path = Path(__file__).parent / "queries" / "tiered_taint.sc"
        if not script_path.exists():
            return JoernResult(
                query="tiered_taint.sc",
                errors=[f"script not found: {script_path}"],
            )

        if lang_profile is None:
            from .lang_config import DEFAULT
            lang_profile = DEFAULT

        content = script_path.read_text(encoding="utf-8")

        # Escaped per element: profiles ship static curated sinks, but
        # this render point takes ANY lang_profile — convention is not
        # a contract (same rule as lang_config.scala_string_list).
        sink_items = ", ".join(
            f'"{escape_scala_string(s)}"' for s in lang_profile.sinks
        )
        content = content.replace("__DANGEROUS_SINKS__", f"List({sink_items})")
        content = content.replace(
            "__EFFECTIVE_DEPTH__", str(lang_profile.max_call_depth),
        )
        content = content.replace(
            "__MAX_ARGS__", str(lang_profile.max_args_to_allow),
        )
        content = content.replace(
            "__MAX_OUTPUT_ARGS__", str(lang_profile.max_output_args_expansion),
        )

        from .semantics import render_context_arg, render_semantics_decl
        content = content.replace(
            "__SEMANTICS_DECL__\n", render_semantics_decl(self._flow_semantics),
        )
        content = content.replace(
            "__CTX_SEMANTICS__", render_context_arg(self._flow_semantics),
        )

        return self._submit_query(
            content, timeout=timeout, cancel_check=cancel_check,
        )

    def run_summary_batch(
        self,
        method_names: list[str],
        *,
        timeout: int | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> dict[str, JoernMethodSummary]:
        """Run taint-rule, precondition, and return summaries for multiple methods.

        Composes all three summary scripts into a single REPL submission
        to amortise the Scala compilation cost across all methods.
        Returns a dict keyed by method name.
        """
        if not method_names:
            return {}
        if not self._cpg_loaded:
            logger.warning("run_summary_batch: no CPG loaded")
            return {}
        if timeout is None:
            timeout = self._query_timeout_s

        from .runner import _build_summary_batch_query, parse_summary_output

        query = _build_summary_batch_query(method_names)
        if query is None:
            logger.warning("run_summary_batch: invalid method names")
            return {}

        if cancel_check is not None:
            result = self.query_cancellable(
                query, timeout=timeout, cancel_check=cancel_check,
                validate=True, check_length=False,
            )
        else:
            result = self.query(
                query, timeout=timeout, validate=True, check_length=False,
            )

        if result.errors:
            logger.warning("summary batch errors: %s", result.errors)
            return {}

        return parse_summary_output(result.raw_output)

    @classmethod
    def from_tunables(
        cls,
        tunables: JoernTunables | None = None,
        *,
        orphan_idle_ttl_s: float | None = None,
        confined: bool = False,
        graph_read_paths: tuple[str, ...] = (),
    ) -> JoernServer:
        """Create a server instance from JoernTunables.

        ``orphan_idle_ttl_s`` is a construction-site concern, not a
        tunable: whether the server is lifecycle-recorded (long
        default horizon) or run-private (short horizon) is decided by
        WHO is constructing, so it rides as an explicit kwarg here.
        """
        if tunables is None:
            tunables = JoernTunables()
        return cls(
            heap_mb=tunables.heap_mb,
            heap_is_derived=tunables.heap_is_derived,
            query_timeout_s=tunables.query_timeout_s,
            orphan_idle_ttl_s=orphan_idle_ttl_s,
            confined=confined,
            graph_read_paths=graph_read_paths,
        )

    @classmethod
    def connect_existing(
        cls,
        *,
        port: int,
        auth_user: str,
        auth_password: str,
        heap_mb: int | None = None,
        query_timeout_s: int = _QUERY_TIMEOUT_S,
        socket_path: str | None = None,
    ) -> JoernServer:
        """Build a client handle for an already-running server.

        Legacy internal transport adapter; application sharing uses graph leases.
        Goes through ``__init__`` so EVERY instance field — including
        any added later — gets its default: the previous ``__new__``-
        based field copy in ``lifecycle._connect_existing`` omitted
        ``_flow_semantics`` and ``_last_import_timeout``, so tiered
        sweeps / batch taint queries on a reused handle crashed with
        AttributeError (the same bug class already documented for
        ``_restarting``). ``_proc`` stays None: a reuse handle does not
        own the server process, so ``stop()``/``__del__`` are no-ops.
        """
        srv = cls(heap_mb=heap_mb, query_timeout_s=query_timeout_s)
        srv._port = port
        srv._base_url = f"http://127.0.0.1:{port}"
        srv._auth_user = auth_user
        srv._auth_password = auth_password
        srv._uds_path = socket_path
        # Reuse handles never own the socket directory — the process
        # that booted the server (or its supervisor) cleans it up.
        srv._uds_dir = None
        srv._external_endpoint = True
        return srv

    @property
    def port(self) -> int | None:
        return self._port

    @property
    def pid(self) -> int | None:
        return self._proc.pid if self._proc else None

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop()

    def __del__(self) -> None:
        try:
            self.stop()
        except Exception:  # noqa: BLE001, S110 — __del__ may run during interpreter teardown where module globals (logger, signal, subprocess, os, shutil) are unreliable; a raise here only spams stderr
            pass
