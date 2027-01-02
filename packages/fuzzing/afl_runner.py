#!/usr/bin/env python3
"""
RAPTOR AFL++ Runner

Orchestrates AFL++ fuzzing campaigns with parallel workers.
"""

import contextlib
import os
import re
import shutil
import signal
import subprocess
import sys
import threading

# _run_probe, _run_trusted: RAPTOR-chosen tool probes only (afl-fuzz --help
# checks) — no namespace overhead. Tools that PARSE the target's
# bytes (strings) go through core.binary.inspect (full sandbox).
# Full sandbox for afl-showmap AND the afl-fuzz campaign itself (both
# execute the untrusted target binary): network block + Landlock
# (target=output=self.output_dir — AFL reads and writes the same
# corpus/queue/crash directories) + seccomp + rlimits.
# The sandbox has no background/Popen API, so each afl-fuzz instance
# runs as a BLOCKING `core.sandbox.run` call on a supervising thread
# (`_SandboxedAFLInstance`). That works because AFL's control surface
# is the filesystem, not the process: the monitor loop reads
# `fuzzer_stats` and `crashes/` from the output directory.
import time
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

if TYPE_CHECKING:
    from core.sandbox._pathpin import PythonRuntimeAlias

from core.atomic_fs import (
    open_exclusive_artifact,
    write_new_bytes,
    write_new_text,
)
from core.binary.inspect import inspect_binary as _inspect_binary
from core.logging import get_logger
from core.sandbox import SandboxLaunchCancelledError, SandboxSetupError
from core.sandbox import keeps_exploits_contained, run as _sandbox_run
from core.sandbox import run_trusted as _run_trusted
from core.sandbox.context import untrusted_fresh_procfs_required
from core.sandbox.preexec import cpu_limits_for_wall_time
from core.sandbox.probe_run import run_probe as _run_probe
from core.sandbox.python_paths import python_tool_paths
from core.sandbox.settings import bind_settings
from core.security._launch_turn import launch_turn_policy
from core.security.log_sanitisation import sanitise_for_terminal
from core.source import open_regular
from packages.fuzzing.seed_corpus import prepare_builtin_seed_corpus
from packages.fuzzing.smt_seed import ensure_real_seed_dir

logger = get_logger()

_AFL_INT_RE = re.compile(r"^-?\d+")

# Host /proc root used by the campaign-stop pid recovery. A module
# binding (not a literal) so tests can point the scan at a fabricated
# tree instead of the live process table.
_PROC_ROOT = Path("/proc")


def _proc_starttime(pid: int) -> str | None:
    """``starttime`` (field 22 of ``/proc/<pid>/stat``) — the standard
    pid-reuse discriminator: the kernel assigns it once, at fork, so a
    recycled pid carries a different value and a recorded
    (pid, starttime) pair that still matches proves the recorded
    process incarnation — not a stranger that inherited its pid — is
    the one about to be signalled. Parsed after the last ``)`` because
    comm (field 2) is attacker-arbitrary bytes and may itself contain
    spaces and parentheses. None when unreadable (process gone, or no
    procfs off-Linux).
    """
    try:
        stat = (_PROC_ROOT / str(pid) / "stat").read_bytes().decode(
            "utf-8", errors="replace",
        )
    except OSError:
        return None
    close_paren = stat.rfind(")")
    if close_paren < 0:
        return None
    fields = stat[close_paren + 2:].split()
    idx = 22 - 3  # fields[0] is stat field 3
    if len(fields) <= idx:
        return None
    return fields[idx]

# Stats keys that can carry the path/corpus discovery count across AFL++
# versions. Single source of truth — raptor_agentic's fuzz phase summary
# consumes the same tuple so the two lists cannot drift.
AFL_PATHS_FOUND_KEYS = (
    "paths_found", "corpus_found", "queued_paths", "cur_path", "corpus_count",
)
_AFL_CRASH_EXECS_RE = re.compile(r"(?:^|,)execs:(\d+)(?:,|$)")

# afl-showmap -C batch-mode summary banner (stderr), e.g.
# "A coverage of 123 edges were achieved out of 65536 existing (0.19%)
#  with 42 input files." — verified against afl-showmap++4.33c.
_SHOWMAP_SUMMARY_RE = re.compile(
    r"coverage of (\d+) edges? were achieved out of (\d+) existing"
    r" \((\d+(?:\.\d+)?)%\) with (\d+) input files"
)
# One union-map entry per line: "edge_id" or "edge_id:hit_count".
_SHOWMAP_EDGE_RE = re.compile(r"^\d+(?::\d+)?$")

# Byte budgets for host-side reads of target-writable files. The fuzz
# output dir is writable by the (attacker-built) target during the
# campaign, so every file read back — logs, edge maps, fuzzer_stats —
# must be bounded (the libFuzzer runner's _MAX_PARSE_BYTES and the
# coverage bridge's _MAX_CAPTURE_BYTES are the sibling caps). Real
# artifacts are orders of magnitude smaller than every cap here.
_MAX_SHOWMAP_MAP_BYTES = 16 * 1024 * 1024
_MAX_STATS_BYTES = 1024 * 1024
_SHOWMAP_CONSOLE_TAIL_BYTES = 64 * 1024

# When core_pattern pipes to an external handler (apport, systemd-
# coredump, abrt), the handler delays process termination past a low
# per-execution timeout, causing AFL to misclassify crashes as hangs.
# 5 000 ms gives the handler time to finish while remaining fast
# enough for practical fuzzing.
_PIPED_CORE_TIMEOUT_FLOOR_MS = 5000

# Aggregate campaign-scratch ceiling (MiB). The sandbox's RLIMIT_FSIZE
# bounds each FILE the fuzzed target writes, not the TREE: AFL queue
# entries, crash/corpus files and tool temp files are many separate
# files, so a hostile or pathological target can fill the backing
# filesystem while every individual file stays under the per-file cap.
# The campaign monitor loop polls the output tree and stops the
# campaign (crashes found so far are preserved) once it exceeds this
# bound. RAPTOR_FUZZ_SCRATCH_MAX_MB overrides per run; 0 disables the
# check (for dedicated scratch filesystems whose mount provides the
# bound). Both directions on the value: LOWER cuts runaway growth
# sooner but can stop legitimately corpus-heavy campaigns early;
# HIGHER tolerates bigger corpora at the cost of later detection —
# 50 GiB is several times any corpus a bounded-duration campaign
# legitimately accumulates, while still well under typical host
# filesystem headroom.
_DEFAULT_SCRATCH_MAX_MB = 50 * 1024


# Re-exported for callers/tests; implementation shared with the
# libFuzzer runner and the capability probes.
from packages.fuzzing.env_hygiene import scrub_identity_env  # noqa: E402
from packages.fuzzing.output_hygiene import strip_terminal_controls  # noqa: E402


def _bind_tool_env(cmd: list[str], env: dict) -> list[str]:
    """Run ``cmd`` with AFL++'s own settings exported for that one exec.

    Launches beside a live credential keep only allowlisted environment
    names, so ``AFL_*`` and ``ASAN_OPTIONS`` in ``env`` are dropped there:
    AFL_PATH (binary-only tracers), the fork server timeout and the ASAN
    memory cap would silently vanish. Bind these non-secret values in argv
    and leave the credential filter intact. They are positional arguments,
    never shell text.
    """
    return bind_settings(cmd, env, [
        name for name in env if name.startswith("AFL_") or name == "ASAN_OPTIONS"])


class _SandboxedAFLInstance:
    """One afl-fuzz instance: a blocking ``core.sandbox.run`` call on a
    supervising thread.

    Containment matches the afl-showmap / libFuzzer siblings: network
    namespace deny, Landlock writes confined to the AFL output
    directory, seccomp escape-vector blocklist, rlimits. Reads are
    restricted to system/tool runtimes and the declared target, corpus
    and support paths. The untrusted floor refuses a weaker backend
    unless the operator explicitly consents — matching afl-showmap
    and libFuzzer.

    Lifetime: afl-fuzz self-terminates via ``-V <duration>`` and the
    sandbox ``timeout=`` is a wedge net above that. Early stop
    (max_crashes reached, operator interrupt) SIGTERMs the afl-fuzz
    process located by scanning ``/proc`` for this instance's unique
    argv — the host sees the real PID even when the sandbox runs the
    campaign in a PID namespace, and afl-fuzz installs a SIGTERM
    handler that stops the campaign and reaps the target. The scan
    only nominates a candidate; signal delivery is identity-verified
    (pidfd, or (pid, starttime) re-checked at kill time — see
    ``_host_pid_handle``), never a bare cmdline-matched pid.
    """

    _JOIN_GRACE_S = 15

    def __init__(
        self,
        *,
        name: str,
        cmd: list[str],
        env: dict,
        stdout_path: Path,
        stderr_path: Path,
        output_dir: Path,
        readable_paths: "list[str | PythonRuntimeAlias]",
        timeout_s: int,
        rootfs: Path | None = None,
    ) -> None:
        self.name = name
        self.cmd = list(cmd)
        self.env = env
        self.stdout_path = stdout_path
        self.stderr_path = stderr_path
        self.output_dir = output_dir
        self.readable_paths = list(readable_paths)
        self.timeout_s = timeout_s
        # Env-built campaigns: run afl-fuzz from the exported AFL++
        # image rootfs (sandbox image-rootfs mode). The target/output
        # host dirs are bound at their original paths inside the new
        # root, so the -o wiring and the monitor loop's host-side
        # reads are unchanged; everything else the campaign needs must
        # live under those binds (the public sandbox API forwards
        # readable_paths only under restrict_reads).
        self.rootfs = rootfs
        self.result: subprocess.CompletedProcess | None = None
        self.error: BaseException | None = None
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._run, name=f"afl-{name}", daemon=True,
        )

    def start(self) -> None:
        self._thread.start()

    def _run(self) -> None:
        try:
            # Exclusive-create the instance logs (lstat-honest
            # pre-unlink + O_EXCL|O_NOFOLLOW): they live under
            # output_dir/raptor-logs — inside every instance's
            # sandbox write grant — so a master instance's live
            # child can plant a symlink/FIFO at a secondary's
            # predictable log names before this open runs. A bare
            # "wb" open would follow the symlink (write laundering)
            # or block on the FIFO.
            with os.fdopen(
                open_exclusive_artifact(self.stdout_path, replace=True),
                "wb",
            ) as stdout_fp, os.fdopen(
                open_exclusive_artifact(self.stderr_path, replace=True),
                "wb",
            ) as stderr_fp:
                extra = {}
                if self.rootfs is not None:
                    extra["rootfs"] = str(self.rootfs)
                fresh_procfs = untrusted_fresh_procfs_required()
                with launch_turn_policy(cancelled=self._stop.is_set,
                                        long_running=f"AFL instance {self.name}"):
                    self.result = _sandbox_run(
                        _bind_tool_env(self.cmd, self.env),
                        keep_limits=keeps_exploits_contained(),
                        block_network=True,
                        require_fresh_procfs=fresh_procfs,
                        omit_proc_reads=not fresh_procfs,
                        restrict_reads=True,
                        private_sysv_shm=sys.platform == "linux",
                        target=str(self.output_dir),
                        output=str(self.output_dir),
                        readable_paths=self.readable_paths,
                        tool_paths=python_tool_paths(self.cmd[0]) if self.rootfs is None else None,
                        cwd=str(self.output_dir),
                        env=self.env,
                        stdout=stdout_fp,
                        stderr=stderr_fp,
                        timeout=self.timeout_s,
                        # afl-fuzz and its fork server each live for the whole
                        # campaign. The target inherits the budget too, but the
                        # CPU limit is not what stops a hanging input: each
                        # forked run starts at zero, and afl-fuzz kills it.
                        limits=cpu_limits_for_wall_time(self.timeout_s),
                        caller_label=f"afl-fuzz-{self.name}",
                        # The target can read /proc/cpuinfo, /etc/os-release
                        # etc. — overlay the generic persona so the real
                        # host fingerprint never reaches attacker code
                        # (matches the afl-showmap call; smoke-verified in
                        # image-rootfs mode).
                        sanitise_host_fingerprint=True,
                        **extra,  # type: ignore[arg-type]
                    )
        except SandboxLaunchCancelledError:
            logger.info("AFL instance %s stopped before it started", self.name)
        except BaseException as exc:  # noqa: BLE001 — surfaced by the monitor loop
            self.error = exc

    def is_running(self) -> bool:
        return self._thread.is_alive()

    def returncode(self) -> int | None:
        if self.result is not None:
            return self.result.returncode
        return None

    def _cmdline_matches(self, pid: int) -> bool:
        """True when ``/proc/<pid>/cmdline`` names this instance's
        afl-fuzz: ``afl-fuzz`` argv0, the campaign output directory,
        and this instance's name after ``-M``/``-S``.
        """
        try:
            raw = (_PROC_ROOT / str(pid) / "cmdline").read_bytes()
        except OSError:
            return False
        args = [
            a.decode("utf-8", errors="replace")
            for a in raw.split(b"\0") if a
        ]
        if not args or Path(args[0]).name != "afl-fuzz":
            return False
        if str(self.output_dir) not in args:
            return False
        for flag in ("-M", "-S"):
            try:
                idx = args.index(flag)
            except ValueError:
                continue
            if idx + 1 < len(args) and args[idx + 1] == self.name:
                return True
        return False

    @staticmethod
    def _open_pidfd(pid: int) -> int | None:
        """A pidfd for ``pid``, or None where pidfds are unavailable
        (pre-5.3 kernels, off-Linux) or the process is already gone.
        """
        opener = getattr(os, "pidfd_open", None)
        sender = getattr(signal, "pidfd_send_signal", None)
        if opener is None or sender is None:
            return None
        try:
            return opener(pid)
        except OSError:
            return None

    def _host_pid_handle(self) -> tuple[int, int | None, str | None] | None:
        """Pinned identity handle for this instance's afl-fuzz host
        process: ``(pid, pidfd, starttime)``.

        AFL writes only its namespace-local PID into ``fuzzer_stats``,
        which is useless for host-side signalling — a /proc argv scan
        recovers the host PID instead. But a cmdline match alone must
        never be a kill credential (pid reuse between scan and signal;
        argv is attacker-choosable by target code in the sandbox), so
        the scan only NOMINATES a candidate and then pins its
        incarnation: open a pidfd (which names exactly one process
        incarnation), then re-verify cmdline + starttime AFTER the pin
        — a pid recycled before the pidfd opened cannot pass the
        re-check, because starttime is assigned once per incarnation.
        Where pidfds are unavailable the (pid, starttime) pair is the
        pinned identity and is re-verified immediately before each
        kill instead.

        Residual, deliberate: a sandboxed target can still exec a
        decoy whose argv mimics afl-fuzz and absorb the stop signal —
        both the decoy and the real fuzzer are same-uid processes in
        our own sandbox, so no scan can tell them apart. The blast
        radius is bounded to one verified same-sandbox process and the
        sandbox ``timeout=`` wedge net still reaps the campaign.
        """
        try:
            proc_entries = list(_PROC_ROOT.iterdir())
        except OSError:
            return None
        for pid_dir in proc_entries:
            if not pid_dir.name.isdigit():
                continue
            pid = int(pid_dir.name)
            # Kill doctrine: pid <= 1 is never a signal target,
            # whatever the (scannable, spoofable) cmdline claims.
            if pid <= 1:
                continue
            if not self._cmdline_matches(pid):
                continue
            starttime = _proc_starttime(pid)
            if starttime is None:
                continue  # exited between the match and the pin
            pidfd = self._open_pidfd(pid)
            # Re-verify after pinning: if the pid was recycled between
            # the cmdline match and the pidfd open / starttime read,
            # the recycled incarnation cannot present both the same
            # argv and the same starttime.
            if (_proc_starttime(pid) != starttime
                    or not self._cmdline_matches(pid)):
                if pidfd is not None:
                    with contextlib.suppress(OSError):
                        os.close(pidfd)
                continue
            return pid, pidfd, starttime
        return None

    def _signal_verified(
        self,
        pid: int,
        pidfd: int | None,
        starttime: str | None,
        sig: signal.Signals,
    ) -> bool:
        """Deliver ``sig`` to the pinned afl-fuzz incarnation only.

        pidfd path: race-free by construction — the fd names one
        process incarnation, so a recycled pid can never absorb the
        signal (ESRCH means the pinned process already exited).
        Fallback path (no pidfd support): re-verify (cmdline,
        starttime) immediately before the kill; the residual window is
        the single instruction between the re-read and ``os.kill``,
        minimised rather than eliminated. Returns True only when a
        signal was actually sent.
        """
        if pidfd is not None:
            try:
                signal.pidfd_send_signal(pidfd, sig)
            except OSError:
                return False
            return True
        if _proc_starttime(pid) != starttime or not self._cmdline_matches(pid):
            return False
        try:
            os.kill(pid, sig)
        except (ProcessLookupError, PermissionError):
            return False
        return True

    def request_stop(self) -> None:
        """Stop the campaign: SIGTERM afl-fuzz, escalate to SIGKILL.

        Every signal goes through the verified-identity handle from
        ``_host_pid_handle`` (pidfd, or (pid, starttime) re-verified
        at kill time) — never a bare cmdline-scanned pid.
        """
        self._stop.set()  # A launch still waiting to start never does.
        if not self.is_running():
            return
        handle = self._host_pid_handle()
        deadline = time.monotonic() + self._JOIN_GRACE_S
        while handle is None and self.is_running() and time.monotonic() < deadline:
            # The launch may be past its last stop check with no process yet.
            self._thread.join(0.2)
            handle = self._host_pid_handle()
        signalled = False
        try:
            if handle is not None:
                pid, pidfd, starttime = handle
                signalled = self._signal_verified(
                    pid, pidfd, starttime, signal.SIGTERM,
                )
            self._thread.join(self._JOIN_GRACE_S)
            if self._thread.is_alive() and handle is not None and signalled:
                pid, pidfd, starttime = handle
                self._signal_verified(pid, pidfd, starttime, signal.SIGKILL)
                self._thread.join(5)
        finally:
            if handle is not None and handle[1] is not None:
                with contextlib.suppress(OSError):
                    os.close(handle[1])
        if self._thread.is_alive():
            logger.warning(
                "AFL instance %s did not stop on request; the sandbox "
                "timeout (%ss) will reap it",
                self.name, self.timeout_s,
            )


class AFLRunner:
    """Manages AFL++ fuzzing campaigns."""

    # AFL++ power schedules: explore (default), exploit, coe, fast, lin, quad,
    # rare. See docs/AFLplusplus/docs/power_schedules.md.
    # Binary-only instrumentation modes for uninstrumented targets:
    # 'auto' probes what this AFL++ install ships (QEMU first — the
    # long-standing default — then FRIDA); explicit values force one
    # tracer and fail with install guidance when it is absent.
    _VALID_BINARY_ONLY_MODES: ClassVar[set[str]] = {"auto", "qemu", "frida"}
    # Class-level defaults so partially-constructed runners (the
    # established __init__-bypass test pattern) behave like mode=auto.
    binary_only_mode: str = "auto"
    # Crash entries of the last collection that were no plain file, safe to
    # print, for the report. The copy step adds what it leaves out itself.
    crash_inputs_left_out: tuple[str, ...] = ()
    _binary_only_support_dir: str | None = None

    # Default per-exec memory cap (MB) for the fuzzed target, matching
    # the 2048 the libFuzzer-family runners pass as -rss_limit_mb.
    # AFL campaigns previously ran with no -m at all, and the sandbox
    # rlimit default keeps RLIMIT_AS off (ASAN concession) — so a
    # hostile or buggy target's allocations were unbounded.
    # Scope: the cap bounds the COMMON failure — a non-adversarial,
    # non-ASAN target hitting a runaway allocation path. It is NOT an
    # adversarial boundary (see _detect_target_asan: the probe is
    # target-steerable and the ASAN-side bound is best-effort); the
    # detection-independent backstop is the sandbox itself. Both
    # directions on the value:
    #  * LOWER and legitimately large targets (image/video decoders,
    #    template-heavy parsers with big working sets) start dying as
    #    false OOM crashes at calibration;
    #  * HIGHER (or 0 = off) and the cap stops bounding confined-code
    #    memory — parallel instances can drive the host into swap from
    #    inside the sandbox.
    # 0 disables. Operators can also override per campaign: the flag
    # is emitted BEFORE extra_afl_flags and afl-fuzz getopt takes the
    # LAST occurrence, so `-m <n>` / `-m none` in extra flags wins.
    mem_limit_mb: int = 2048
    # Resolved per campaign by run_fuzzing (strings-based ASAN probe):
    # ASAN targets cannot take the RLIMIT_AS-based -m (shadow VA
    # reservation), so their cap moves to ASAN_OPTIONS
    # hard_rss_limit_mb. Class default keeps __init__-bypass
    # constructions on the plain capped path.
    _target_has_asan: bool = False

    _VALID_POWER_SCHEDULES: ClassVar[set[str]] = {
        "explore", "exploit", "coe", "fast", "lin", "quad", "rare", "seek",
    }

    def __init__(
        self,
        binary_path: Path,
        corpus_dir: Path | None = None,
        output_dir: Path | None = None,
        dict_path: Path | None = None,
        input_mode: str = "stdin",
        check_sanitizers: bool = False,
        recompile_guide: bool = False,
        use_showmap: bool = False,
        cmplog_binary: Path | None = None,
        power_schedule: str = "fast",
        use_laf_intel: bool = True,
        deterministic: bool = False,
        custom_mutator: Path | None = None,
        seed_profile: str = "default",
        extra_afl_flags: list[str] | None = None,
        binary_only_mode: str = "auto",
        sandbox_rootfs: Path | str | None = None,
        binary_in_rootfs: str | None = None,
        afl_fuzz_path: str | None = None,
        cmplog_in_rootfs: str | None = None,
        mem_limit_mb: int = 2048,
    ) -> None:
        self.binary = Path(binary_path).resolve()
        if not self.binary.exists():
            msg = f"Binary not found: {binary_path}"
            raise FileNotFoundError(msg)

        if not self.binary.is_file():
            msg = f"Path is not a file: {binary_path}"
            raise ValueError(msg)

        if not self.binary.stat().st_mode & 0o111:  # Check if executable
            msg = f"Binary is not executable: {binary_path}"
            raise PermissionError(msg)

        # Anchor default output to RaptorConfig.get_out_dir() so
        # fuzz output lands under the operator-configured run
        # base, NOT a literal `out/` relative to whatever
        # cwd the script happened to launch from. Pre-fix
        # `Path(f"out/fuzz_{name}")` was relative to the current
        # working directory at runner-construction time. Two
        # failure modes:
        #   * Operator running RAPTOR from `~/work/foo/` got
        #     fuzz output in `~/work/foo/out/fuzz_*` instead of
        #     the configured project run dir.
        #   * Script invoked via cron / systemd / CI from `/`
        #     wrote `/out/fuzz_*` (or failed with permission
        #     denied), polluting the root filesystem.
        # `RaptorConfig.get_out_dir()` resolves to the active
        # project's run dir (or DEFAULT_OUTPUT_BASE when no
        # project is active) per the standard run-lifecycle
        # rule.
        # resolve(): the campaign's afl-fuzz children run inside the
        # sandbox with a different cwd, so a relative --out/--corpus
        # from the operator dies there with "Unable to create <dir>"
        # while looking perfectly valid from the parent process.
        if output_dir:
            self.output_dir = Path(output_dir).resolve()
        else:
            from core.config import RaptorConfig
            self.output_dir = (RaptorConfig.get_out_dir()
                               / f"fuzz_{self.binary.stem}").resolve()
        # Resolve corpus AFTER output_dir so the default-corpus
        # path can anchor under output_dir (rather than CWD), and
        # AFTER seed_profile is set — _create_default_corpus selects
        # builtin seeds by profile, so assigning the profile later
        # silently dropped a non-default profile on this path.
        self.seed_profile = seed_profile
        self.corpus_dir = (Path(corpus_dir).resolve() if corpus_dir
                           else self._create_default_corpus())
        self.dict_path = Path(dict_path).resolve() if dict_path else None
        self.input_mode = input_mode
        self.check_sanitizers = check_sanitizers
        self.recompile_guide = recompile_guide
        self.use_showmap = use_showmap
        self.extra_afl_flags = list(extra_afl_flags or [])

        # AFL++ advanced features
        self.cmplog_binary = Path(cmplog_binary).resolve() if cmplog_binary else None
        if self.cmplog_binary and not self.cmplog_binary.exists():
            msg = f"CmpLog binary not found: {cmplog_binary}"
            raise FileNotFoundError(msg)
        if power_schedule not in self._VALID_POWER_SCHEDULES:
            msg = (
                f"Invalid power schedule '{power_schedule}'. "
                f"Choose from: {sorted(self._VALID_POWER_SCHEDULES)}"
            )
            raise ValueError(msg)
        self.power_schedule = power_schedule
        self.use_laf_intel = use_laf_intel
        self.deterministic = deterministic
        if mem_limit_mb < 0:
            msg = (f"mem_limit_mb must be >= 0 (0 disables the cap): "
                   f"{mem_limit_mb}")
            raise ValueError(msg)
        self.mem_limit_mb = int(mem_limit_mb)
        self.custom_mutator = Path(custom_mutator).resolve() if custom_mutator else None
        if self.custom_mutator and not self.custom_mutator.exists():
            msg = f"Custom mutator not found: {custom_mutator}"
            raise FileNotFoundError(msg)

        # Binary-only instrumentation mode for uninstrumented targets:
        # auto (probe QEMU then FRIDA support), or an explicit tracer.
        # Resolution happens at campaign start, not here — probing the
        # install for a target that turns out to be instrumented would
        # be wasted work and noise.
        if binary_only_mode not in self._VALID_BINARY_ONLY_MODES:
            msg = (
                f"Invalid binary-only mode '{binary_only_mode}'. "
                f"Choose from: {sorted(self._VALID_BINARY_ONLY_MODES)}"
            )
            raise ValueError(msg)
        self.binary_only_mode = binary_only_mode
        # Directory of the resolved tracer artifact, exported as
        # AFL_PATH so afl-fuzz finds a tracer that does not live next
        # to its own binary (e.g. /usr/lib/afl).
        self._binary_only_support_dir: str | None = None
        # Tracer mode the campaign actually ran with (None for natively
        # instrumented targets); run_showmap mirrors it so coverage
        # replay uses the same -Q/-O flags as the campaign.
        self._resolved_binary_mode: str | None = None

        # Telemetry: instantiated lazily by run() to avoid creating
        # the events file when callers only build commands for tests.
        self.telemetry = None
        # Set by run_fuzzing: True when every instance died without a
        # clean exit and nothing was found (see the verdict comment
        # there). Callers turn this into a non-zero exit.
        self.campaign_failed = False

        # Env-built campaigns (sandbox image-rootfs mode): afl-fuzz
        # and the target binary come from the exported AFL++ image
        # rootfs, not the host. ``binary_path`` stays the HOST view of
        # the binary (``<rootfs>/src/<rel>``) so the instrumentation /
        # sanitizer strings-checks keep working; the afl-fuzz command
        # line uses the in-rootfs path.
        self.sandbox_rootfs = Path(sandbox_rootfs) if sandbox_rootfs else None
        self.binary_in_rootfs = binary_in_rootfs
        # In-rootfs cmplog twin (env builds): post-pivot path handed to
        # afl-fuzz -c on the main instance. Distinct from the host-path
        # cmplog_binary, which stays refused in rootfs mode.
        self.cmplog_in_rootfs = (cmplog_in_rootfs
                                 if self.sandbox_rootfs is not None
                                 else None)
        if self.sandbox_rootfs is not None:
            if not self.sandbox_rootfs.is_dir():
                raise FileNotFoundError(
                    f"sandbox rootfs not found: {sandbox_rootfs}")
            self.afl_fuzz = afl_fuzz_path or "/usr/local/bin/afl-fuzz"
            # Inside the pivoted image only the target/output binds are
            # visible — the public sandbox API forwards readable_paths
            # solely under restrict_reads, so a corpus or dictionary at
            # an arbitrary host path does not exist post-pivot
            # (empirical: afl-fuzz dies with "Unable to open <corpus>"
            # while the host-mode run reads it fine). Stage both under
            # output_dir, which IS bound at its original path.
            self.corpus_dir = self._stage_into_output(
                self.corpus_dir, "corpus-staged")
            if self.dict_path is not None:
                self.dict_path = self._stage_into_output(
                    self.dict_path, "dict-staged")
            # cmplog binaries and custom mutators are host paths with
            # no post-pivot presence; silently losing them would run a
            # weaker campaign than the caller configured. Refuse until
            # in-image support exists.
            if self.cmplog_binary or self.custom_mutator:
                raise ValueError(
                    "cmplog_binary / custom_mutator are not supported "
                    "with sandbox_rootfs campaigns (host paths are not "
                    "visible inside the image rootfs)")
            # No host which()/--help validation: the binary lives
            # inside the image and only executes post-pivot. Setup
            # failures surface loudly through SandboxSetupError /
            # the instance stderr logs.
        else:
            # Check AFL++ availability
            self.afl_fuzz = shutil.which("afl-fuzz")  # type: ignore[assignment]
            if not self.afl_fuzz:
                msg = "AFL++ not found. Install with: sudo apt install afl++ (Ubuntu) or brew install afl++ (macOS)"
                raise RuntimeError(msg)

            # Validate AFL command
            self._validate_afl_command()

        logger.info("AFL++ found: %s", self.afl_fuzz)
        logger.info("Binary: %s", self.binary)
        logger.info("Corpus: %s", self.corpus_dir)
        logger.info("Output: %s", self.output_dir)

    def _validate_afl_command(self) -> None:
        """Validate that AFL command works with basic arguments."""
        try:
            # Test AFL with --help flag (should exit cleanly)
            # Read-restricted, since a models config refuses run_trusted.
            # input="": never hand the child the operator's terminal.
            result = _run_probe([self.afl_fuzz, "--help"], timeout=10, input="")
            if result.returncode not in [0, 1]:  # AFL --help typically returns 1
                logger.warning("AFL validation returned unexpected exit code: %s", result.returncode)
                if result.stderr:
                    logger.warning("AFL stderr: %s", result.stderr.strip())
        except subprocess.TimeoutExpired:
            logger.warning("AFL validation timed out - AFL may be slow to start")
        except Exception as e:
            logger.warning("AFL validation failed: %s", e)
            msg = f"AFL++ validation failed: {e}"
            raise RuntimeError(msg) from e

    def _create_default_corpus(self) -> Path:
        """Create minimal default corpus if none provided.

        Anchored to ``self.output_dir`` (not CWD) so running
        ``/fuzz`` from inside a target tree does NOT plant seed
        files in ``<target>/out/corpus_default/``.
        """
        corpus = self.output_dir / "corpus_default"
        # Name containment BEFORE any create or write: the reused run
        # dir was writable by the previous campaign's sandboxed
        # target, and a symlink planted at this predictable name would
        # otherwise receive every seed (mkdir's exist_ok tolerates a
        # symlink to a directory). Raise — the emergency-seed fallback
        # below must never write through a plant either.
        refusal = ensure_real_seed_dir(corpus)
        if refusal is not None:
            msg = (
                f"refusing default corpus dir "
                f"{sanitise_for_terminal(str(corpus))}: "
                f"{sanitise_for_terminal(refusal, max_len=200)}"
            )
            raise RuntimeError(msg)
        # No getattr fallback: seed_profile is assigned before corpus
        # resolution in __init__; a fallback here would silently mask a
        # regression in that ordering.
        seed_profile = self.seed_profile

        try:
            manifest = prepare_builtin_seed_corpus(corpus, profile=seed_profile)
            logger.info(
                "Created built-in default corpus with %s seeds (profile=%s)", manifest['seed_count'], seed_profile
            )
        except Exception as exc:  # noqa: BLE001 — best-effort: emergency seeds below
            logger.warning(
                "Built-in default corpus failed (%s); falling back to emergency "
                "minimal seeds",
                exc,
            )
            seeds = [
                b"A" * 10,
                b"test\n",
                b"\x00\x01\x02\x03",
                b"GET / HTTP/1.0\r\n\r\n",
            ]
            for idx, seed in enumerate(seeds):
                # Exclusive create with lstat-honest replace: the
                # staged corpus sits under output_dir (reused,
                # target-writable) and a planted symlink at these
                # deterministic names must never route the write.
                write_new_bytes(corpus / f"seed{idx}", seed, replace=True)
            logger.info("Created emergency default corpus with %d seeds", len(seeds))
        return corpus

    def _stage_into_output(self, source: Path, dirname: str) -> Path:
        """Copy *source* under ``output_dir`` unless it already lives
        there. Rootfs-mode campaigns can only see the output bind.

        Deliberately NOT ``shutil.copytree``: a hostile in-repo corpus
        can plant symlinks (``seed -> ~/.ssh/id_rsa`` would copy host
        secrets into the run dir as fuzz seeds; ``seed -> /dev/zero``
        wedges the copy), and a source dir that is an ancestor of
        ``output_dir`` would recurse into its own destination. AFL
        reads only top-level regular files from an input directory, so
        a flat, symlink-rejecting copy loses nothing. The staging dir
        is derived data: cleared first so a reused --out dir cannot
        bleed a previous run's seeds into this campaign.
        """
        source = Path(source)
        try:
            source.relative_to(self.output_dir)
            return source
        except ValueError:
            pass
        staged = self.output_dir / dirname
        if staged.exists():
            shutil.rmtree(staged)
        staged.mkdir(parents=True, exist_ok=True)
        if source.is_dir():
            copied = skipped = 0
            for entry in sorted(source.iterdir()):
                if entry.is_symlink() or not entry.is_file():
                    skipped += 1
                    continue
                shutil.copy2(entry, staged / entry.name)
                copied += 1
            if skipped:
                logger.warning(
                    "staging %s: skipped %d non-regular-file entries "
                    "(symlinks / subdirectories)", source, skipped)
            logger.info("staged %d seeds from %s into %s",
                        copied, source, staged)
        else:
            if source.is_symlink():
                source = source.resolve(strict=True)
            shutil.copy2(source, staged / source.name)
            staged = staged / source.name
            logger.info("staged %s into the campaign output dir: %s",
                        source, staged)
        return staged

    def check_binary_instrumentation(self) -> bool:
        """Check if binary is instrumented for AFL."""
        # Try to detect AFL instrumentation. `strings` runs over
        # the operator-supplied (potentially attacker-controlled)
        # target binary. Pre-fix this had no `timeout=` — a
        # malformed binary with extreme string-table density
        # could pin `strings` for many minutes (well-known DoS:
        # a 1 GB ELF with .rodata of nothing but printable ASCII
        # produces gigabytes of stdout that strings tries to
        # buffer). Cap at 60 seconds — well above what a
        # legitimate scan needs (a normal multi-MB binary
        # finishes in << 1 second).
        # Full sandbox via core.binary.inspect — the bytes strings
        # parses are the target's. Never raises; a timeout or exec
        # failure comes back as returncode None.
        result = _inspect_binary("strings", (), self.binary, timeout=60)
        if result.returncode is None:
            logger.warning(
                "strings %s failed or exceeded 60s — assuming not "
                "AFL-instrumented (treat as needs a binary-only mode)",
                self.binary,
            )
            return False

        is_instrumented = "__AFL" in result.stdout or "afl" in result.stdout.lower()

        if is_instrumented:
            logger.info("✓ Binary appears to be AFL-instrumented")
        else:
            logger.warning("⚠ Binary does not appear to be AFL-instrumented")
            logger.warning("  Consider recompiling with afl-clang-fast (or afl-gcc) for better results")
            logger.warning("  Falling back to a binary-only mode (QEMU/FRIDA)")

        return is_instrumented

    def _resolve_binary_only_mode(self) -> str:
        """Pick the tracer for an uninstrumented target: 'qemu' or 'frida'.

        Probes the AFL++ install for the requested (or, under 'auto',
        any) binary-only tracer and records its directory in
        ``self._binary_only_support_dir`` for the AFL_PATH export.
        Raises RuntimeError with install guidance when the campaign
        cannot run — failing here with a clear message beats afl-fuzz
        dying instance-by-instance with its own late error.

        Rootfs campaigns keep the historical QEMU behaviour: the
        tracers live inside the image, unreachable by host probing.
        """
        if self.sandbox_rootfs is not None:
            if self.binary_only_mode == "frida":
                logger.warning(
                    "--afl-mode frida is unavailable for rootfs campaigns "
                    "(tracers live inside the image, not on the host); "
                    "keeping QEMU")
            return "qemu"

        from packages.fuzzing.capability import find_afl_support_file

        qemu = find_afl_support_file("afl-qemu-trace", self.afl_fuzz)
        frida = find_afl_support_file("afl-frida-trace.so", self.afl_fuzz)

        if self.binary_only_mode == "qemu":
            if not qemu:
                msg = (
                    "AFL++ QEMU mode requested but afl-qemu-trace was not "
                    "found. Build it (qemu_mode/build_qemu_support.sh in "
                    "the AFLplusplus tree) or install an AFL++ package "
                    "with QEMU support — or use frida mode instead."
                )
                raise RuntimeError(msg)
            chosen, path = "qemu", qemu
        elif self.binary_only_mode == "frida":
            if not frida:
                msg = (
                    "AFL++ FRIDA mode requested but afl-frida-trace.so was "
                    "not found. Build it (make -C frida_mode in the "
                    "AFLplusplus tree) or install an AFL++ package with "
                    "FRIDA mode support — or use qemu mode instead."
                )
                raise RuntimeError(msg)
            chosen, path = "frida", frida
        elif qemu:
            chosen, path = "qemu", qemu
        elif frida:
            chosen, path = "frida", frida
        else:
            msg = (
                "Binary is not AFL-instrumented and this AFL++ install "
                "ships neither QEMU mode (afl-qemu-trace) nor FRIDA mode "
                "(afl-frida-trace.so) for binary-only fuzzing. Recompile "
                "the target with afl-cc (see --recompile-guide), or build "
                "a binary-only tracer in the AFLplusplus tree "
                "(qemu_mode/build_qemu_support.sh or make -C frida_mode)."
            )
            raise RuntimeError(msg)

        self._binary_only_support_dir = str(Path(path).parent)
        logger.info(
            "Binary is not AFL-instrumented — using AFL++ %s mode (%s)",
            chosen.upper(), path,
        )
        return chosen

    _core_pattern_piped: bool = False

    def _check_afl_compatibility(self) -> None:
        """Check if the system is compatible with AFL++."""
        import platform

        if platform.system() == "Linux":
            self._check_core_pattern()

        # Check if we're on macOS
        if platform.system() == "Darwin":
            logger.info("macOS detected - checking AFL compatibility...")

            # Try to run afl-fuzz with a simple help command to check shared memory
            try:
                result = _run_trusted(
                    ["afl-fuzz", "--help"],
                    capture_output=True,
                    text=True,
                    timeout=10
                )

                # If afl-fuzz --help fails with shmget error, the system needs configuration
                if "shmget" in result.stderr or "No space left on device" in result.stderr:
                    logger.error("✗ AFL shared memory configuration issue detected!")
                    logger.error("   On macOS, AFL requires higher shared memory limits.")
                    logger.error("   Run the following commands:")
                    logger.error("   1. afl-system-config (as root/sudo)")
                    logger.error("   2. Reboot your system")
                    logger.error("   Alternative: Use pre-compiled binaries without AFL instrumentation")
                    msg = "AFL shared memory not configured on macOS"
                    raise RuntimeError(msg)

            except subprocess.TimeoutExpired:
                logger.warning("AFL --help command timed out")
            except FileNotFoundError:
                logger.error("afl-fuzz not found in PATH")
                msg = "AFL++ not installed"
                raise RuntimeError(msg) from None
            except Exception as e:  # noqa: BLE001 — advisory pre-flight check only
                logger.warning("AFL compatibility check failed: %s", e)

    def _check_core_pattern(self) -> None:
        """Detect piped core_pattern that causes crash misclassification.

        When /proc/sys/kernel/core_pattern starts with '|' (apport,
        systemd-coredump, abrt), the external handler delays process
        termination past AFL's per-execution timeout.  AFL then
        classifies genuine crashes as hangs and writes them to hangs/
        instead of crashes/.  The workaround is a higher -t timeout
        so the handler finishes before AFL gives up.
        """
        try:
            pattern = Path("/proc/sys/kernel/core_pattern").read_text().strip()
        except OSError:
            return
        if pattern.startswith("|"):
            self._core_pattern_piped = True
            handler = pattern.split()[0].lstrip("|").rsplit("/", 1)[-1]
            logger.warning(
                "⚠ core_pattern pipes to %s — AFL may classify crashes "
                "as hangs if the per-execution timeout is too low.  "
                "RAPTOR raises the timeout floor to %dms automatically.  "
                "To fix permanently: "
                "sudo sh -c 'echo core > /proc/sys/kernel/core_pattern'",
                handler, _PIPED_CORE_TIMEOUT_FLOOR_MS,
            )

    def check_binary_sanitizers(self) -> bool:
        """Check if binary is compiled with sanitizers like ASAN.

        See `check_binary_instrumentation` for the timeout
        rationale — same 60s cap, same DoS class.
        """
        # Full sandbox via core.binary.inspect (see
        # check_binary_instrumentation for the posture rationale).
        result = _inspect_binary("strings", (), self.binary, timeout=60)
        if result.returncode is None:
            logger.warning(
                "strings %s failed or exceeded 60s — sanitizer check "
                "skipped, assuming none",
                self.binary,
            )
            return False

        strings_output = result.stdout.lower()
        has_asan = self._has_runtime_sanitizer(strings_output, "asan")
        has_ubsan = self._has_runtime_sanitizer(strings_output, "ubsan")

        if has_asan or has_ubsan:
            logger.info("✓ Binary appears to be compiled with sanitizers")
            if has_asan:
                logger.info("  - AddressSanitizer (ASAN) detected")
            if has_ubsan:
                logger.info("  - UndefinedBehaviorSanitizer (UBSAN) detected")
            return True
        logger.warning("⚠ Binary does not appear to be compiled with sanitizers")
        logger.warning("  Consider recompiling with -fsanitize=address for better bug detection")
        return False

    def _detect_target_asan(self) -> bool:
        """ASAN linkage probe steering the memory-cap MODE
        (RLIMIT_AS ``-m`` vs ASAN_OPTIONS hard_rss_limit_mb).

        Same sandboxed strings inspection as check_binary_sanitizers,
        but consumed mechanically (cap mode) rather than advisorily.

        Scope honesty — this steers plumbing for the common,
        non-adversarial runaway-allocation case; it is NOT a security
        boundary. The probe reads strings out of the (untrusted)
        target, so a hostile binary can steer its own classification
        by embedding ASAN marker strings; and an ASAN target's
        hard_rss_limit_mb is enforced by a runtime thread that does
        not survive AFL++'s per-case forkserver fork(), so ASAN
        campaigns are RSS-bounded only best-effort either way. The
        containment backstop is the sandbox the campaign runs under,
        not this probe (memory bounding there: declared cgroup
        memory.max follow-up — the sandbox rlimit default keeps
        RLIMIT_AS off as the ASAN concession).

        Failure direction: any probe miss (exec failure/timeout,
        nonzero rc, empty output) treats the target as UNsanitized
        and the RLIMIT_AS -m cap stays ON — an over-capped ASAN
        target then dies loudly at calibration (visible, diagnosable,
        overridable), whereas dropping the cap on probe failure would
        leave a runaway target unbounded silently.
        """
        result = _inspect_binary("strings", (), self.binary, timeout=60)
        if result.returncode != 0 or not result.stdout.strip():
            # Full probe-miss matrix, all loud + fail-toward-bounded:
            # exec failure / timeout (returncode None), nonzero rc,
            # and rc==0-with-empty-stdout all land here. Distrusting
            # a partial strings run beats letting it steer the cap
            # off.
            logger.warning(
                "strings %s failed, timed out, or produced no usable "
                "output — assuming no ASAN; the AFL -m memory cap "
                "stays on (an ASAN target will die at calibration: "
                "pass `-m none` in extra AFL flags "
                "to override)",
                self.binary,
            )
            return False
        return self._has_runtime_sanitizer(result.stdout.lower(), "asan")

    @staticmethod
    def _has_runtime_sanitizer(strings_output: str, sanitizer: str) -> bool:
        """Detect real sanitizer runtime linkage without AFL helper false positives."""
        if sanitizer == "asan":
            strong_markers = (
                "__asan_init",
                "__asan_report_",
                "addresssanitizer",
                "asan_options",
            )
            weak_only = ("__asan_region_is_poisoned",)
        elif sanitizer == "ubsan":
            strong_markers = (  # type: ignore[assignment]
                "__ubsan_handle_",
                "undefinedbehaviorsanitizer",
                "ubsan_options",
            )
            weak_only = ()  # type: ignore[assignment]
        else:
            return False

        if any(marker in strings_output for marker in strong_markers):
            return True
        if weak_only and any(marker in strings_output for marker in weak_only):
            return False
        return False

    def show_recompile_guide(self) -> None:
        """Show guide for recompiling binary with AFL instrumentation and sanitizers."""
        print("\n" + "=" * 70)
        print("RECOMPILATION GUIDE FOR OPTIMAL AFL FUZZING")
        print("=" * 70)
        print("To get the best results from AFL, recompile your binary with:")
        print("1. AFL instrumentation (for coverage-guided fuzzing)")
        print("2. Sanitizers (for detecting more bugs)")
        print()
        print("Example commands:")
        print("  # For C/C++ with AFL++ (recommended):")
        print("  CC=afl-clang-fast CXX=afl-clang-fast++ \\")
        print("  CFLAGS='-fsanitize=address -fsanitize=undefined' \\")
        print("  CXXFLAGS='-fsanitize=address -fsanitize=undefined' \\")
        print("  make clean && make")
        print()
        print("  # For C/C++ with AFL-gcc (legacy fallback):")
        print("  CC=afl-gcc CXX=afl-g++ \\")
        print("  CFLAGS='-fsanitize=address -fsanitize=undefined' \\")
        print("  CXXFLAGS='-fsanitize=address -fsanitize=undefined' \\")
        print("  make clean && make")
        print()
        print("  # For Rust (if applicable):")
        print("  RUSTFLAGS='-fsanitize=address' cargo build --release")
        print("  # Then instrument with afl-rustc")
        print()
        print("After recompilation, run fuzzing again for better coverage and bug detection.")
        print("=" * 70)

    def run_fuzzing(
        self,
        duration: int = 3600,
        parallel_jobs: int = 1,
        timeout_ms: int = 1000,
        max_crashes: int | None = None,
    ) -> tuple[int, Path | None]:
        """
        Run AFL++ fuzzing campaign.

        Args:
            duration: Fuzzing duration in seconds
            parallel_jobs: Number of parallel AFL instances
            timeout_ms: Timeout per execution in milliseconds
            max_crashes: Stop after finding N unique crashes

        Returns:
            Tuple of (num_crashes, crashes_dir). crashes_dir is None
            when the campaign produced no crashes and AFL never created
            a crashes directory.
        """
        logger.info("=" * 70)
        logger.info("STARTING AFL++ FUZZING CAMPAIGN")
        logger.info("=" * 70)
        logger.info("Duration: %ss (%.1f minutes)", duration, duration/60)
        logger.info("Parallel jobs: %s", parallel_jobs)
        logger.info("Timeout: %sms", timeout_ms)
        if max_crashes is not None:
            logger.info("Stop after: %s crashes", max_crashes)

        # Pre-flight check for AFL compatibility
        self._check_afl_compatibility()

        if self._core_pattern_piped and timeout_ms < _PIPED_CORE_TIMEOUT_FLOOR_MS:
            logger.warning(
                "Raising per-execution timeout from %dms to %dms "
                "(piped core_pattern detected)",
                timeout_ms, _PIPED_CORE_TIMEOUT_FLOOR_MS,
            )
            timeout_ms = _PIPED_CORE_TIMEOUT_FLOOR_MS

        self.output_dir.mkdir(parents=True, exist_ok=True)

        # Check instrumentation; uninstrumented targets need a
        # binary-only tracer resolved up front (clear failure with
        # install guidance beats per-instance afl-fuzz deaths).
        is_instrumented = self.check_binary_instrumentation()
        binary_mode = (None if is_instrumented
                       else self._resolve_binary_only_mode())
        self._resolved_binary_mode = binary_mode

        # Additional checks if requested
        if self.check_sanitizers:
            self.check_binary_sanitizers()

        if self.recompile_guide:
            self.show_recompile_guide()

        # Memory-cap mode resolution: AFL++ implements -m via
        # RLIMIT_AS, which no ASAN target survives (the shadow-memory
        # VA reservation alone exceeds any sane cap — same concession
        # as memory_mb=0 in the sandbox rlimit defaults). ASAN targets
        # take the cap as ASAN_OPTIONS hard_rss_limit_mb instead (set
        # on afl_env below); everything else gets a plain -m.
        # The ASAN-side bound is best-effort only: hard_rss_limit_mb
        # is enforced by a runtime thread started at __asan_init, and
        # threads do not survive the forkserver fork() each fuzz case
        # runs under — the sandbox is the adversarial backstop.
        self._target_has_asan = (
            self.mem_limit_mb > 0 and self._detect_target_asan())

        # Start AFL instances — each one a blocking `core.sandbox.run`
        # on a supervising thread (see _SandboxedAFLInstance). Landlock
        # writes are confined to output_dir; explicit readable paths
        # cover the binary/corpus inputs that live outside it (same
        # shape as the afl-showmap call below).
        instances: list[_SandboxedAFLInstance] = []
        log_dir = self.output_dir / "raptor-logs"
        log_dir.mkdir(parents=True, exist_ok=True)

        # In rootfs mode everything the campaign reads lives inside
        # the image tree (binary at /src) or under the output bind
        # (staged corpus/dict). No host target read grants are needed.
        if self.sandbox_rootfs is not None:
            readable_paths = []
        else:
            readable_paths = self._campaign_readable_paths()
            readable_paths.append(str(self.corpus_dir))
            # Binary-only campaigns exec the resolved tracer
            # (afl-qemu-trace / afl-frida-trace.so); for installs
            # outside the sandbox's system read set (/opt, source
            # builds under a home dir) the campaign would die at
            # startup without this.
            if self._binary_only_support_dir:
                readable_paths.append(self._binary_only_support_dir)

        try:
            for job_id in range(parallel_jobs):
                is_main = job_id == 0
                instance_name = "main" if is_main else f"secondary{job_id}"

                cmd = self._build_afl_command(
                    instance_name=instance_name,
                    is_main=is_main,
                    timeout_ms=timeout_ms,
                    binary_mode=binary_mode,
                    duration=duration,
                )

                logger.info("Starting AFL instance: %s", instance_name)
                logger.debug("Command: %s", ' '.join(cmd))

                # AFL_SKIP_CPUFREQ: AFL warns when the CPU governor is
                # not 'performance' — the default on modern desktops.
                # AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES: suppresses the
                # piped-core_pattern startup error.  The actual crash-
                # detection fix is the timeout floor applied above in
                # run_fuzzing — without it, the core handler delays
                # process death past the timeout and AFL misclassifies
                # crashes as hangs.
                # Use get_safe_env() as the base, NOT os.environ.copy().
                # Pre-fix the AFL subprocess inherited the operator's
                # FULL environment including any RAPTOR-internal vars
                # (RAPTOR_*, ANTHROPIC_API_KEY, OPENAI_API_KEY,
                # AWS_*, GH_TOKEN, etc.). AFL itself doesn't
                # interpret most of those, but:
                #   * The fuzzed binary inherits the same env. If the
                #     target reads `getenv("AWS_*")` (boto SDK,
                #     credentials chain) or shells out (passing env
                #     to libc functions), the operator's
                #     credentials reach attacker-controlled code in
                #     the fuzz target.
                #   * On crash, AFL writes the env to the crash
                #     metadata in `crashes/`; reports / triage flows
                #     that include those files leak credentials.
                # `get_safe_env()` strips dangerous / sensitive
                # variables (see core/config.py DANGEROUS_ENV_VARS,
                # LLM_API_KEY_VARS) by default. AFL_* vars get
                # added explicitly below.
                from core.config import RaptorConfig
                # The fuzzed binary is untrusted (often attacker-built)
                # and can getenv() anything here — scrub identity on
                # top of get_safe_env's credential strip. (/home PATH
                # components were never usable post-pivot anyway: the
                # campaign mount-ns binds system dirs only.)
                afl_env = scrub_identity_env(RaptorConfig.get_safe_env())
                afl_env.setdefault("AFL_SKIP_CPUFREQ", "1")
                # Skip AFL's own core binding. Each instance runs in a
                # private PID namespace, so AFL's free-core scan sees
                # only itself and every parallel instance would bind
                # the same lowest CPU (serialising -M/-S campaigns);
                # the kernel scheduler spreads them across the
                # sandbox's affinity set instead. Also removes the
                # persona/cpuset corner (a fingerprint overlay that
                # claims CPUs outside the real cgroup mask can no
                # longer trip AFL's bind-or-die logic).
                afl_env.setdefault("AFL_NO_AFFINITY", "1")
                afl_env.setdefault("AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES", "1")
                afl_env.setdefault("AFL_FORKSRV_INIT_TMOUT", "10000")
                if self.mem_limit_mb > 0 and self._target_has_asan:
                    # ASAN-side memory cap (see the mode resolution in
                    # run_fuzzing: -m is RLIMIT_AS-based and would kill
                    # the ASAN target at startup, hard_rss_limit_mb is
                    # the RSS bound its runtime enforces itself —
                    # best-effort under the forkserver, see run_fuzzing).
                    # abort_on_error=1 and symbolize=0 are MANDATORY
                    # companions: afl-fuzz FATALs on an ASAN_OPTIONS
                    # that lacks them (it needs abort() for crash
                    # detection and unsymbolized output for speed).
                    # setdefault: get_safe_env strips ASAN_OPTIONS from
                    # the inherited env, so an existing value can only
                    # come from RAPTOR code that set it deliberately.
                    # detect_leaks=0 is afl-fuzz's own default, lost by
                    # setting the variable: LeakSanitizer cannot run in
                    # the sandbox and would fail every input at exit.
                    afl_env.setdefault(
                        "ASAN_OPTIONS",
                        "abort_on_error=1:symbolize=0:detect_leaks=0:"
                        f"hard_rss_limit_mb={self.mem_limit_mb}",
                    )
                if self._binary_only_support_dir:
                    # afl-fuzz resolves its binary-only tracer via
                    # AFL_PATH when it is not adjacent to the afl-fuzz
                    # binary itself (e.g. distro installs under
                    # /usr/lib/afl).
                    afl_env.setdefault(
                        "AFL_PATH", self._binary_only_support_dir)
                if self.sandbox_rootfs is not None:
                    # Host PATH/HOME point at directories that do not
                    # exist inside the image rootfs.
                    afl_env["PATH"] = "/usr/local/bin:/usr/bin:/bin"
                    afl_env["HOME"] = "/tmp"

                stdout_path = log_dir / f"{instance_name}.stdout.log"
                stderr_path = log_dir / f"{instance_name}.stderr.log"
                # Exclusive create (see _SandboxedAFLInstance._run):
                # by the time a secondary instance's records are
                # written the master's sandboxed child is already
                # live with write on this directory.
                write_new_text(
                    log_dir / f"{instance_name}.cmdline",
                    " ".join(cmd) + "\n",
                    replace=True,
                )

                instance = _SandboxedAFLInstance(
                    name=instance_name,
                    cmd=cmd,
                    env=afl_env,
                    stdout_path=stdout_path,
                    stderr_path=stderr_path,
                    output_dir=self.output_dir,
                    readable_paths=readable_paths,
                    # afl-fuzz self-terminates via -V; the sandbox
                    # timeout is a wedge net well above that.
                    timeout_s=duration + 300,
                    rootfs=self.sandbox_rootfs,
                )
                instance.start()
                instances.append(instance)
        except BaseException:
            for inst in instances:
                inst.request_stop()
            raise

        all_instances = list(instances)

        # Monitor fuzzing
        start_time = time.time()
        # Track crash paths already reported to telemetry. A count
        # slice over the re-sorted union of all instances' crash dirs
        # mis-attributes new files: a fresh crash that sorts BEFORE an
        # already-seen one (secondary instances interleave) fell inside
        # the "seen" prefix and was never recorded, while an old crash
        # got re-emitted in its place.
        seen_crash_paths: set[Path] = set()
        last_status_time = 0
        scratch_cap_mb = self._scratch_cap_mb()
        last_scratch_check = 0.0

        try:
            while time.time() - start_time < duration:
                time.sleep(10)  # Check every 10 seconds
                current_time = time.time()

                # Count unique crashes across all instances (main + secondaries)
                crash_files = self._collect_all_crash_files()
                num_crashes = len(crash_files)

                new_crashes = [p for p in crash_files if p not in seen_crash_paths]
                if new_crashes:
                    logger.info("Progress: %s unique crashes found", num_crashes)
                    # Telemetry: emit a per-crash event for new ones only
                    if self.telemetry:
                        for crash_path in new_crashes:
                            self.telemetry.record_crash(str(crash_path), signal="afl")
                    seen_crash_paths.update(new_crashes)

                if max_crashes is not None and num_crashes >= max_crashes:
                    logger.info("✓ Reached %s crashes, stopping early", max_crashes)
                    break

                # Aggregate-scratch ceiling: RLIMIT_FSIZE is per FILE,
                # so many-file growth (AFL queue, hostile-target-driven
                # corpus, tool temp files) is only bounded here. Checked
                # on the one-minute status cadence — a full tree walk
                # every 10s would be heavy on large corpora.
                if current_time - last_scratch_check >= 60:
                    last_scratch_check = current_time
                    if self._scratch_cap_breached(scratch_cap_mb):
                        break

                # Periodic status update (every 60 seconds)
                if current_time - last_status_time >= 60:
                    elapsed = current_time - start_time
                    stats = self.get_stats()
                    if stats:
                        execs_per_sec = stats.get('execs_per_sec', 'N/A')
                        total_execs = stats.get('execs_done', 'N/A')
                        paths_found = self._status_paths_found(stats)
                        stability = stats.get('stability', 'N/A')
                        bitmap_cvg = stats.get('bitmap_cvg', 'N/A')

                        logger.info("Status: %.0fs elapsed | %s exec/s | %s total execs | %s paths | %s%% stable | %s%% coverage", elapsed, execs_per_sec, total_execs, paths_found, stability, bitmap_cvg)

                        # Mirror to telemetry for live status line and JSONL trail
                        if self.telemetry:
                            try:
                                self.telemetry.update_stats(
                                    total_executions=int(stats.get("execs_done", 0) or 0),
                                    executions_per_second=int(float(stats.get("execs_per_sec", 0) or 0)),
                                    paths_found=self._afl_paths_found(stats),
                                    corpus_size=int(stats.get("corpus_count", 0) or 0),
                                    coverage_percent=float(str(stats.get("bitmap_cvg", "0")).rstrip("%") or 0),
                                )
                            except (ValueError, TypeError):
                                pass
                    else:
                        logger.info("Status: %.0fs elapsed (no stats available yet)", elapsed)

                    last_status_time = current_time  # type: ignore[assignment]

                # Check if all instances are still running
                running_instances = []
                for inst in instances:
                    if inst.is_running():
                        running_instances.append(inst)
                        continue
                    if isinstance(inst.error, SandboxSetupError):
                        # Isolation could not engage — fail loud, never
                        # fall back to an unsandboxed campaign.
                        raise inst.error
                    exit_code = inst.returncode()
                    if isinstance(inst.error, subprocess.TimeoutExpired):
                        logger.warning(
                            "AFL instance %s hit the sandbox wedge timeout (%ss)",
                            inst.name, inst.timeout_s,
                        )
                    stderr_str = self._tail_file(inst.stderr_path)
                    # afl-fuzz prints its fatal SYSTEM ERROR / PROGRAM
                    # ABORT banners to STDOUT; surfacing only stderr
                    # left the operator with an empty tail and the real
                    # cause buried in the log file.
                    stdout_str = self._tail_file(inst.stdout_path)
                    detail = "\n".join(s for s in (stderr_str, stdout_str) if s)
                    if exit_code == 0:
                        logger.info("AFL instance %s completed (exit 0)", inst.name)
                    elif detail:
                        logger.error("AFL instance %s exited with code %s", inst.name, exit_code)
                        logger.error("AFL logs saved to: %s / %s",
                                     inst.stderr_path, inst.stdout_path)
                        logger.error("AFL output tail:\n%s", detail)
                        self._log_common_afl_startup_error(detail)
                        if self.telemetry:
                            self.telemetry.record_error(
                                f"AFL {inst.name} exited {exit_code}: {detail[-500:]}"
                            )
                    else:
                        logger.warning(
                            "AFL instance %s exited unexpectedly with code %s; stdout=%s stderr=%s", inst.name, exit_code, inst.stdout_path, inst.stderr_path
                        )

                instances = running_instances

                # If no instances are running, stop fuzzing
                if not instances:
                    logger.error("All AFL instances have exited - stopping fuzzing campaign")
                    break

        finally:
            # Stop all still-running AFL instances (early stop via
            # max_crashes, operator interrupt, or duration elapsed
            # before -V fired). request_stop SIGTERMs afl-fuzz and
            # escalates to SIGKILL; log files are closed by each
            # instance's own thread.
            logger.info("Stopping AFL instances...")
            for inst in instances:
                inst.request_stop()

        # Surface sandbox-engagement failures even when the monitor
        # loop never observed the death (zero/short durations).
        for inst in all_instances:
            if isinstance(inst.error, SandboxSetupError):
                raise inst.error

        # Count final crashes across all instances
        crash_files = self._collect_all_crash_files()
        total_crashes = len(crash_files)

        # Campaign-failure verdict: every instance died without a clean
        # exit and nothing was found. Pre-fix a campaign whose afl-fuzz
        # aborted at startup (bad corpus, missing target, forkserver
        # failure) still flowed into "CAMPAIGN COMPLETE" with exit 0
        # and stats {} — a run that executed zero inputs read as a
        # clean no-findings result. The errors were logged, but logs
        # are not exit codes. A clean-exit instance (afl-fuzz returns
        # 0 on -V expiry and on graceful SIGTERM stop) or any crash
        # found keeps the campaign successful — and an instance still
        # alive at verdict time (SIGTERM unanswered, sandbox timeout
        # pending) blocks the all-dead conclusion rather than being
        # miscounted as a dirty exit.
        self.campaign_failed = total_crashes == 0 and not any(
            inst.is_running()
            or (inst.error is None and inst.returncode() == 0)
            for inst in all_instances
        )
        if self.campaign_failed:
            logger.error(
                "CAMPAIGN FAILED: all %d instance(s) exited without a "
                "clean completion and no crashes were recorded — see "
                "the per-instance stderr logs above",
                len(all_instances),
            )
        # Single directory containing every collected crash — with parallel
        # secondaries, returning only main/crashes would count secondary
        # crashes in the total above but silently exclude them from the
        # downstream CrashCollector analysis phase.
        crashes_dir = self._merge_crash_files(crash_files)

        elapsed = time.time() - start_time
        
        # Final status report
        final_stats = self.get_stats()
        if final_stats:
            total_execs = final_stats.get('execs_done', 'N/A')
            execs_per_sec = final_stats.get('execs_per_sec', 'N/A')
            paths_found = self._afl_paths_found(final_stats)
            stability = final_stats.get('stability', 'N/A')
            bitmap_cvg = final_stats.get('bitmap_cvg', 'N/A')
            
            logger.info("=" * 70)
            logger.info("FINAL FUZZING STATISTICS")
            logger.info("=" * 70)
            logger.info("Total executions: %s", total_execs)
            logger.info("Executions per second: %s", execs_per_sec)
            logger.info("Paths found: %s", paths_found)
            logger.info("Stability: %s%%", stability)
            logger.info("Bitmap coverage: %s%%", bitmap_cvg)
            logger.info("Unique crashes: %s", total_crashes)
            logger.info("=" * 70)

            if self.telemetry:
                max_crash_execs = self._max_crash_execs_all(
                    self.output_dir
                )
                self.telemetry.update_stats(
                    total_executions=max(
                        self._parse_afl_int(final_stats.get("execs_done")),
                        max_crash_execs,
                    ),
                    executions_per_second=self._parse_afl_int(final_stats.get("execs_per_sec")),
                    paths_found=self._afl_paths_found(final_stats),
                    corpus_size=self._parse_afl_int(final_stats.get("corpus_count")),
                    coverage_percent=self._parse_afl_percent(final_stats.get("bitmap_cvg")),
                )
                self.telemetry.stats.crashes = total_crashes
        logger.info("=" * 70)
        logger.info("FUZZING CAMPAIGN COMPLETE")
        logger.info("=" * 70)
        logger.info("Duration: %.1fs", elapsed)
        logger.info("Unique crashes: %s", total_crashes)
        logger.info("Crashes dir: %s", crashes_dir)
        logger.info("=" * 70)

        # Run coverage analysis if requested
        coverage_stats = {}
        if self.use_showmap:
            logger.info("Running coverage analysis with afl-showmap...")
            coverage_stats = self.run_showmap()
            if coverage_stats:
                logger.info("Coverage stats:")
                for key, value in coverage_stats.items():
                    logger.info("  %s: %s", key, value)

        return total_crashes, crashes_dir

    @staticmethod
    def _scratch_cap_mb() -> int:
        """Resolve the aggregate scratch ceiling (MiB; 0 = disabled)."""
        raw = os.environ.get("RAPTOR_FUZZ_SCRATCH_MAX_MB", "").strip()
        if not raw:
            return _DEFAULT_SCRATCH_MAX_MB
        try:
            value = int(raw)
        except ValueError:
            logger.warning(
                "RAPTOR_FUZZ_SCRATCH_MAX_MB: ignoring %r (not an "
                "integer); using the default %d MiB",
                raw, _DEFAULT_SCRATCH_MAX_MB,
            )
            return _DEFAULT_SCRATCH_MAX_MB
        if value < 0:
            logger.warning(
                "RAPTOR_FUZZ_SCRATCH_MAX_MB: ignoring %r (negative); "
                "using the default %d MiB",
                raw, _DEFAULT_SCRATCH_MAX_MB,
            )
            return _DEFAULT_SCRATCH_MAX_MB
        return value

    @staticmethod
    def _tree_size_bytes(root: Path) -> int:
        """Aggregate apparent size of the tree under ``root``.

        lstat-based: symlinks count as themselves and are never
        followed (the tree is writable by the attacker-built target,
        which could plant a symlink to a huge file outside it);
        vanishing or unreadable entries are skipped (AFL rotates queue
        files while the walk runs).
        """
        total = 0
        for dirpath, _dirnames, filenames in os.walk(
            root, onerror=lambda _e: None, followlinks=False,
        ):
            for name in filenames:
                try:
                    total += os.lstat(os.path.join(dirpath, name)).st_size
                except OSError:
                    continue
        return total

    def _scratch_cap_breached(self, cap_mb: int) -> bool:
        """True when the campaign output tree exceeds ``cap_mb`` MiB.

        Logs the breach loudly (path, usage, cap, the override knob)
        so the stop is attributable; the caller ends the campaign and
        keeps the crashes found so far.
        """
        if cap_mb <= 0:
            return False
        used_mb = self._tree_size_bytes(self.output_dir) // (1024 * 1024)
        if used_mb < cap_mb:
            return False
        logger.error(
            "Campaign scratch %s has grown to %d MiB, over the %d MiB "
            "aggregate ceiling (RAPTOR_FUZZ_SCRATCH_MAX_MB; per-file "
            "RLIMIT_FSIZE does not bound many-file growth) — stopping "
            "the campaign; crashes found so far are preserved",
            self.output_dir, used_mb, cap_mb,
        )
        if self.telemetry:
            self.telemetry.record_error(
                f"aggregate scratch cap: {used_mb} MiB >= {cap_mb} MiB"
            )
        return True

    def _collect_all_crash_files(self) -> list[Path]:
        """Collect crash files from main and all secondary instance directories.

        lstat-honest at every component below ``output_dir``: the
        instance dirs and their ``crashes/`` contents sit inside the
        sandboxed (attacker-built) target's write grant, while the
        merge that consumes this list runs UNSANDBOXED after the
        campaign with the full host filesystem view. A planted
        symlink — at an instance dir, at a ``crashes`` dir, or at an
        ``id:`` entry — would make the merge read (and so launder into
        a REGULAR merged file) host files the campaign's mount
        namespace never exposed to the target; every downstream
        defense keyed on symlink-ness then passes on the copy.
        """
        crash_files: list[Path] = []
        self.crash_inputs_left_out = ()
        for sub in sorted(self.output_dir.iterdir()):
            if sub.is_symlink() or not sub.is_dir():
                if sub.is_symlink():
                    self._leave_out(sub)
                continue
            crashes_dir = sub / "crashes"
            if crashes_dir.is_symlink() or not crashes_dir.is_dir():
                if crashes_dir.is_symlink():
                    self._leave_out(crashes_dir)
                continue
            for f in sorted(crashes_dir.iterdir()):
                if not f.name.startswith("id:"):
                    continue
                if f.is_symlink() or not f.is_file():
                    logger.warning(
                        "crash merge: refusing non-regular crash entry %s",
                        sanitise_for_terminal(str(f)),
                    )
                    self._leave_out(f)
                    continue
                crash_files.append(f)
        return sorted(crash_files)

    def _leave_out(self, path: Path) -> None:
        self.crash_inputs_left_out += (
            sanitise_for_terminal(str(path.relative_to(self.output_dir))),)

    def _only_main_crashes(self, main_crashes: Path) -> Path:
        """The copy step reads this folder itself, so it reports its entries."""
        self.crash_inputs_left_out = tuple(
            name for name in self.crash_inputs_left_out
            if name != "main" and not name.startswith("main/"))
        return main_crashes

    def _merge_crash_files(self, crash_files: list[Path]) -> Path | None:
        """Return one directory containing every collected crash file.

        Single-instance campaigns (or ones where only the main instance
        crashed) keep the historical ``main/crashes`` directory. When a
        secondary instance found crashes, hardlink (or copy) every crash
        into ``<output_dir>/merged_crashes`` so the downstream
        CrashCollector sees them all. Names keep their ``id:`` prefix
        (the collector filters on it) and gain an ``,instance:<name>``
        suffix to disambiguate identical AFL ids across instances.

        With no crashes collected, return ``main/crashes`` only when it
        actually exists, else ``None``. Pre-fix ``all()`` over the empty
        list returned a possibly-nonexistent path that downstream
        consumers (CrashCollector) rejected with FileNotFoundError.
        """
        main_crashes = self.output_dir / "main" / "crashes"
        if not crash_files:
            return main_crashes if main_crashes.is_dir() else None
        if all(f.parent.parent.name == "main" for f in crash_files):
            return self._only_main_crashes(main_crashes)

        merged = self.output_dir / "merged_crashes"
        # The target can write here. mkdir would follow a link, and would
        # fail on any other file, which must not end the run.
        if merged.is_symlink() or (merged.exists() and not merged.is_dir()):
            merged.unlink()
        merged.mkdir(parents=True, exist_ok=True)
        for f in crash_files:
            instance = f.parent.parent.name
            dest = merged / f"{f.name},instance:{instance}"
            # lstat, not exists(): merged_crashes sits inside the
            # sandboxed (attacker-built) target's write grant, and a
            # planted DANGLING symlink passes exists() == False — the
            # copy fallback would then create the symlink's target at
            # an attacker-chosen path. Anything already occupying the
            # name, dangling links included, is skipped.
            try:
                dest.lstat()
            except FileNotFoundError:
                pass
            else:
                continue
            # Source leg is fd-honest: ``hardlink_to``/``os.link``
            # FOLLOW a source symlink, and a by-name ``open("rb")``
            # does too — either launders a target-planted
            # ``id:… -> <host file>`` into a REGULAR merged file. No
            # hardlink fast path can be made swap-honest, so every
            # merge goes through ``open_regular`` (O_NOFOLLOW +
            # fstat(S_ISREG) on the OPENED fd, non-blocking so a
            # planted FIFO cannot wedge the merge) into an
            # exclusive-create destination. A plant swapped in
            # between the enumeration's check and this open is
            # refused here, not at the earlier by-name check.
            src_fh = open_regular(f, "rb")
            if src_fh is None:
                logger.warning(
                    "crash merge: refusing non-regular crash source %s",
                    sanitise_for_terminal(str(f)),
                )
                self._leave_out(f)
                continue
            # Destination-side plant landing inside the lstat→create
            # window makes open_exclusive_artifact raise
            # (FileExistsError) — failing the merge loudly is the
            # chosen behaviour: an active mid-merge attacker is a
            # bigger finding than a lost merge.
            with os.fdopen(
                open_exclusive_artifact(dest), "wb",
            ) as out_fh, src_fh:
                shutil.copyfileobj(src_fh, out_fh)
                out_fh.flush()
                # The copy must carry the crash's timestamps — triage
                # orders crashes by mtime. Metadata rides from the
                # already-OPEN source fd onto the destination fd (a
                # by-name copystat would follow a symlink swapped in
                # after the fd-honest open). Best-effort: metadata
                # loss never fails the merge.
                with contextlib.suppress(OSError):
                    st = os.fstat(src_fh.fileno())
                    os.utime(
                        out_fh.fileno(),
                        ns=(st.st_atime_ns, st.st_mtime_ns),
                    )
        return merged

    @staticmethod
    def _tail_file(path: Path, max_bytes: int = 4096) -> str:
        # Seek-tail, never read-then-slice: the file is target-
        # writable and can be arbitrarily large — materialising it
        # whole for a 4 KiB tail is a memory sink (same idiom as
        # LibFuzzerRunner._read_log_tail).
        try:
            fh = open_regular(path, "rb")  # No planted link, no blocking FIFO.
            if fh is None:
                return ""
            with fh:
                size = os.fstat(fh.fileno()).st_size
                if size > max_bytes:
                    fh.seek(size - max_bytes)
                data = fh.read(max_bytes)
        except OSError:
            return ""
        # Tails are target/afl output relayed to the operator's
        # terminal — strip escape-injection vectors at this boundary.
        return strip_terminal_controls(
            data.decode(errors="replace")
        ).strip()

    @staticmethod
    def _log_common_afl_startup_error(stderr_str: str) -> None:
        lowered = stderr_str.lower()
        if (
            "shmget() failed" in lowered
            or "shmat() failed" in lowered
        ) and "operation not permitted" in lowered:
            # EPERM is never a limit: too-small limits give EINVAL, ENOSPC
            # or ENOMEM. afl-fuzz prints its afl-system-config advice for
            # every shmget() failure, so do not repeat it here.
            logger.error("=" * 70)
            logger.error("AFL SHARED MEMORY BLOCKED BY THE SANDBOX")
            logger.error("=" * 70)
            logger.error(
                "The sandbox refused the System V shared memory AFL++ keeps "
                "its coverage map in. This is not a system limit, and "
                "afl-system-config will not change it. Please report it "
                "with the instance logs."
            )
            logger.error("=" * 70)
        elif (
            "shmget() failed" in lowered
            or "shmat() failed" in lowered
            or "no space left on device" in lowered
            or "cannot allocate memory" in lowered
        ):
            logger.error("=" * 70)
            logger.error("AFL SHARED MEMORY CONFIGURATION ERROR")
            logger.error("=" * 70)
            logger.error("Your system's shared memory limits are too low for AFL++.")
            logger.error("To fix this, run: sudo afl-system-config")
            logger.error("=" * 70)
        elif "timeout while initializing fork server" in lowered:
            logger.error("=" * 70)
            logger.error("AFL FORKSERVER INITIALIZATION TIMEOUT")
            logger.error("=" * 70)
            logger.error(
                "The target did not enter AFL's forkserver quickly enough. "
                "Try a non-ASAN AFL build for discovery, increase "
                "AFL_FORKSRV_INIT_TMOUT, or replay crashes under ASAN later."
            )
            logger.error("=" * 70)
        elif ("unable to create" in lowered
              or "not found or not executable" in lowered):
            logger.error("=" * 70)
            logger.error("AFL PATH NOT VISIBLE INSIDE THE CAMPAIGN SANDBOX")
            logger.error("=" * 70)
            logger.error(
                "afl-fuzz could not see a path that exists on the host. "
                "The campaign runs in a mount namespace with a fresh /tmp "
                "and its own cwd — use absolute paths for the binary, "
                "corpus, and output dir, and avoid staging targets under "
                "/tmp outside the run's own output directory."
            )
            logger.error("=" * 70)

    @staticmethod
    def _parse_afl_int(value) -> int:
        """Parse AFL integer-ish fields, tolerating N/A, percents and decimals."""
        if value is None:
            return 0
        text = str(value).strip().replace(",", "")
        match = _AFL_INT_RE.match(text)
        if not match:
            return 0
        try:
            return int(match.group(0))
        except ValueError:
            return 0

    @staticmethod
    def _parse_afl_percent(value) -> float:
        if value is None:
            return 0.0
        try:
            return float(str(value).strip().rstrip("%") or 0)
        except ValueError:
            return 0.0

    @classmethod
    def _afl_paths_found(cls, stats: dict) -> int:
        """Map current AFL++ stats to a useful path/corpus discovery count."""
        for key in AFL_PATHS_FOUND_KEYS:
            if key in stats:
                return cls._parse_afl_int(stats[key])
        return 0

    @classmethod
    def _status_paths_found(cls, stats: dict) -> int | str:
        """Discovery count for the live status line.

        The key varies across AFL++ versions (``paths_found`` →
        ``corpus_count`` / ``queued_paths``), so resolve through the
        shared key list — the live status line must agree with the
        final-stats path. ``'N/A'`` only when the stats file carries
        no discovery key at all.
        """
        if any(key in stats for key in AFL_PATHS_FOUND_KEYS):
            return cls._afl_paths_found(stats)
        return "N/A"

    @staticmethod
    def _max_crash_execs(crashes_dir: Path) -> int:
        """Use AFL crash filenames as lower-bound exec count when stats lag."""
        max_execs = 0
        try:
            entries = list(crashes_dir.iterdir())
        except OSError:
            return 0
        for path in entries:
            if not path.is_file() or not path.name.startswith("id:"):
                continue
            match = _AFL_CRASH_EXECS_RE.search(path.name)
            if match:
                max_execs = max(max_execs, int(match.group(1)))
        return max_execs

    @classmethod
    def _max_crash_execs_all(cls, output_dir: Path) -> int:
        """Exec lower bound across ALL instance crash dirs — secondary
        crashes count in the campaign totals, so a secondary's exec
        metadata must reach telemetry's lower bound too, not just
        main's."""
        try:
            crash_dirs = sorted(output_dir.glob("*/crashes"))
        except OSError:
            return 0
        return max(
            (cls._max_crash_execs(d) for d in crash_dirs), default=0,
        )

    def _build_afl_command(
        self,
        instance_name: str,
        is_main: bool,
        timeout_ms: int,
        binary_mode: str | None = None,
        duration: int | None = None,
    ) -> list[str]:
        """Build AFL command line.

        Wires up advanced AFL++ features when configured:
          -p <schedule>        power schedule (default: fast)
          -Q / -O              binary-only tracing (QEMU / FRIDA) for
                               uninstrumented targets
          -c <cmplog_binary>   CmpLog binary for input-to-state guidance
          -d                   deterministic mutations off (faster startup)
          -X <mutator.so>      custom mutator library
          -x <dict>            dictionary for structured input
          -m <MB> / -m none    per-exec memory cap (RLIMIT_AS; "none"
                               for ASAN targets, whose cap moves to
                               ASAN_OPTIONS hard_rss_limit_mb; bounds
                               the common runaway-allocation case,
                               not an adversarial boundary)
          -V <seconds>         self-terminate after the campaign duration
                               (the campaign runs as a blocking sandboxed
                               call — -V is its primary clock; the sandbox
                               timeout is only the wedge net)

        LAF-intel is a compile-time feature (AFL_LLVM_LAF_*), so it is
        applied to the cmplog/main binary at compile time, not here.
        """
        cmd = [self.afl_fuzz]

        # Input/output directories. Every instance (main and secondary)
        # reads the real corpus: in AFL++ '-i -' means IN-PLACE RESUME
        # of an existing -o dir and aborts on a fresh campaign ("Resume
        # attempted but old output directory not found"), so secondaries
        # launched with '-i -' died at startup and --parallel N>1
        # silently degraded to the single main instance. Secondaries
        # seed from the corpus like main does, then sync through the
        # shared -o dir as usual.
        cmd.extend(["-i", str(self.corpus_dir)])

        cmd.extend(["-o", str(self.output_dir)])

        # Instance name
        if is_main:
            cmd.extend(["-M", instance_name])
        else:
            cmd.extend(["-S", instance_name])

        # Timeout
        cmd.extend(["-t", str(timeout_ms)])

        # Campaign duration: afl-fuzz exits on its own after this many
        # seconds. The runner blocks inside the sandbox for the whole
        # campaign, so afl-fuzz must be self-terminating.
        if duration is not None:
            cmd.extend(["-V", str(duration)])

        # Power schedule -- default 'fast' is faster than the legacy 'explore'.
        # Different schedules suit different campaigns: 'explore' for breadth,
        # 'exploit' to dig into known interesting paths, 'rare' to chase
        # uncovered branches.
        cmd.extend(["-p", self.power_schedule])

        # Binary-only instrumentation for uninstrumented targets, as
        # resolved by _resolve_binary_only_mode.
        if binary_mode == "qemu":
            cmd.append("-Q")
        elif binary_mode == "frida":
            cmd.append("-O")

        # Skip deterministic mutations unless explicitly requested.
        # Modern AFL++ guidance is to skip determinism on the main fuzzer
        # since havoc is generally more effective per CPU second.
        if not self.deterministic:
            cmd.append("-d")

        # CmpLog: input-to-state correspondence. The cmplog binary tracks
        # comparison operands and feeds them back to the mutator. Massive
        # win for parsers with magic numbers, version checks, checksums.
        # Only attached to the main instance to avoid duplicating work.
        if is_main and self.cmplog_binary:
            cmd.extend(["-c", str(self.cmplog_binary)])
        elif is_main and self.cmplog_in_rootfs:
            cmd.extend(["-c", self.cmplog_in_rootfs])

        # Custom mutator library (.so), for grammar-aware or structure-aware
        # mutators (libprotobuf-mutator, custom JSON mutators, LLM bridges).
        if self.custom_mutator:
            cmd.extend(["-X", str(self.custom_mutator)])

        # Dictionary if provided
        if self.dict_path and self.dict_path.exists():
            cmd.extend(["-x", str(self.dict_path)])

        # Per-exec memory cap for the fuzzed target (default rationale
        # on the mem_limit_mb class attribute). AFL++'s -m is
        # RLIMIT_AS-based, which no ASAN target survives — for those
        # the cap rides ASAN_OPTIONS hard_rss_limit_mb (run_fuzzing)
        # and -m is pinned to "none" explicitly so the command line
        # documents the decision (and stays correct if AFL's default
        # ever changes).
        if self.mem_limit_mb > 0:
            cmd.extend(["-m", "none" if self._target_has_asan
                        else str(self.mem_limit_mb)])

        # Optional SAGE-derived or operator-supplied AFL++ flags (before ``--``).
        # AFTER the -m default above: afl-fuzz getopt takes the LAST
        # occurrence of a flag, so an operator -m here wins.
        if self.extra_afl_flags:
            cmd.extend(self.extra_afl_flags)

        # Target binary (in-rootfs path for env-built campaigns; the
        # binary only executes post-pivot where the image is "/")
        cmd.append("--")
        if self.sandbox_rootfs is not None and self.binary_in_rootfs:
            cmd.append(self.binary_in_rootfs)
        else:
            cmd.append(str(self.binary))

        # Input mode
        if self.input_mode == "file":
            cmd.append("@@")
        # For stdin, AFL pipes input automatically

        return cmd

    def get_stats(self) -> dict:
        """Get fuzzing statistics from AFL."""
        stats_file = self.output_dir / "main" / "fuzzer_stats"
        stats: dict[str, str] = {}
        try:
            # Byte-capped read: the file is target-writable, and one
            # giant line would materialise whole through per-line
            # iteration. Real fuzzer_stats is ~30 short lines.
            f = open_regular(stats_file, "rb")  # No planted link, no blocking FIFO.
            if f is None:
                return stats
            with f:
                data = f.read(_MAX_STATS_BYTES)
        except OSError:
            return stats
        for line in data.decode("utf-8", errors="replace").splitlines():
            if ":" in line:
                key, value = line.strip().split(":", 1)
                # fuzzer_stats lives in the target-writable
                # output dir and its values are logged to the
                # operator's terminal — strip control chars at
                # the parse chokepoint (numeric consumers are
                # unaffected).
                stats[strip_terminal_controls(key.strip())] = (
                    strip_terminal_controls(value.strip())
                )
        return stats

    def _campaign_readable_paths(self) -> "list[str | PythonRuntimeAlias]":
        """What a campaign reads outside its output folder."""
        from core.sandbox.tool_folders import file_folder, program_folder
        return [
            *(program_folder(item) for item in (self.binary, self.cmplog_binary) if item),
            *(file_folder(item) for item in (self.dict_path, self.custom_mutator) if item)]

    def run_showmap(self) -> dict:
        """Measure edge coverage with ``afl-showmap`` batch mode.

        Runs ``afl-showmap -i <inputs> -C -o <map>`` over the campaign
        queue (falling back to the seed corpus when no queue exists yet)
        and parses the union edge map plus the coverage-summary banner.

        Batch mode (``-i``) is used for BOTH input modes deliberately:
        afl-showmap hard-aborts on ``@@`` in single-run mode ("@@ syntax
        is not supported by this tool"), and it reads no env var naming
        the input file — ``-i`` is the only mode where ``@@``
        substitution works. Stdin targets get each input piped by
        afl-showmap itself.
        """
        if self.sandbox_rootfs is not None:
            showmap = str(Path(self.afl_fuzz).parent / "afl-showmap")
            target_bin = self.binary_in_rootfs or str(self.binary)
        else:
            showmap = "afl-showmap"
            target_bin = str(self.binary)

        # Prefer the main instance's queue — post-campaign it holds the
        # discovered paths, so the union map reflects what the campaign
        # actually reached. Fall back to the seed corpus for a
        # pre-campaign (or failed-campaign) baseline.
        input_dir: Path | None = None
        for candidate in (self.output_dir / "main" / "queue", self.corpus_dir):
            try:
                if candidate.is_dir() and any(
                    entry.is_file() for entry in candidate.iterdir()
                ):
                    input_dir = candidate
                    break
            except OSError:
                continue
        if input_dir is None:
            logger.warning("No inputs available for afl-showmap coverage")
            return {}

        map_file = self.output_dir / "showmap-edges.txt"
        # A reused output_dir can hold a previous invocation's edge map;
        # the edge-map fallback in _parse_showmap_output would count the
        # STALE file after a failed run and fabricate coverage. Start
        # from a clean slate so any map parsed came from THIS run.
        map_file.unlink(missing_ok=True)
        showmap_cmd = [
            showmap, "-i", str(input_dir), "-C", "-o", str(map_file),
        ]
        # Mirror the campaign's binary-only tracer: an uninstrumented
        # target that ran under QEMU/FRIDA needs the same mode here or
        # the forkserver handshake fails.
        if self._resolved_binary_mode == "qemu":
            showmap_cmd.append("-Q")
        elif self._resolved_binary_mode == "frida":
            showmap_cmd.append("-O")
        showmap_cmd.extend(["--", target_bin])
        if self.input_mode == "file":
            showmap_cmd.append("@@")

        try:
            from core.config import RaptorConfig
            # showmap replays the SAME untrusted target — same
            # identity scrub as the campaign env.
            env = scrub_identity_env(RaptorConfig.get_safe_env())

            # Landlock readable_paths: afl-showmap needs to READ
            # the target binary (self.binary) and the input corpus
            # dir. Both can live OUTSIDE self.output_dir — the
            # binary in the operator's build dir, the seeds under
            # the project's corpus tree. Output stays restricted
            # to output_dir (the edge map and afl-showmap's own
            # per-input temp file both land there; cwd is
            # output_dir so the temp file is writable).
            if self.sandbox_rootfs is not None:
                # binary in-image, inputs under the staged corpus
                # (inside the output bind) — nothing external to bind.
                readable_paths = []
                env["PATH"] = "/usr/local/bin:/usr/bin:/bin"
                env["HOME"] = "/tmp"
            else:
                from core.sandbox.tool_folders import program_folder
                readable_paths = [
                    program_folder(self.binary),
                    str(input_dir),
                ]

            # Bound afl-showmap wallclock — it runs the
            # (attacker-controlled) target binary once per queue /
            # corpus entry to extract coverage; a target with an
            # infinite loop, a sleep, or any non-terminating control
            # flow on some input would hang the analyser indefinitely.
            # afl-showmap's own `-t` flag bounds the per-execution
            # timeout, but a subprocess-level safety net catches the
            # wedge case where the target ignores SIGALRM (e.g. a
            # binary that blocks signals or installs a custom handler
            # that masks the timeout). 5 minutes covers even large
            # queues: per-input replays are typically sub-10ms.
            extra = {}
            if self.sandbox_rootfs is not None:
                extra["rootfs"] = str(self.sandbox_rootfs)
            # Console streams go to a file, never an in-memory PIPE:
            # the showmap child replays the (attacker-built) target,
            # which inherits stderr and can flood it without limit.
            # Both streams share one log — the summary banner sits at
            # the end of the output, so a bounded tail is all the
            # parser needs.
            console_log = self.output_dir / "showmap-console.log"
            self.output_dir.mkdir(parents=True, exist_ok=True)
            # Exclusive create: the campaign's (attacker-built)
            # target just ran with write on output_dir and can have
            # left a symlink/FIFO at this predictable name — a bare
            # "wb" open would follow / block on it.
            with os.fdopen(
                open_exclusive_artifact(console_log, replace=True), "wb",
            ) as con_fh:
                fresh_procfs = untrusted_fresh_procfs_required()
                _sandbox_run(
                    showmap_cmd,
                    keep_limits=keeps_exploits_contained(),
                    block_network=True,
                    require_fresh_procfs=fresh_procfs,
                    omit_proc_reads=not fresh_procfs,
                    restrict_reads=True,
                    private_sysv_shm=sys.platform == "linux",
                    target=str(self.output_dir),
                    output=str(self.output_dir),
                    readable_paths=readable_paths,
                    tool_paths=python_tool_paths(showmap_cmd[0]) if self.sandbox_rootfs is None else None,
                    stdout=con_fh,
                    stderr=con_fh,
                    cwd=str(self.output_dir),
                    env=env,
                    timeout=300,
                    sanitise_host_fingerprint=True,
                    **extra,  # type: ignore[arg-type]
                )

            console = self._tail_file(
                self.output_dir / "showmap-console.log",
                max_bytes=_SHOWMAP_CONSOLE_TAIL_BYTES)
            coverage = self._parse_showmap_output(map_file, console)
            if coverage:
                logger.info("Coverage analysis complete")
                return coverage
            logger.warning(
                "afl-showmap failed: %s",
                self._tail_file(console_log, max_bytes=4096),
            )
            return {}

        except SandboxSetupError:
            raise  # sandbox isolation could not engage — fail loud, never mask as a benign result
        except Exception as e:  # noqa: BLE001 — showmap is best-effort
            logger.warning("Error running afl-showmap: %s", e)
            return {}

    @staticmethod
    def _parse_showmap_output(map_file: Path, console: str) -> dict[str, str]:
        """Extract coverage stats from an afl-showmap batch run.

        Two independent signals, either sufficient:

        * the ``-C`` summary banner ("A coverage of N edges were
          achieved out of M existing (P%) with K input files.") —
          printed to the console stream;
        * the union edge map written to ``-o`` (one ``edge[:count]``
          entry per line) — counted as a fallback so a banner-format
          drift across AFL++ versions cannot zero the feature.
        """
        coverage: dict[str, str] = {}
        match = _SHOWMAP_SUMMARY_RE.search(console)
        if match:
            coverage["edges_covered"] = match.group(1)
            coverage["edges_total"] = match.group(2)
            coverage["coverage_percent"] = match.group(3)
            coverage["inputs_processed"] = match.group(4)
            return coverage
        try:
            # Byte-capped read: the map lands in the target-writable
            # output dir. A real union edge map is at most a few MB
            # (one short line per edge); anything over the cap is a
            # planted file — skip it loudly rather than count it.
            fh = open_regular(map_file, "r", encoding="utf-8", errors="replace")
            if fh is None:
                return coverage
            with fh:
                text = fh.read(_MAX_SHOWMAP_MAP_BYTES + 1)
        except OSError:
            return coverage
        if len(text) > _MAX_SHOWMAP_MAP_BYTES:
            logger.warning(
                "afl-showmap map %s exceeds the %d-byte cap "
                "(target-writable file) — skipping the edge count",
                map_file, _MAX_SHOWMAP_MAP_BYTES,
            )
            return coverage
        edge_count = sum(
            1 for line in text.splitlines()
            if _SHOWMAP_EDGE_RE.match(line)
        )
        if edge_count:
            coverage["edges_covered"] = str(edge_count)
        return coverage
