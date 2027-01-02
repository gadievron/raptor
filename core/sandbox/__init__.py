r"""Subprocess sandboxing via Linux user namespaces, Landlock, and seccomp.

Provides network, filesystem, and syscall-level isolation plus resource
limits for subprocesses that handle untrusted content. Falls back
gracefully when any layer is unavailable.

Six independent isolation layers (any combination may be active):
- User namespace (--user): unprivileged root-mapping foundation that
  all other ns layers need. No external effect on its own.
- Network namespace (--net): blocks all network access — no interfaces
  inside the sandbox. Used in the `full` / `debug` / `network-only`
  profiles. Runs alongside the optional egress proxy, never combined.
- PID namespace (--pid --fork): hides host PIDs from the sandbox,
  blocking kill() / ptrace against host processes. The sandboxed
  command runs as PID 2 in its own namespace, behind the minimal
  PID-1 waiter described in the mount-namespace bullet below.
- IPC namespace (--ipc): isolates SysV shm / sem / message queues. A
  compromised child can't use host-wide IPC resource-limits to DoS
  other processes, nor read same-UID apps' shm segments by key.
- Mount namespace (pivot_root onto a fresh tmpfs): implemented in
  `core/sandbox/mount_ns.py` + `core/sandbox/_spawn.py`. The parent
  process tempfile.mkdtemp's a random-name root dir, forks a child,
  the child unshares user/mount/ipc namespaces, the parent runs
  `newuidmap`/`newgidmap` to set up the 0-->caller_uid mapping, the
  child then does all mount operations via ctypes BEFORE Landlock
  install (Landlock blocks mount topology changes on kernel 6.15+),
  pivot_roots into the tmpfs, unshares pid-ns and forks the
  GRANDCHILD, which mounts a fresh /proc for the new pid-ns and only
  then installs Landlock + seccomp and execs the target. The target
  runs as PID 2: PID 1 of the pid-ns is a minimal in-process waiter
  (`_pid1_split_for_waiter`) that mirrors the target's exit status
  (128+sig for signals) and forwards termination signals — a
  PID-1-target would see kernel-distorted default signal handling.
  Per-sandbox `/tmp` and
  `/run`, host `/usr`/`/lib`/`/etc` etc. bind-mounted read-only,
  caller's target + output bind-mounted at their ORIGINAL absolute
  paths (no argv rewriting needed). Requires the `uidmap` package
  AND no AppArmor block on unprivileged user-ns. On Ubuntu 24.04+
  with default `kernel.apparmor_restrict_unprivileged_userns=1`
  mount-ns is blocked and we fall back cleanly to Landlock-only. The
  probe emits a one-shot INFO message naming the missing prerequisite
  (AppArmor sysctl OR missing uidmap).
- Landlock (kernel 5.13+): filesystem restriction + TCP allowlist
  (NET_CONNECT_TCP ABI v4+, kernel 6.7+). Default: write-restricted
  (writes only to `output` + `/tmp` + specific safe /dev files),
  read-wide. When `restrict_reads=True` is set, reads are also
  restricted (default allowlist: system dirs + target + output).
  Independent of namespaces — works on its own if ns unavailable.
- Seccomp-bpf (libseccomp): blocklist on the SYSCALL axis
  (escape-vector syscalls; near-zero breakage because tools don't use
  them), allowlist / deny-by-default on the socket(2)/socketpair(2)
  FAMILY and TYPE axes (see seccomp.py's module docstring — a family
  denylist kept failing open one live member at a time). Returns
  EPERM to the target — graceful failure, actionable diagnostics.
  Unresolved-architecture syscalls are skipped with a one-shot
  warning. SCMP_FLTATR_ACT_BADARCH = KILL_PROCESS, set explicitly so
  32-bit-compat entry (int 0x80, x32) can't bypass.

Integrity guard: `check_landlock_available()` fork-runs a functional
self-test on first call — installs a ruleset with
`handled_access_fs = WRITE_FILE | READ_FILE`, no allow rules, attempts
both write and read of a probe file. Either succeeding means Landlock
looks engaged but isn't enforcing. The sandbox flags this as
`Landlock unavailable` with an ERROR log. The test suite also has a
regression that compiles a C probe reading LANDLOCK_ACCESS_FS_* from
<linux/landlock.h> and asserts our Python constants match — catches
UAPI bit-value drift at CI time.

Resource rlimits (memory, file size, CPU time, NPROC, CORE) always
apply regardless of which isolation layers are available.

Egress proxy (use_egress_proxy=True + proxy_hosts=[...]):
  A per-RAPTOR-process asyncio daemon-thread HTTPS-CONNECT proxy.
  When enabled, the child:
  - Sees HTTPS_PROXY / https_proxy / HTTP_PROXY / http_proxy (all
    cases) pointing at 127.0.0.1:<ephemeral port>.
  - Has Landlock's TCP allowlist pinned to that port only.
  - Has seccomp UDP blocked (AF_INET/AF_INET6 SOCK_DGRAM → EPERM) so
    DNS exfil is closed — the proxy resolves hostnames on behalf of
    the child.
  The proxy enforces a hostname allowlist, rejects CONNECT targets
  containing non-printable characters (defeats terminal-escape
  injection into proxy logs), rejects resolved IPs that are not
  globally routable via `ipaddress.is_global` (covers loopback,
  RFC1918, CGNAT 100.64/10, link-local, multicast, 6to4, reserved,
  TEST-NET, benchmarking ranges), honours upstream HTTPS_PROXY from
  the parent env for corporate networks, and honours NO_PROXY.
  Each run() call registers with the proxy to receive a per-run
  event buffer that is immune to flood-push-out (previously a
  CONNECT-flood to an allowlisted host could push an earlier denied
  CONNECT out of a shared 1024-entry ring before the sandbox ended,
  masking the attack in post-mortem review). Per-run slices are
  returned in `result.sandbox_info["proxy_events"]`; a sandbox()
  context also accumulates every run()'s slice into `run.events`
  for a unified audit view. Events are persisted to
  `{events_output or output}/proxy-events.jsonl` (`events_output=`
  is the parent-side override for callers whose `output=` is a
  throwaway anonymous workspace). The JSONL writer uses O_NOFOLLOW +
  O_NONBLOCK + fstat(S_ISREG) to defeat child-planted symlinks
  (would redirect the parent's append outside `output`) and FIFOs
  (would hang the parent forever).

Fake HOME (fake_home=True):
  Creates `{output}/.home/` (0700) with pre-populated XDG subdirs
  and overrides the child's HOME/XDG_*_HOME to point there. Tools
  see a fresh, empty home rather than the user's real home with
  credentials in it. Defaults True on `run_untrusted()`. Pre-
  populate `{output}/.home/` before invoking if the child needs
  specific files there (e.g. an auth token).
  The parent-side `os.makedirs` of `.home` and its XDG subdirs
  lstat-checks each path first and refuses if the caller reuses
  `output` from a prior sandbox and an earlier child replaced the
  dir with a symlink, FIFO, or other non-regular inode — without
  this, os.makedirs would resolve the symlink and create subdirs
  inside the attacker-chosen location outside `output`.

Sanitised host fingerprint (sanitise_host_fingerprint=True):
  Opt-in identity-surface masking. When engaged, the child sees
  canonical "boring Debian 12 cloud VM on QEMU/KVM with Intel Xeon"
  values for hostname (`localhost`), `/etc/os-release` (Debian 12
  stub), `/etc/machine-id` (deterministic pseudo-random — looks
  real, PER-INSTALL: derived from the install path, so two operators
  never share one), `/etc/{passwd,group}` (neutral system tables —
  no operator login/home), the FULL `/sys/class/dmi/id/*` identity
  story (one coherent QEMU/SeaBIOS guest across every world-readable
  file INCLUDING `modalias` and its `uevent` twin, both synthesized
  from the same story), `/proc/cpuinfo` (canonical Xeon model +
  microcode + cache, configurable processor count via cpu_count=N
  defaulting to 4), `/proc/meminfo` (consistent ~4 GiB/CPU story,
  non-round total), `/proc/{stat,uptime,loadavg,interrupts,softirqs,
  schedstat}` (internally consistent with the claimed CPU count and
  a per-install fake uptime), `/proc/sys/kernel/random/boot_id`
  (independent per-install digest), `/sys/devices/system/cpu`,
  `/sys/devices/system/node/node0`, and `/sys/bus/cpu/devices`
  (tmpfs with exactly the claimed cpuN entries) plus node0 cpu
  lists, `/proc/version` (trimmed to `Linux version
  <host-release>`), and uname() nodename / domainname (via
  CLONE_NEWUTS + sethostname). /proc/self/cgroup reads "0::/" on
  every namespace lane (CLONE_NEWCGROUP in the fork backend — the
  only namespace lane since the unshare-CLI fallback was deleted),
  persona or not; the no-namespace last-resort fallback keeps the
  host cgroup path visible.
  All hide-intent values — no "sandbox" / "raptor" / "Generic CPU"
  / all-zero sentinels that anti-analysis-aware binaries can
  trivially detect. Implemented in core/sandbox/fingerprint.py.

  Preserved (capability surface, NOT identity):
  - /proc/cpuinfo `flags` line — host-real. SMEP/SMAP detection in
    packages/exploit_feasibility, SIMD dispatch in ASAN / glibc /
    JITs, and pwntools all key off these.
  - uname `release` and `machine` — host-real. exploit_feasibility's
    `uname -r`, pwntools' context.arch, shellcode dispatch all
    depend on the real values.
  - /proc/sys/kernel/* (randomize_va_space, kptr_restrict,
    yama/ptrace_scope) and /proc/sys/vm/mmap_min_addr — untouched.
    exploit_feasibility's mitigation reads depend on accuracy.
  - /proc/self/* (maps, exe, status, auxv) — untouched. ASAN, GDB,
    pwntools context.aslr all depend on real values.

  cpu_count=N (default 4 when sanitisation engaged) sets a
  consistent N across /proc/cpuinfo blocks, /sys/devices/system/cpu/
  {online,possible}, /proc/stat per-cpu lines, AND
  sched_setaffinity (the kernel mask underlying os.cpu_count() /
  sysconf(_SC_NPROCESSORS_ONLN) / Go GOMAXPROCS / Rust num_cpus).
  Defaulting to 4 (typical cloud-VM size) rather than 1 avoids the
  "exactly 1 CPU is an analysis sandbox" detection heuristic.

  Soft-degrade with one-shot WARNING when prerequisites are missing
  (Landlock-only mode, missing uidmap, apparmor_restrict_unpriv_
  userns=1, macOS). `require_sanitisation=True` flips degradation
  to hard-fail (RuntimeError at sandbox entry) for paranoid
  callers. macOS has no functional equivalent — bind-mount and
  UTS-namespace are Linux-only primitives, and most macOS host-
  identity reads are sysctlbyname/IOKit-based (not file-based).

  Residuals (documented; not addressed):
  - CPUID asm bypass — direct cpuid execution reads real CPU.
    Fix would need ptrace-based syscall rewriting + userspace
    cpuid emulator (out of scope).
  - AT_HWCAP auxiliary vector — kernel-supplied at exec; not
    file-based. Side effect: glibc/Rust dispatch keeps working
    even where flags-line is masked, but pure-asm fingerprinters
    bypass our overlay.
  - Vendor leakage via flags-line — Intel vs AMD distinguishable
    by flag-set differences. Trade-off accepted for SIMD compat.
  - Kernel memory-accounting bypasses of the meminfo story:
    sysinfo(2), /proc/vmstat, /proc/zoneinfo, and devtmpfs's
    mountinfo `size=` option still reflect host RAM (zoneinfo's
    per-cpu pageset blocks also reveal the host CPU count). Same
    class as CPUID: syscall/kernel surfaces no file mask can reach.
  - Multi-NUMA hosts: only node0 is masked — a node1+ entry (and
    the /sys/devices/system/node readdir) still shows the host's
    real topology beside the claimed single-node story.
  - /sys/firmware/*, /dev/mem — host-real (UEFI/BIOS leakage);
    root-only DMI files (product_uuid, *_serial) stay unmasked but
    are unreadable from the sandbox uid.
  - The kernel RELEASE string (uname, /proc/version[_signature])
    keeps the host flavor (e.g. a cloud-vendor suffix), which can
    contradict the Debian story on cloud hosts — uname is
    deliberately host-real (see above), so the persona's distro
    story is only as strong as the kernel string allows.
  - /proc/{uptime,stat} are STATIC per run (re-reading across a
    sleep shows frozen values); mountinfo enumerates the mask
    mounts themselves and tmpfs options carry the mounter's host
    uid (intrinsic to unprivileged userns mounts — every rootless
    container shows this).
  - sanitise_host_fingerprint=True with `target=None` AND
    `output=None` produces partial coverage: UTS-ns + affinity
    still apply (no mount-ns needed for those), but the file
    overlays don't (mount-ns is skipped when neither target nor
    output is set). Most callers pass at least one; pure
    capability probes that don't would see this.

  Default off everywhere; opt-in per caller. Once stable and
  proven, `run_untrusted()` is a candidate to default-on.

Log-output hygiene:
  RAPTOR logs attacker-influenced strings in several places (argv
  filenames from scanned repos, subprocess stderr / ASAN bug_type,
  CONNECT hosts from the egress proxy). A live-terminal operator
  watching those logs could otherwise be ANSI-escape-injected:
  colour flips, window-title spoofing, cursor-movement to overwrite
  prior lines with forged "all clear" entries.
  `core.security.log_sanitisation.escape_nonprintable()` replaces
  non-printable chars with `\xHH` literals before logging; the
  proxy's CONNECT parser uses the predicate form
  `has_nonprintable()` to reject such requests outright with a 400
  Bad Request.

Threat model — what the sandbox DOES protect against:
- Outbound network from sandboxed processes (namespace --net removes all
  interfaces, inherited by all descendants). Alternative: egress proxy
  with hostname allowlist and UDP block (closes DNS exfil).
- Filesystem writes outside `/tmp` + `output` (Landlock, ABI 1+).
  `/dev/null` and `/dev/tty` are granted per-file for shell-script
  compatibility (`cmd >/dev/null 2>&1`) without opening /dev wholesale.
- Credential exfiltration via file read (restrict_reads=True):
  default allowlist is system dirs + target + output + /tmp + safe
  /dev files. $HOME, /dev/shm, /var, /root, /mnt are all denied.
- Cross-process /proc/<host_pid>/environ reads (restrict_reads=True):
  restrict_reads triggers a PID-namespace unshare so the kernel's
  per-ns /proc access check denies the child access to any host-pid
  /proc/<pid>/environ — even though /proc is wholesale allowlisted at
  the Landlock layer. Works without mount-ns (the kernel's ns check
  is independent of the /proc mount). Blocks ANTHROPIC_API_KEY / SSH
  / AWS env exfil from the parent RAPTOR process in Landlock-only
  mode.
- Cross-directory rename/link (Landlock REFER, ABI 2+).
- Truncation of files outside writable paths (Landlock TRUNCATE, ABI 3+).
- TCP connect() to non-allowlisted ports (Landlock NET_CONNECT_TCP,
  ABI 4+; only useful when `block_network=False`).
- DNS / UDP exfiltration under egress-proxy mode — seccomp blocks
  AF_INET/AF_INET6 SOCK_DGRAM; proxy resolves target hostnames.
- Hostname-level egress control — egress proxy enforces allowlist by
  CONNECT host, not just port (unlike Landlock's port-only allowlist).
- Unix-domain-socket creation (`socket(AF_UNIX, ...)`) —
  PROFILE-CONDITIONAL: denied by seccomp on the preexec-only lane
  (closes the `connect("/var/run/docker.sock")` escape vector on
  Landlock-only hosts); the mount-ns lane's allow_unix_sockets and
  the frida profile admit AF_UNIX, with the mount-ns lane's
  connect(2)s routed through the _unix_scope supervisor
  (SCMP_ACT_NOTIFY — the supervisor executes the connect on the
  child's behalf against a per-run scope). (`socketpair(AF_UNIX)`
  stream/seqpacket is NOT blocked — it returns an isolated pair with
  no external address; blocking broke Rust's std::process spawn
  without closing any real attack. The DGRAM shape is conditionally
  denied — a connected dgram half takes destination-bearing sendto.)
- Every other socket family, and every socket type outside
  STREAM/DGRAM/SEQPACKET — denied by construction: socket(2) and
  socketpair(2) are allowlist-inverted on both the family axis
  (AF_INET/AF_INET6 + AF_UNIX-per-profile) and the type axis, so
  AF_PACKET / AF_NETLINK / SOCK_RAW / the SOCK_PACKET remap /
  kernel-internal transports (SCTP, DCCP, MPTCP, SMC by protocol
  row) and families no kernel ships yet all get EPERM without
  enumeration.
- `ptrace()` of any process — blocked by seccomp in `full`, allowed in
  `debug` profile for GDB/LLDB; `rr` for contained Linux rr replay.
- `process_vm_readv` / `process_vm_writev` cross-process memory access
  — blocked by seccomp.
- `keyctl` / `add_key` / `request_key` kernel keyring manipulation —
  blocked by seccomp.
- `bpf` / `userfaultfd` / `perf_event_open` kernel-attack surface —
  blocked by seccomp.
- `io_uring_setup` / `io_uring_enter` / `io_uring_register` — blocked
  by seccomp. Closes the io_uring-bypasses-Landlock gap on kernels
  5.13–6.2 (kernel 6.3+ integrated io_uring with Landlock).
- `kcmp` (process resource comparison / side-channel), `pidfd_getfd`
  (cross-process FD theft), `name_to_handle_at` / `open_by_handle_at`
  (file-handle-based bypass of path checks) — blocked by seccomp.
- `ioctl(fd, TIOCSTI, ...)` tty-injection escape — blocked by seccomp.
  Also blocks TIOCCONS (console redirect) and TIOCSCTTY (controlling
  tty acquisition) as defence-in-depth.
- `kill()` of host processes — PID namespace hides host PIDs; attacker
  inside sandbox sees ns-local PIDs only.
- SysV IPC cross-process access — IPC namespace isolates shm/sem/msg
  on the namespace lanes; on Landlock-only lanes (no IPC namespace)
  the restricted-reads seccomp filter denies the whole SysV family
  instead (shm*/msg*/sem* plus the legacy `ipc` multiplexer — these
  objects carry no path for Landlock to evaluate, so the syscall
  deny is the only chokepoint there).
- Nested `unshare(CLONE_NEWUSER|CLONE_NEWNS)` — denied at the
  seccomp layer on every execution lane (unshare / clone with any
  CLONE_NEW* flag / setns; clone3 → ENOSYS): the fork backend's
  grandchild filter and the subprocess lanes' preexec both carry the
  rules now that no lane bootstraps through the `unshare` CLI under
  its own filter. Requires an engaged seccomp profile + libseccomp
  (the strict profile refuses without them). Defence in depth behind
  it: Landlock rules bind to dentries (not paths) and inherit into
  nested namespaces, and NO_NEW_PRIVS blocks seccomp drop.
- Fork bombs — RLIMIT_NPROC=1024 applied inside the user namespace
  (the spawn grandchild's setrlimit; the ns-local UID has zero
  pre-existing processes so the limit bounds the sandbox without
  affecting host work); BOTH no-namespace lanes — the plain
  subprocess fallback and the Landlock-only audit/observe lane —
  bound growth relative to current same-UID usage. Configurable via
  `~/.config/raptor/sandbox.json`.
- Privilege escalation via setuid binaries (PR_SET_NO_NEW_PRIVS).
- Core-dump credential exfil — RLIMIT_CORE=0 suppresses core dumps; a
  crashed child can't leak the contents of files it read into its
  memory through `/proc/sys/kernel/core_pattern` handlers.
- Per-process CPU time and single-file size (rlimits).
  NOTE: these are per-process limits, not aggregate — a process that
  writes many separate files within RLIMIT_FSIZE each is not bounded
  at this layer. Long-running fuzz campaigns bound the aggregate at
  the supervisor layer instead: the AFL monitor loop polls the output
  tree against a configurable ceiling (RAPTOR_FUZZ_SCRATCH_MAX_MB,
  packages/fuzzing/afl_runner.py).
  RLIMIT_AS (virtual memory) is disabled by default because ASAN-
  instrumented binaries reserve ~56 TiB of shadow-memory VA on
  x86_64, and any finite limit breaks them. Memory containment
  belongs to an external cgroup v2 `memory.max`.
- PATH hijack of the sandbox's own setup binaries — `unshare` (the
  engagement probe), `newuidmap`/`newgidmap`, `/bin/sh`, `mount`,
  `mkdir` are resolved against a hardcoded safe bin-dir list (`/usr/sbin`, `/usr/bin`, `/sbin`,
  `/bin`, `/usr/local/bin`), NOT the inherited PATH. Closes the
  "malicious .envrc poisons PATH before the sandbox builds itself"
  class of bypass. A missing binary is a HARD FAIL
  (FileNotFoundError) rather than a fallback to bare-name PATH
  lookup — the system that lacks util-linux in `/usr/bin` is
  exactly the system most likely to have a polluted PATH.
- Parent-env code injection — `bin/raptor` strips `LD_PRELOAD`,
  `LD_LIBRARY_PATH`, `LD_AUDIT`, `GCONV_PATH`, `PYTHON{STARTUP,
  PATH, HOME, USERBASE, BREAKPOINT, INSPECT}`, `OPENSSL_CONF`,
  `SSLKEYLOGFILE`, `NODE_{OPTIONS, PATH, EXTRA_CA_CERTS}`,
  `BASH_ENV`, `ENV` before exec'ing Python / Claude Code so a
  hostile parent env can't inject into the launcher chain or into
  any `bash -c` / `sh -c` invocation Claude Code's Bash tool makes.
- Child-env injection — `get_safe_env()` uses an ALLOWLIST (not just
  a blocklist): only PATH, HOME, XDG_*, LANG, LC_*, TERM, TZ, USER
  etc. survive into subprocesses. Future unknown auto-load env vars
  (new GCONV_PATH-style runtime quirks) can't silently reach children.
  DANGEROUS_ENV_VARS blocklist is additionally applied as belt-and-
  braces on the `get_safe_env` → `os.environ` path (CLASSPATH,
  MAVEN_OPTS, GRADLE_OPTS, CARGO_HOME, GEM_HOME, BUNDLE_GEMFILE,
  PHPRC, PHP_INI_SCAN_DIR, GIT_EXEC_PATH, GIT_TEMPLATE_DIR,
  EMACSLOADPATH, DOCKER_CONFIG, DOCKER_HOST, REQUESTS_CA_BUNDLE,
  CURL_CA_BUNDLE, SSL_CERT_FILE, SSL_CERT_DIR, plus the base LD_*
  / PYTHON* / JAVA_TOOL_OPTIONS / GIT_SSH_COMMAND / KUBECONFIG /
  etc. set). Caller-supplied `env=` is NOT filtered against the
  blocklist by default — callers legitimately use names from it as
  defensive neutralisers (e.g. `GIT_CONFIG_GLOBAL=/dev/null` to
  isolate git from user config) — except under `strict_env=True`
  (default ON for `run_untrusted()`; see W36.B below), which strips
  the blocklist names. `env=None` is treated as "no env kwarg" (not
  "inherit os.environ wholesale" which is subprocess's default).
- Socket FDs via `pass_fds=[...]` — `sandbox().run()` stats each
  pass_fds entry and rejects S_ISSOCK, with ONE narrow carve-out: a
  connected anonymous AF_UNIX SOCK_STREAM socketpair half whose
  other half is held by the calling process (SO_PEERCRED peer pid ==
  own pid; `_anon_socketpair_problem`) is admitted — that shape is
  capability-equivalent to the stdio pipes already allowed. Every
  other socket (pathname/abstract endpoints, INET families,
  listeners, foreign-created pairs) stays refused, and
  `pass_fds_declared` cannot override the refusal. Pipes (S_ISFIFO)
  still pass. Closes the "inherited Unix-socket FD reaches
  /var/run/docker.sock" vector without breaking legitimate
  pipe-based stdin passing or parent-created worker transports.
- Read-capable tty FDs via `pass_fds=[...]` / `stdin=` — the
  untrusted contract closes the operator-keystroke channel
  (stdin=DEVNULL, setsid, write-only stdio reopen, TIOCSTI seccomp
  block), but a PTY slave is opened O_RDWR and setsid() does not
  revoke descriptor rights, so a forwarded readable tty fd would be
  the child's only route back to those keystrokes. Refused; on
  untrusted workloads `pass_fds_declared` cannot override it.
  Non-tty character devices (/dev/null, /dev/zero, /dev/urandom)
  and write-only tty fds still pass.
- `shell=True` misuse — rejected with TypeError. subprocess with
  shell=True reinterprets argv into `sh -c argv[0] argv[1:]`, which
  breaks deterministic argv construction AND is a shell-injection
  surface for any caller whose argv contains attacker-influenced
  strings.
- Controlling-tty keystroke-sniff — `run_untrusted()` defaults
  `start_new_session=True` so the child is a new session leader
  with no controlling tty, and `stdin=subprocess.DEVNULL` so fd 0
  isn't a tty either. A sandboxed tool running under an interactive
  RAPTOR invocation can't open `/dev/tty` to passively read
  operator keystrokes. (TIOCSTI injection is separately blocked by
  seccomp.)
- Fileless exec (memfd / fd-exec) — restricted-reads children
  (`run_untrusted()` / `strict` / any `restrict_reads=True` call)
  are denied `memfd_create` wholesale and `execveat` with
  AT_EMPTY_PATH at the seccomp layer, and Landlock handles the
  EXECUTE right with grants only on the read allowlist's directory
  rules + the writable grants. A payload can no longer become an
  arbitrary in-memory process image via
  `execve("/proc/self/fd/<memfd>")` — Landlock alone can never
  close that spelling (memfd inodes live on a kernel-internal
  SB_NOUSER mount exempt from its rules), which is why the seccomp
  deny is the load-bearing layer. Residuals, stated: exec of
  ON-DISK payloads written under the writable grants remains
  allowed (auditable tree, swept at teardown; O_TMPFILE/unlinked
  inodes follow their directory's grant); in-process code loading
  (dlopen / mmap PROT_EXEC of readable files) is not an execve and
  is out of scope; hosts without libseccomp keep the memfd gap
  (the existing seccomp-lost warning covers the degradation);
  `restrict_reads=False` opts out of this deny along with the read
  restriction it rides on; the `frida` profile keeps `memfd_create`
  (agent injection writes frida-agent.so into a memfd the target
  dlopen-maps — consented instrumentation on a lane that already
  grants ptrace/process_vm_*; the execveat AT_EMPTY_PATH arm still
  installs there, and every other profile builds the full two-arm
  deny — see the carve-out rationale in seccomp.py).
- Child-planted symlink TOCTOU on parent-side writes into `output`:
  `{output}/proxy-events.jsonl` is opened with O_NOFOLLOW + fstat
  S_ISREG check; `{output}/.home/{,.config,.cache,.local,...}` are
  lstat-checked for symlink/FIFO/device before `os.makedirs`. A
  child that pre-plants these paths as symlinks to `~/.bashrc` /
  `~/.ssh/authorized_keys` / arbitrary user-writable files cannot
  redirect the parent's post-sandbox writes outside the sandbox
  boundary.
- Landlock self-test TOCTOU — the forked self-test uses
  `tempfile.mkstemp` (atomic O_EXCL|O_CREAT on a random suffix)
  rather than a per-pid predictable path; a same-user attacker
  that pre-plants `/tmp/.raptor_landlock_selftest_<pid>` as a
  symlink can no longer have the self-test truncate arbitrary
  user-writable files and write "x" to them.
- Fail-closed Landlock install — if `prctl(PR_SET_NO_NEW_PRIVS)` or
  `landlock_restrict_self` fails inside preexec after
  `check_landlock_available()` reported Landlock was ready, the
  child aborts via `os._exit(126)` rather than continuing under
  weaker-than-expected isolation. Parent sees a subprocess failure
  and can investigate.

What the sandbox does NOT protect against:
- Reads outside restrict_reads mode — Landlock is read-everywhere by
  default so build tools work. A PoC started with
  `restrict_reads=False` can read /etc/passwd, /proc/*, the entire
  source tree. `run_untrusted()` defaults `restrict_reads=True` so
  PoC execution doesn't need explicit opt-in.
- /dev/shm cross-sandbox visibility WITHOUT mount-ns — on Ubuntu
  24.04 the AppArmor sysctl blocks mount-ns, so /dev/shm remains
  host-shared. Under `restrict_reads=True` we exclude /dev wholesale
  from the read allowlist (granting specific safe files instead),
  which closes the /dev/shm read path. But mount-ns would be
  stronger (per-sandbox tmpfs). Operator can enable it: see the
  startup message for the exact sysctl.
- Host-shared `/tmp` WITHOUT mount-ns — child can create / delete /
  symlink files in the host's `/tmp`. Other same-UID host processes
  that write predictable `/tmp` paths without O_NOFOLLOW can be
  symlink-raced. Mount-ns mounts a fresh tmpfs at `/tmp` inside the
  sandbox and closes this; Landlock-only mode does not.
- UDP outbound when `block_network=False` AND no egress proxy —
  Landlock's network rule is TCP-connect only. For full network-off
  set `block_network=True` (the `full` profile default). For
  hostname-allowlisted outbound use `use_egress_proxy=True` which
  also blocks UDP via seccomp.
- Host fingerprinting via /proc/version, /etc/os-release, /proc/cpuinfo,
  /etc/machine-id, /sys/class/dmi/id/* — accepted residual by default.
  Opt-in masking via `sanitise_host_fingerprint=True`: presents a
  canonical "Debian 12 cloud VM on QEMU/KVM with Intel Xeon" persona
  while preserving capability surfaces (cpuinfo flags line, uname
  release/machine, kernel mitigation sysctls). See the "Sanitised
  host fingerprint" section above for the full surface list and
  preserved-vs-masked policy. Two residuals remain even with the
  flag on: CPUID asm reads bypass the file overlay; AT_HWCAP from
  the kernel-supplied auxiliary vector at exec is not file-based.
- Cross-PID-ns `/proc/<host_pid>/{cmdline,comm,status,stat}` —
  `/proc` stays host-shared under Landlock-only mode (no mount-ns);
  PID-ns isolation applies the kernel's ptrace-gated protection
  only to `environ` / `maps` / `mem`, NOT to cmdline/comm/status/
  stat. A child can enumerate host processes (PPid chain, argv
  parameters, comm strings) though not their environments or
  memory. Same-UID Linux baseline behaviour; sandbox-independent.
- /proc/<host_pid>/environ when `restrict_reads=False` — Landlock is
  read-everywhere by default, so without restrict_reads a child in
  Landlock-only mode can read host-pid /proc/<pid>/environ directly.
  `run_untrusted()` defaults `restrict_reads=True` which also triggers
  the PID-ns unshare.
- Detection-evasion via forged stderr — a compromised child can
  print fake `Permission denied: <writable-path>` lines to suppress
  `_check_blocked` evidence (observe.py matches on the pattern and
  skips the "blocked" alert if the captured path is within
  writable_paths). Enforcement-side: unaffected (Landlock already
  blocked the real attempt). Audit-side: attackers can hide their
  tracks. Same applies to proxy-event flood masking, though per-
  sandbox buffers (see Egress proxy above) eliminate the cross-
  sandbox flood variant.
- Fork bombs under `profile=none` — no user namespace to anchor
  RLIMIT_NPROC against, so the limit would kill host-UID work.
  `profile=none` is explicit opt-out.
- Kernel 0day. No in-process mitigation possible.
- Older Landlock ABI bypass: on ABI < 2 `rename` / `hardlink` across
  writable boundaries; on ABI < 3 `O_TRUNC` on files outside writable
  paths (though DAC may still block); on ABI < 4 `allowed_tcp_ports`
  does not engage — the egress proxy's hostname allowlist is still
  enforced at the CONNECT layer, but the child can connect to
  arbitrary TCP ports directly. One-shot warning per process names
  each missing-ABI gap.
- Seccomp bypass via arch-missing syscalls on exotic architectures
  (libseccomp returns negative for unknown names). One-shot warning
  lists any unresolved syscalls so operators can decide.
- `pass_fds` non-socket FD abuse — pipes pass freely; regular-file
  and directory FDs are audited against the same path policy the
  sandbox enforces (write-capable outside writable_paths refuses
  unconditionally; readable outside the read allowlist refuses
  unless the caller declares the specific fd via
  `pass_fds_declared`, which stamps
  `sandbox_info["pass_fds_waived"]`). Sockets are rejected except
  an own anonymous connected AF_UNIX SOCK_STREAM socketpair half
  (pipe-equivalent; see above). Callers passing `close_fds=False`
  are rejected with TypeError.
- Caller `env=` override bypasses `get_safe_env()` — the allowlist
  is never applied to it, and the DANGEROUS_ENV_VARS blocklist only
  under `strict_env=True` (default ON for `run_untrusted()`; see
  W36.B below). Explicit `env=` is a "you know what you're doing"
  signal. Logged at INFO so the override is auditable.
- Tools that hardcode `/home/<user>/...` paths (not via `$HOME`)
  bypass `fake_home` and hit the real path → EACCES under
  restrict_reads. Real fix needs mount-ns.
- Concurrent sandbox attribution — each sandbox() registered with
  the egress proxy receives every tunnel event that happens during
  its registration window, including events driven by OTHER
  concurrent sandboxes. `caller_label` is stamped per-sandbox so
  post-hoc filtering can separate them, but cross-sandbox mixing at
  event-generation time would need per-CONNECT source-port mapping
  that we don't do.
- Caller-side file reads from `output` — the sandbox hardens its
  OWN post-sandbox reads/writes (proxy-events.jsonl, fake_home).
  Consumer code that reads generated files from `output` (SARIF
  parsers, scan-result loaders) must use their own O_NOFOLLOW /
  validation if they want to defend against child-planted symlinks
  redirecting their reads. Not the sandbox module's job to audit.
- `SHELL` / `TERM` env vars are in the allowlist — low risk in
  practice (most tools hardcode `/bin/sh` rather than exec $SHELL,
  and TERM is a terminfo lookup key not a shell-evaluated string),
  but a tool that does `os.system($SHELL + ...)` would follow an
  attacker-set SHELL, and ncurses has historical CVEs around
  crafted TERM values. Accepted residual — stripping either would
  break legitimate coloured output and shell-invocation paths.

Profiles (the complete profiles.PROFILES table — downgrades for tools
that need a blocked capability, plus the two ratchets):
- `full` (default): net-ns + Landlock + seccomp + rlimits.
- `strict`: full + restrict_reads defaulted True (and fake_home when
  output= is set) — the fail-closed ratchet.
- `target_run`: full's layers with the network OPEN.
- `debug`: full, but seccomp permits ptrace (for GDB/LLDB).
- `rr`: Linux replay with mandatory private namespaces and scoped per-task counters.
- `frida`: network open + Landlock + the frida seccomp profile
  (AF_UNIX + memfd carve-outs for consented instrumentation).
- `network-only`: drops Landlock AND seccomp; keeps net-ns.
- `none`: rlimits only. Last resort.
Set via `--sandbox <profile>` on the CLI. CLI flag is AUTHORITATIVE
— it wins over caller-supplied `profile=` and `disabled=True`.

Startup banner shows which layers are available:
  sandbox ✓ (net+mount+landlock)  — full isolation
  sandbox ✓ (net+landlock)        — common on Ubuntu 24.04
  sandbox ✓ (landlock)            — container without user namespaces
  sandbox ✗                       — no isolation available

W36.B strict-mode controls (added W36.B, fully landed by W36.K.3):
Four opt-in mechanisms turn previously-fail-OPEN security paths into
fail-CLOSED contracts. All default-off — existing callers see no
behaviour change. Operators wanting a hardened posture opt in.

  - ``run_untrusted(strict_env=True)`` — default ON for this helper
    (the security-sensitive entry point). Strips
    ``RaptorConfig.DANGEROUS_ENV_VARS`` (LD_PRELOAD, AWS_*, GH_TOKEN,
    etc.) from caller-supplied ``env=`` dicts even when the caller
    didn't go through ``get_safe_env()``. The lower-level
    ``sandbox()`` accepts ``strict_env=`` too; default off there.
    Both Linux (``_spawn``) and macOS (``_macos_spawn``) backends
    apply the strip as defense-in-depth.

  - ``EgressProxy(audit_enforce=True)`` / env var
    ``RAPTOR_PROXY_AUDIT_ENFORCE`` set to ``"1"`` / ``"true"`` /
    ``"yes"`` / ``"on"`` (case-insensitive, whitespace-stripped) —
    switches gate 1 (hostname allowlist) in audit mode from
    log-and-allow to log-AND-deny. Default off preserves the
    documented audit-permissive semantics for operators still
    building their allowlist.

  - ``probe_envelope_compatibility(strict=True)`` (core/security) —
    raises ``RuntimeError`` instead of returning a failed
    ``ProbeResult`` when the LLM cannot honour the defense envelope.
    Covers BOTH failure paths uniformly: ``dispatch_fn`` raising,
    AND the post-evaluate ``compatible=False`` branch. Used by the
    orchestrator to refuse to silently downgrade defenses.

  - ``preflight(strict=True)`` (core/security) — raises
    ``RuntimeError`` when the injection-pattern corpus is empty at
    call time. Default fail-open (returns ``confidence_haircut=1.0``)
    is preserved by ``strict=False``; strict mode surfaces the
    misconfiguration the operator wouldn't otherwise notice.

The cost-gating circuit-breaker in
``core/llm/multi_model/dispatch.py`` (F090) shipped alongside these
under the same W36.B umbrella but is not operator-tunable — see that
module's docstring for the transient-vs-permanent disable semantics
and the "cost_gate: retrying budget_ratio()" recovery log signal.

Sandboxing by tool type:
- PoC execution, LLM-generated code: `run_untrusted()` — full sandbox
  with restrict_reads=True + fake_home=True by default.
- Claude sub-agents, CodeQL pack download: `sandbox()` with
  `use_egress_proxy=True, proxy_hosts=[...]` — full network isolation
  except hostname-allowlisted HTTPS through the local proxy.
- Scanners, compilers against attacker-derived code (gcc, semgrep,
  CodeQL): `run_untrusted()` or `sandbox(block_network=True)`. Some
  tools need HOME writable (semgrep's cache, maven's ~/.m2) — caller
  redirects HOME via env or fake_home pre-population.
- Binary-analysis tools on RAPTOR-chosen paths (readelf, nm, strings,
  objdump): `run_trusted()` — env-sanitised, rlimited, no namespace
  overhead.
- GDB / debugger: `sandbox(profile="debug")` + fake_home.

Two entrypoints for 90% of callers:
    from core.sandbox import run_trusted, run_untrusted

    # Trusted tool on a RAPTOR-chosen binary — no ns, no Landlock
    run_trusted(["readelf", "-h", binary_path],
                capture_output=True, text=True)

    # Untrusted code — full sandbox + restrict_reads + fake_home
    run_untrusted(["./poc", "arg"], target=work_dir, output=work_dir)

For bespoke isolation or multi-command blocks, use the context manager:
    from core.sandbox import sandbox

    with sandbox(use_egress_proxy=True,
                 proxy_hosts=["api.anthropic.com"],
                 target=repo, output=out,
                 caller_label="my-agent") as run:
        run(["claude", ...])

Module layout:
- state.py       — module-level mutable state (caches, flags, warn-once)
- profiles.py    — PROFILES constant + _SANDBOX_KWARGS
- probes.py      — check_net_available, check_mount_available,
                   safe-bin-dir resolver (hard-fail on missing util-linux)
- landlock.py    — preexec builder + check_landlock_available with
                   runtime functional self-test (tempfile.mkstemp).
                   Fail-closed (os._exit 126) on restrict_self failure.
- seccomp.py     — seccomp preexec builder, syscall+ioctl+socket-family
                   filter, explicit BADARCH=KILL_PROCESS
- preexec.py     — rlimit composition, user-config loading
- mount.py       — legacy shell-mount-script builder. Superseded by
                   mount_ns.py + _spawn.py and no longer called from
                   sandbox().run(); retained only because a handful of
                   tests cover its argv-injection defences (`--`
                   separator, shlex.quote). Delete when those assertions
                   are ported to mount_ns.
- mount_ns.py    — ctypes-based mount syscalls (make-rprivate, tmpfs
                   root, bind mounts, pivot_root). Runs inside the
                   forked child after newuidmap, BEFORE Landlock
                   install — Landlock on kernel 6.15+ blocks mount
                   topology changes, so ordering is load-bearing.
- _spawn.py      — run_sandboxed(): fork-based alternative to
                   subprocess.Popen(preexec_fn=...). Parent does
                   newuidmap on the child's PID (setuid-root helper,
                   bypasses the /proc/self/uid_map EPERM that direct
                   unprivileged writes hit). The ONLY namespace lane:
                   serves mount-ns AND mountless namespace shapes
                   (need_unshare routing in context.py). Hosts where
                   no namespace can engage fall back to the
                   subprocess+preexec Landlock-only path.
- observe.py     — result interpretation, blocked-stderr detection,
                   SIGSYS labelling for seccomp kills; ASAN bug_type
                   and attempted_path are sanitised via
                   core.security.log_sanitisation
- cli.py         — add_cli_args / apply_cli_args / set_cli_profile
- proxy.py       — EgressProxy (asyncio CONNECT tunnel, hostname
                   allowlist, upstream HTTPS_PROXY support). Per-
                   sandbox event registration (register_sandbox /
                   unregister_sandbox) replaces the old shared
                   ring buffer; each sandbox's buffer is isolated
                   from concurrent-sandbox flood pushout.
- context.py     — sandbox() context manager + run/run_trusted/
                   run_untrusted wrappers; wires proxy, fake_home,
                   restrict_reads, event attachment, stdin=DEVNULL,
                   start_new_session, shell=True reject, env=None
                   normalisation (caller-supplied env= passes through
                   verbatim, logged at INFO — see "What the sandbox
                   does NOT protect against").
- __init__.py    — this file (docstring + re-exports)

Related shared helpers (core.security):
- log_sanitisation.py  — escape_nonprintable() / has_nonprintable().
                         Used by cmd_display, ASAN bug_type, proxy
                         CONNECT-target rejection. Shared so other
                         RAPTOR components (SARIF parsers, report
                         generators) can reuse the same primitive.
- env_sanitisation.py  — strip_env_vars() / intersect_env_vars().
                         Used by get_safe_env() to apply the
                         DANGEROUS_ENV_VARS blocklist on top of the
                         allowlist.
"""

# Public re-exports — the surface other code imports from `core.sandbox`.
# Re-exports for private symbols some tests / callers depend on.
# Keeping them at the package level preserves backward compatibility while
# the real definitions live in focused submodules.
from . import state as _state
from ._attestation import (
    PIDNS_ATTEST_CLEAN,
    PIDNS_ATTEST_FOREIGN,
    PIDNS_ATTEST_UNATTESTED,
    pidns_attestation,
)
from ._capture import capture_truncated, is_synthetic
from .cli import (
    add_cli_args,
    apply_cli_args,
    keeps_exploits_contained,
    options_for_workers,
    disable_from_cli,
    set_cli_profile,
)
from .context import (
    run,
    run_trusted,
    run_untrusted,
    run_untrusted_networked,
    sandbox,
    spawn_backend_available,
)
from .errors import (
    SANDBOX_ENGAGE_EXIT_CODE,
    SandboxBusyError,
    SandboxDisableRefusedError,
    SandboxFloorError,
    SandboxLaunchCancelledError,
    SandboxSetupError,
)
from .exec_stage import executable_stage
from .landlock import _get_landlock_abi, check_landlock_available
from .mount import _build_mount_script
from .observe import _BLOCKED_PATTERNS, _check_blocked, _interpret_result, _path_within
from .observe_profile import (
    OBSERVE_FILENAME,
    ConnectTarget,
    ObserveProfile,
    parse_observe_log,
)
from .preexec import _DEFAULT_LIMITS, _load_user_limits, _make_preexec_fn, set_pdeathsig
from .probes import (
    check_child_unix_sockets_available,
    check_mount_available,
    check_net_available,
    check_pidns_supervision_available,
    check_sandbox_available,
    check_seatbelt_available,
    check_unshare_engages,
)
from .profiles import _SANDBOX_KWARGS, DEFAULT_PROFILE, PROFILES
from .python_paths import python_runtime_tool_paths
from .seccomp import check_seccomp_available
from .supervised import (
    SupervisedHandle,
    SupervisedTeardownError,
    spawn_supervised,
)
from .tiers import ContainmentTier

_cache_lock = _state._cache_lock


def __getattr__(name):
    """Forward reads of private state names to the `state` submodule.

    This preserves `import core.sandbox as mod; mod._cli_sandbox_profile`
    after the module split — the real definition lives in
    `core.sandbox.state`, but tests and old callers still work against
    the package namespace.

    Only forwards attributes that actually exist in `state`; everything
    else raises AttributeError per normal Python semantics.
    """
    if hasattr(_state, name):
        return getattr(_state, name)
    msg = f"module {__name__!r} has no attribute {name!r}"
    raise AttributeError(msg)


# Note: `__getattr__` above handles READS of state names through the
# package, but WRITES (`core.sandbox._cli_sandbox_profile = X`) do not
# flow through __getattr__ and would set a NEW attribute on the package
# instead of the state submodule. Tests that need to mutate sandbox
# state should write via `core.sandbox.state.<name> = X` — the conftest
# fixture already does this.

__all__ = [
    "DEFAULT_PROFILE",
    "OBSERVE_FILENAME",
    # Named profiles
    "PROFILES",
    "SANDBOX_ENGAGE_EXIT_CODE",
    "_BLOCKED_PATTERNS",
    "_DEFAULT_LIMITS",
    "_SANDBOX_KWARGS",
    "ConnectTarget",
    "ObserveProfile",
    # CLI-disable refusal (typed subtype; consent gate said no)
    "SandboxDisableRefusedError",
    # Containment-floor refusal (typed subtype with achievable/floor)
    "SandboxFloorError",
    # Engagement-failure signal (fail-loud, never silently degrade)
    "SandboxBusyError",
    "SandboxLaunchCancelledError",
    "SandboxSetupError",
    # Containment-tier lattice (the floor contract's vocabulary)
    "ContainmentTier",
    # Supervised process trees — teardown plumbing, NOT a sandbox
    # (no confinement; see core.sandbox.supervised)
    "SupervisedHandle",
    "SupervisedTeardownError",
    "_build_mount_script",
    "_cache_lock",
    "_check_blocked",
    # Private re-exports kept for backward compatibility — see the
    # block comment above; tests + a few internal callers reach into
    # these names directly so the public name stays stable.
    "_get_landlock_abi",
    "_interpret_result",
    "_load_user_limits",
    "_make_preexec_fn",
    "_path_within",
    # CLI surface
    "add_cli_args",
    "apply_cli_args",
    "keeps_exploits_contained",
    "options_for_workers",
    # Out-of-band capture-truncation facts (the in-band marker is
    # display-only; trusted decisions read this flag)
    "capture_truncated",
    "PIDNS_ATTEST_CLEAN",
    "PIDNS_ATTEST_FOREIGN",
    "PIDNS_ATTEST_UNATTESTED",
    "pidns_attestation",
    "check_child_unix_sockets_available",
    "check_landlock_available",
    "check_mount_available",
    "check_net_available",
    "check_pidns_supervision_available",
    # Availability probes (exposed for the startup banner)
    "check_sandbox_available",
    "check_seatbelt_available",
    "check_seccomp_available",
    "check_unshare_engages",
    "disable_from_cli",
    # Consented-exec staging for 0444 run-dir artifacts
    "executable_stage",
    # Out-of-band synthetic-result fact (EBADF teardown race mints a
    # fabricated rc=-9; crash/evidence consumers exclude on this)
    "is_synthetic",
    "parse_observe_log",
    "python_runtime_tool_paths",
    "run",
    "run_trusted",
    "run_untrusted",
    "run_untrusted_networked",
    # Context manager and convenience wrappers
    "sandbox",
    "set_cli_profile",
    "set_pdeathsig",
    "spawn_backend_available",
    "spawn_supervised",
]
