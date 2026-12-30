# Environment Variable Reference

[Documentation index](README.md)

**Related documentation:**
[Configuration](configuration.md) |
[LLM Providers](llm.md) |
[Model broker registry](model-brokers.md) |
[Sandbox](sandbox.md) |
[SAGE](sage.md) |
[Security](security.md)

Canonical registry of every environment variable RAPTOR reads or
writes. When a change introduces a new variable, add its row here in
the same change — subsystem docs carry the explanatory prose; this
file is the index. A daily CI check
(`.github/scripts/check_env_docs.py`) extracts the variable inventory
from the tree and fails on undocumented operator-facing variables and
on documented variables that no longer exist in code.

Conventions used below:

- **Precedence** is per-run flag > environment variable > config file
  \> built-in default, unless a row says otherwise. The known
  exceptions are called out explicitly (worker caps, model selection).
- **Fail direction** for toggles: *fail-closed* means the unset/invalid
  state is the restrictive one; *fail-open* means it is the permissive
  one.
- **Boolean toggles** parsed through the shared parser
  (`core.config.env_flag`) accept `1`/`true`/`yes`/`on` and
  `0`/`false`/`no`/`off` (case-insensitive, whitespace-trimmed);
  unset/empty means the row's default and any other spelling warns and
  uses the default. Rows below say "shared toggle spellings" for these.
  Toggles not yet on the parser state their accepted spellings per row.


**On this page:**

- [Settings in the programs that RAPTOR starts](#settings-in-the-programs-that-raptor-starts)
- [Core runtime](#core-runtime)
- [LLM model selection and transport](#llm-model-selection-and-transport)
- [LLM HTTP transport](#llm-http-transport)
- [Egress proxy](#egress-proxy)
- [Analysis pipeline](#analysis-pipeline)
- [Feature packages](#feature-packages)
- [SAGE](#sage)
- [Provider credentials (`LLM_API_KEY_VARS`)](#provider-credentials-llm_api_key_vars)
- [Transport routing family (`LLM_ROUTING_ENV_VARS`)](#transport-routing-family-llm_routing_env_vars)
- [External-standard variables](#external-standard-variables)
- [Test-suite and CI knobs](#test-suite-and-ci-knobs)
- [Internal plumbing — do not set](#internal-plumbing--do-not-set)
- [Policy tables](#policy-tables)

## Settings in the programs that RAPTOR starts

RAPTOR starts its own programs with a cleaned environment. Which settings
they get is decided in one place, `core/startup/operator_settings.py`. External
tools and scanned code get none of them. The CI check fails when a setting
documented here is missing there.

- Most settings are passed on as they are.
- A setting that adds protection always counts, whoever set it, for example
  `RAPTOR_LLM_EGRESS_STRICT`, `RAPTOR_NO_CLAUDE` or `RAPTOR_NAT64_PREFIXES`. An
  agent cannot use it to get less protection than you chose: RAPTOR then keeps
  your value, in the running program too, and says so. If its value is
  wrong, RAPTOR stops at the start and says what the setting accepts.
- Limits, such as `RAPTOR_FUZZ_SCRATCH_MAX_MB` or the ones of the breaker for
  failing model requests, work in the same way: an agent can make them
  stricter. A wrong value gives a warning and the default.
- A setting that lowers a protection, or that names a folder RAPTOR writes to,
  has to come from you. In your own terminal it does. In a Claude Code or Codex
  session it counts if it was already set when you started the session, because
  an agent can choose the variables of the commands it runs. On macOS, and
  inside Codex's own sandbox, RAPTOR cannot see that. There, run the command in
  your own terminal if you need such a setting.
- Paths to programs, addresses, and access data for a single service are not
  passed on, except the ones for [SAGE](#sage).

Settings that you gave and that do not reach the started programs are named in
one line on the screen, without their values.

## Core runtime

| Variable | Default | Purpose |
|----------|---------|---------|
| `RAPTOR_OUT_DIR` | `out/` under the repo | Override the output root; protected paths and missing parents are refused. [Details](#raptor_out_dir-details). |
| `RAPTOR_CONFIG` | `~/.config/raptor/models.json` | Choose the LLM model configuration file; analysis-settings files use `RAPTOR_EF_CONFIG`. [Details](#raptor_config-details). |
| `RAPTOR_ALLOW_WORLD_READABLE_MODELS_JSON` | unset | Consent to seed dispatcher credentials from a group/other-readable `models.json` that carries inline `api_key` entries. Without it the credential seeder fail-closes with an actionable error (the exact `chmod 600` command); set to exactly `1` (never truthy-parsed) to accept the exposure deliberately, e.g. in a single-user container — the load then proceeds with a loud acknowledged-override warning. A loose-mode file with no inline keys only warns; a `chmod 600` file needs nothing. |
| `RAPTOR_TARGET_KIND` | auto-detect | Target-classification override: `library`, `hybrid`, or `application` (consumed by `core.inventory.library_detection`; any other value falls through to auto-detection — fail-open to auto). Prefer `/project set target-kind` or the per-run flag; programmatic setting > env > auto. Allowlisted so child inventory rebuilds honour it. |
| `PYTHONPYCACHEPREFIX` | Python's default | Protected launches ignore inherited cache-prefix overrides and prepare trusted installation bytecode before making the installation read-only. Runtime imports reuse those caches. |
| `PYTHONDONTWRITEBYTECODE` | Python's default | Protected launches set this after preparing source-checked bytecode, preventing attempted writes during runtime imports. |
| `RAPTOR_INSTALL_PROTECTED` | unset | Launcher marker for an explicitly protected session. Routes default CodeQL databases and the startup banner into writable output. Setting it does not enable kernel protection; use `bin/raptor --protect-install`. |
| `CLAUDE_CONFIG_DIR` | Claude's default | Existing Claude configuration override, preserved in protected and ordinary launches. No dedicated directory is required for protection; RAPTOR does not copy or migrate account state. See [installation protection](installation-protection.md). |
| `RAPTOR_REGISTRY_HOME` | unset (`~/.raptor/projects` + `~/.local/share/raptor/sessions.d`) | Relocate project and session registries together; requires an absolute path. [Details](#raptor_registry_home-details). |
| `RAPTOR_SESSION_PID` | set by `bin/raptor` | Launcher-set session identity. Never set manually; stripped from target environments. [Details](#raptor_session_pid-details). |
| `RAPTOR_SESSION_TARGET` | unset | Launcher-resolved initial target for session-title display. Used only for projectless naming when no witnessed session run supplies a target; never project or execution authority. |
| `RAPTOR_SESSION_TOKEN` | set by `bin/raptor` | The launcher-minted random token paired with `RAPTOR_SESSION_PID` — makes the env credential unforgeable against env injection (an attacker able to write the 0700 registry already owns every project file, so the pair grants nothing new). Same strip rule: target code never sees it. |
| `RAPTOR_LOG_FILE_LEVEL` | `INFO` | Level of the per-process JSONL audit-log file handler (`core.logging`). Any `logging` level name, case-insensitive; unknown names fall back to `INFO` rather than erroring during bootstrap. `DEBUG` opts into the full firehose. |
| `RAPTOR_TMP_REAP_MAX_AGE_H` | `24` (hours) | Age floor for the best-effort sweep of orphaned RAPTOR temp artifacts (`core.run.tmp_reaper`) across its sweep roots: `$TMPDIR`, the real system `/tmp` root (under the launcher `$TMPDIR` is the per-session dir, so root-level strays from bare-shell runs were otherwise never reconsidered), and the lane-socket fallback base `/run/user/<uid>` (`.raptor-lane-*` dirs only). Covers known RAPTOR prefixes, a few anchored third-party tool names RAPTOR's own tool runs strand — e.g. `semmleTempDir*`, `scala-repl-pp*` — and the neutral de-branded scratch names (`.scr-*`, `.fp-*`) anchored to their exact random suffix; same-euid, live-process-safe). `0`/finite negative disables; invalid or non-finite values (including overflow when converted to seconds) fall back to 24 h (sweep still runs); values below 0.5 h clamp to 30 min with a warning (a shorter floor could reap a live sandbox's scratch between its keepalive refreshes). |
| `_RAPTOR_SERVICE_TMP_BASE` | captured by the launcher | Original operator-selected temporary base for service IPC. macOS uses compact socket directories there when nested session paths exceed Unix-socket limits. Internal bookkeeping; stripped from target environments. Choose the base with RAPTOR_WORK_DIR or TMPDIR before launch. |
| `_RAPTOR_JOERN_TMP_BASE` | captured by the launcher | Preserves the original scratch base for service-owned Joern files before session TMPDIR is created. Internal bookkeeping, stripped from target environments; set RAPTOR_WORK_DIR or TMPDIR before launching RAPTOR to choose the base. |
| `RAPTOR_WORK_DIR` | unset | Base for RAPTOR work directories; takes precedence over operator `TMPDIR`. The launcher creates a private `raptor-<uid>/session-<pid>-<rand>/tmp/` subdirectory beneath the chosen base. With neither variable set, Linux uses `/tmp`; macOS uses the OS-provided per-user private temporary directory and never substitutes public `/tmp`. An unusable explicit base fails startup. Parallel launches receive separate directories. Child helpers retain the launcher's recorded scratch location even when their environment is sanitized. Managed session directories are retained because background children can outlive the launcher; remove them only after their users have exited. Direct helper invocations capture and validate their initial `TMPDIR` once and preserve that directory for sanitized children; they do not require launcher metadata. Later environment changes cannot redirect it. Without an explicit value they use the platform default above. `core.run.workdir.exec_workdir()` retains its existing standalone work-directory behavior. |
| `RAPTOR_TMP_INODE_SOFT_PCT` | `90` (percent) | Warn about temporary-filesystem inode pressure; advisory only. [Details](#raptor_tmp_inode_soft_pct-details). |
| `RAPTOR_RUN_REAP_MAX_AGE_D` | `30` (days) | Age floor for reaping run directories whose status is `failed`/`cancelled` only — completed runs are never age-reaped. `0`/finite negative disables; invalid or non-finite values (including overflow when converted to seconds) fall back to 30 d. |
| `RAPTOR_LOG_REAP_MAX_AGE_D` | unset = disabled | **Opt-in** sweep of old JSONL audit logs. Unlike the two sweeps above, this one defaults OFF and an invalid or non-finite value leaves it off — deleting audit data is an operator decision. |
| `RAPTOR_REACH_VERDICT_LOG` | `$RAPTOR_DIR/out/reach_verdict_log.json` | Path override for the privacy-bounded reachability-verdict telemetry sidecar (`core.analysis.reach_verdict_log`; only language/verdict counts). |
| `RAPTOR_REACH_VERDICT_LOG_DISABLED` | unset | Any non-empty value disables reach-verdict telemetry recording (checked per call). The test suite sets it globally in `conftest.py`. Telemetry failures never affect analysis. |
| `RAPTOR_BINARY_CACHE_DIR` | `<repo>/.cache/binary` | Location of the build-ID binary cache (`core.audit.build_id_cache`). Explicit `cache_dir` argument > env > default. Set to share the cache across hosts/tools. |
| `RAPTOR_HITL_TTY_MAX_AGE_S` | `86400` (24 h) | Recency threshold for the human-attended probe (`core.security.rule_of_two`): the controlling TTY must show read activity (atime) within this many seconds for the session to count as human-attended. `<= 0` disables the recency check (pure TTY-presence, the pre-fix behaviour); non-numeric falls back to the default with a warning. |
| `RAPTOR_SELFTEST_MODEL` | unset | Default for `raptor-self-test --model` (budget-capped LLM cases). Flag > env > RAPTOR's own model resolution. |
| `RAPTOR_ENV_FLOOR_MIB` | unset (built-in floors) | Override audit byte-pressure floors in MiB; `0` disables byte floors only. [Details](#raptor_env_floor_mib-details). |
| `RAPTOR_CHECKLIST_BUILD_TIMEOUT_S` | unset (work-scaled) | Override checklist-build timeouts: positive seconds, at most seven days. [Details](#raptor_checklist_build_timeout_s-details). |
| `RAPTOR_REDB_MAX_BYTES` | `536870912` (512 MiB) | Bound RE artifact reads and writes; invalid values retain the default, never unlimited. [Details](#raptor_redb_max_bytes-details). |
| `RAPTOR_REGISTRY_ALLOW` | unset | Comma-separated registry authorities (URL-ish forms accepted; Docker Hub aliases collapse to `docker.io`) added to the manifest-probe allowlist in `core.container.registry`. By default `docker manifest inspect` probes only the candidate cascade's six public registries; refs carrying any other authority (including agent-influenced `product` strings that smuggle one) classify `denied` without network contact. Explicit ports are part of the authority: `localhost:5000` allowlists exactly that endpoint, and a port-bearing ref (`quay.io:8080/...`) never inherits the bare host's allowlisting. The `CVE_ENV_DENY_REGISTRY` denylist still applies on the cve-env cascade. |
| `RAPTOR_NONINTERACTIVE` | unset | Explicit non-interactive override for the AskUserQuestion interactivity gate (`core.ux.interactivity`, consulted via `libexec/raptor-may-ask`). Any truthy value forces the `non-interactive` verdict, so sessions apply the documented default behaviour instead of presenting structured operator prompts. Stamped `=1` into every `claude` CLI child RAPTOR spawns (`core.llm.cc_adapter.cc_subprocess_env`) — dispatched sub-agents are unattended by definition. Falsy spellings (`0`, `false`, `no`, `off`) are ignored; without the override the gate falls through to `rule_of_two.is_ci()`, the std-fd TTY predicate, and the rule-of-two human-attendance probe, failing closed. |
| `RAPTOR_CI` | auto-detected | CI-posture marker for the rule-of-two interactivity gate (`core.security.rule_of_two`). Normally parent-stamped: `get_safe_env()` writes `RAPTOR_CI=1` into every sanitised child env whenever the parent judged itself in CI, so the gate keeps working in children whose scrubbed env lost the vendor markers (`CI`, `GITHUB_ACTIONS`, ...). It is also the first — authoritative — entry in the recognised-marker list, so an operator may set `RAPTOR_CI=1` to force CI posture on any host. The whole marker set is unioned into `SAFE_ENV_ALLOWLIST`, so the verdict survives further spawns. |
| `RAPTOR_NO_LAUNCHER_HARDENING` | unset | Any non-empty value skips the `bin/raptor` exec-boundary hardening block entirely: the soft core-dump cap, the umask floor (current \| `022`), the PATH scrub (empty / relative / world-writable entries), the world-writable-ancestor warning on the resolved `claude`, and the legacy stale-sibling sweep. Private per-launch scratch and its metadata are still created for functional subprocess use. Single opt-out for environments that legitimately violate one of the checks. Fail-closed: unset means hardening runs. |
| `RAPTOR_ALLOW_UNSAFE_PATH` | unset | Any non-empty value makes the launcher PATH scrub KEEP entries it would otherwise drop (empty, relative, world-writable dirs), each with a stderr warning naming the entry and reason. Escape hatch for hosts where a required tool lives under a loose directory. Does not keep entries inside the project RAPTOR is started in or scans, nor relative ones in RAPTOR's own programs (see [security.md](security.md)). Only consulted while the hardening block runs (no effect under `RAPTOR_NO_LAUNCHER_HARDENING`). |

### `RAPTOR_OUT_DIR` details

Output-directory root override. Validated fail-closed by `RaptorConfig.get_out_dir()`:
refuses paths under `/etc /usr /bin /sbin /boot /dev /proc /sys` (checked on both the
literal and symlink-resolved path, component-boundary matched) and refuses paths whose
parent does not exist (typo guard). Propagates to children via the safe-env allowlist so
`raptor-run-lifecycle` resolves the same directory.

### `RAPTOR_CONFIG` details

Path to the models config consumed by `core.llm` (`{"models": [...]}` or a bare list;
`//` comments allowed). This variable belongs to `core.llm` alone:
`packages/exploit_feasibility` historically read the same name for its
*analysis-settings* JSON but cut over to `RAPTOR_EF_CONFIG`. RAPTOR's own LLM workers
receive the path; sandboxed tools and targets do not.

Both readers keep schema guards for stale environments: `core.llm` logs an error (once
per path) and loads zero models when the file is AnalysisConfig-shaped;
`exploit_feasibility`'s `from_file` raises `ValueError` when the file is
models-config-shaped. Both messages name the right variable.

### `RAPTOR_REGISTRY_HOME` details

Operator-registry relocation override, resolved at call time through one seam
(`core.project.registry_home`) by every consumer: the projects registry becomes
`<dir>/projects`, the `.active` bookmark `<dir>/projects/.active`, and the sessions
registry `<dir>/sessions.d` — all three move together, so the shared-location contract
(session binding, bookmark, ledger locking) cannot split.

Must be an absolute path (no `~` expansion — the bash consumers `bin/raptor` and the
coverage read hook apply the same rule); a relative value is refused loudly.

Unset means the historical default locations, byte-identical, so existing operator state
keeps working. Propagates to children via the safe-env allowlist; stripped from
target-bound envs (`TARGET_ENV_STRIP_SET`).

### `RAPTOR_SESSION_PID` details

The launcher session's PID — one half of the session identity credential that lets deep
children (skill dispatches, nested `claude -p` subagents, PID-namespace-blind helpers)
resolve this session's project binding in `~/.local/share/raptor/sessions.d/`.

Validated on every read: digits, the paired token must match the 0700 registry entry
(constant-time compare), and the entry's identity stamp (starttime + boot_id + pidns)
must match the live process — a recycled or guessed PID resolves nothing.

Never set it by hand; stripped from every target-bound sandbox env
(`TARGET_ENV_STRIP_SET`).

### `RAPTOR_TMP_INODE_SOFT_PCT` details

Soft ceiling for the inode-usage advisory taken at every system-tmp scratch-lane
creation (`core.run.scratch`): one `statvfs` of the lane's filesystem, and a loud
rate-limited warning once inode usage crosses the ceiling — tmpfs `/tmp` exhausts inodes
long before bytes, and byte-based warnings stay silent.

Advisory only, NEVER a refusal (the pressure is usually another process's litter;
failing this run would punish the wrong one).

`0`/negative disables; non-numeric keeps the default; filesystems without inode
accounting are skipped.

### `RAPTOR_ENV_FLOOR_MIB` details

Byte-floor override for the audit environment guard (`core.audit.environment`): the
value in MiB becomes the preflight refuse floor and the watchdog pause floor; the
preflight warn floor scales at 8× and the watchdog resume floor at 2× (default ratios
preserved).

`0` disables the byte floors entirely; inode floors are unaffected. Sanctioned way to
run on a deliberately tight filesystem (container tmpfs, fault-injection rig) that the
default 64 MiB refuse floor would reject at start or pause permanently.

Non-numeric or negative values are ignored with a warning (a typo must never silently
disable the guard).

The systemic-fault circuit breaker has its own per-run flag, `raptor-audit run
--no-environment-breaker`.

### `RAPTOR_CHECKLIST_BUILD_TIMEOUT_S` details

Wall-clock bound override (seconds, positive integer, at most 604800 = 7 days) for every
`raptor-build-checklist` child spawned with a timeout: `raptor-audit run` /
`raptor-audit gaps` when a run has no inventory yet, and the orchestration pre-pass
builder (`core.orchestration.skill_dispatch.build_checklist`).

Unset, the bound scales with the work sized by cheap stats — target file size or bounded
source-tree walk, a Ghidra project's `.rep` payload, and any cached `re-database.json` —
at 30 s/MiB between a 300 s floor (the historical flat bound, kept for small targets)
and a 3600 s ceiling (the Ghidra `--decompile-all` import bound).

A set value in range is taken verbatim, never clamped; values above the 7-day cap are
refused (an oversized integer would overflow the subprocess timeout instead of bounding
anything).

Malformed or oversized values refuse loudly on the audit surfaces (the run path records
lifecycle `failed`, never a wedged run); the orchestration pre-pass logs a warning and
keeps the work-scaled bound.

The timeout message names the untimed workaround: run `libexec/raptor-build-checklist
<target> <out_dir>` yourself, then relaunch — the run inherits the built checklist.

### `RAPTOR_REDB_MAX_BYTES` details

Read/write ceiling (bytes) for `re-database.json` and its sibling RE artifacts
(`core.json.utils.RE_DATABASE_MAX_BYTES` — one constant shared by every reader and the
write-side guards, resolved once at import).

Allowlisted in `SAFE_ENV_ALLOWLIST`, so scrub-spawned children resolve the same
effective ceiling as the parent that wrote the artifact.

512 MiB ≈ 100k functions at observed decompilation density; whole-document JSON loading
amplifies 4-8× in memory, so raise this only on large-memory hosts that accept the parse
peak — targets beyond it need a storage-format change, not a bigger ceiling.

Positive integer; garbage, zero, or negative values warn and fall back to the default
(never unlimited).

### `RAPTOR_ALLOW_UNSANDBOXED_TOOLS`

An explicit waiver for missing sandbox support. Honoured by the
Joern and hypothesis-validation tool runners and standalone PoC
compilation in `raptor-validation-helper` when the sandbox import fails.

When `core.sandbox` cannot be imported, tool runners **fail closed**:
they raise `SandboxUnavailableError` naming the remedy, and the tool
does not run. Setting `RAPTOR_ALLOW_UNSANDBOXED_TOOLS=1` (exactly the
string `1`; anything else stays closed) waives that: the runner falls
back to a bare `subprocess.run` with **no isolation**, emits a loud
warning, and records an `unsandboxed_tool_fallback` security event in
the audit trail. Intended only for dev hosts where the sandbox's
platform prerequisites are genuinely absent *and* the input is
trusted. Never set it when scanning untrusted repositories.

### `RAPTOR_ALLOW_DEGRADED_UNTRUSTED`

The other isolation waiver, scoped to the untrusted entry points.
Policy point: `core.sandbox.context._require_userns_or_optin`,
checked by `run_untrusted()` and `run_untrusted_networked()` on
Linux (macOS is exempt — the seatbelt tier provides the contract
there).

The untrusted-execution contract's credential-exfil defence is the
PID/user namespace: without it the child runs as the caller's uid in
the **host** namespaces, where `/proc/<pid>/environ` of same-UID
processes is readable. On hosts that cannot create unprivileged user
namespaces the entry points **fail closed** with a
`SandboxSetupError` naming the host fix. Setting
`RAPTOR_ALLOW_DEGRADED_UNTRUSTED=1` (`1`/`true`/`yes`/`on`,
case-insensitive) is the explicit operator acceptance of
Landlock/seccomp-only containment on that host; every waived run
emits a loud warning that same-UID `/proc` credential reads are not
blocked in this mode. The waived posture also leaves the HOST
process table readable, including the command lines of any running
RAPTOR orchestrator — a framework-attribution channel no
anti-fingerprint masking can close while the host `/proc` is
visible.

The same override also waives the **fresh-procfs requirement** on
namespace-capable hosts: untrusted runs mount a pid-namespace-local
`/proc` inside the sandbox (hiding the host process table and the
spawn chain's own environ images). The requirement binds everywhere
the contract would otherwise silently degrade: a failed fresh-proc
mount aborts instead of warning, a mount-ns setup failure refuses the
mountless retry, hosts whose namespace backend cannot
engage at all (`newuidmap` missing) refuse untrusted runs up front,
and so do pre-flight demotions (a tool outside the bind tree, a cached
bind-tree failure, `skip_mount_ns=`, and `pass_fds=`), each with a
`SandboxSetupError` naming this override. Witness bytes passed via
`input=` do NOT degrade the lane: they convert to a private unlinked
stdin spool and ride the fork backend. `--sandbox none` remains
authoritative: an explicitly disabled sandbox is the operator's
global escape hatch, not a silent degrade. When the override waives
a refusal that lands the run on a host-procfs-visible lane — the
no-backend refusal, or a per-call `pass_fds=` demotion — every
affected untrusted run logs a WARNING. With the override set, those
runs proceed with the old warn-only degrade. Bounds and extensions
of the waiver: on a kernel with no Landlock at all, the waiver
admits the spawn backend's **ns-only mode** — full namespaces, a
FRESH pid-ns procfs (fail-closed), seccomp, rlimits, but NO
filesystem-write/TCP/read policy enforcement — for the shapes the
namespace backend can serve (a once-per-process notice at
construction plus a per-call warning name what is unenforced); a
demoted call that declared a filesystem/TCP policy and cannot reach
a namespace lane still refuses (the plain lane delivers nothing the
waived floor accepts there). The override DOES extend to the
`block_network` refusal on hosts missing both the namespace backend
and Landlock ABI v4+ — accepting it there means accepting
UNRESTRICTED network for those runs, and the warning says so (the
narrower per-run escapes are a profile without the network block,
e.g. `--sandbox target_run`, or `degraded_net_deny=False`).

Its meaning is frozen as a containment-floor mapping: **"untrusted
floor := `landlock`"** (see the containment-floor section of
[sandbox.md](sandbox.md)). The waiver accepts namespace loss and
host-procfs visibility for untrusted work but never lowers it to a
bare run on Linux, never affects trusted, strict, rootfs, or persona
behaviour, and never grows new semantics — the explicit consent
surfaces carry everything newer. It is the LOWEST rung of the
consent chain: the per-run `--sandbox-floor <tier>` flag and the
project `sandbox-floor` setting both override it, **in both
directions** (`--sandbox-floor mount-ns` re-pins the full contract
on a host where CI exported the waiver — including the waiver's
seccomp-absence acceptance, which is withdrawn whenever an explicit
surface pins a floor, every tier's contract including the filter; a
banner names both surfaces whenever they disagree). The
degraded-**network** acceptance is the one axis that stays purely
env-var-governed — a tier floor never consents the network posture.
Floor refusals are the typed
`SandboxFloorError` (carrying the required floor and the achievable
tier); the per-run posture records `containment_tier`,
`containment_floor`, and `floor_source` (`env` when this waiver is
the in-force consent) so a waived run is always identifiable after
the fact.

Distinct from `RAPTOR_ALLOW_UNSANDBOXED_TOOLS`, which waives a
*missing sandbox module* at the tool-runner import seam — this one
waives a missing *namespace tier* inside an otherwise-working
sandbox. Neither implies the other.

### `RAPTOR_NO_SANDBOX_NONCE`

The non-interactive consent carrier for the CLI sandbox disable
(`--no-sandbox` / `--sandbox none` — the flags refuse without a
consent; see [sandbox.md](sandbox.md#disabling-the-sandbox)). Not a
boolean: the value is a nonce minted by
`core/sandbox/scripts/mint-no-sandbox-nonce`, valid only while a
fresh (600 s), mode-0600, uid-owned consent file backs it — setting
the variable to anything else grants nothing. Deliberately absent
from the safe-env allowlist and stripped from every target-bound
environment: RAPTOR's own pipeline parents forward it explicitly to
the specific workers that re-run the disable gate, and nothing else
inherits it.

### `RAPTOR_MATRIX_RESULTS` and `RAPTOR_MATRIX_APT_MIRROR`

Knobs for the sandbox feature-matrix harness
(`core/sandbox/scripts/feature-matrix/run-matrix.sh`, weekly CI wrapper
`.github/workflows/sandbox-matrix.yml`). `RAPTOR_MATRIX_RESULTS` sets
the base directory for run results (default:
`${RUNNER_TEMP:-/tmp}/raptor-sandbox-matrix` — deliberately outside
the repository; results are never committed).
`RAPTOR_MATRIX_APT_MIRROR`, when set, replaces the apt sources inside
the lane image builds — for build environments where the default
Ubuntu archives are unreachable. Both are read from the calling
environment only; nothing in the harness hardcodes hosts.

### Housekeeping asymmetry

The three reaper knobs deliberately disagree on invalid input: the
tmp and run sweeps fall back to their defaults (sweeping is safe),
while the log sweep disables itself (audit data biases toward not
deleting).


## LLM model selection and transport

These knobs are covered in full in [LLM Providers](llm.md)
— Claude Code transport, Bedrock opt-in/authentication/region, and
cost management. `models.json` entries beat every env knob for model
selection.

### Session-transport fallback

| Variable | Default | Purpose |
|----------|---------|---------|
| `RAPTOR_NO_SESSION_FALLBACK` | unset | Set to `1` (canonical boolean spellings, case-insensitive; any other value stops RAPTOR at the start) to disable the session-transport fallback (`core.llm.session_fallback`). When a standalone CLI's model chain is entirely dispatcher-only (Bedrock) and no `RAPTOR_LLM_SOCKET` route could be self-served, adopted seams (the `/validate` witness and rank stages) normally swap to the claudecode session transport after one notice line naming this variable — prompts then go to the `claude` CLI's backend instead of the configured provider route. With the knob set, the configured chain is kept as-is and every LLM call surfaces the provider's dispatcher-required refusal (the pre-fallback behaviour). The Bedrock provider guard is unaffected either way. |

### Claude Code transport (`RAPTOR_CC_*`)

| Variable | Default | Purpose |
|----------|---------|---------|
| `RAPTOR_CC_MODEL` | unset | Pin the model for the claudecode transport (passed verbatim to `claude -p --model`). Unset: cached probe identity, then the session default. |
| `RAPTOR_CC_PIN_MODEL` | `1` | Exactly `0` disables probe-based model pinning (children then inherit the CLI session default). Other spellings still pin. |
| `RAPTOR_CC_FALLBACK_MODEL` | unset | Emitted as `claude -p --fallback-model` — CLI-native retry when the primary model is overloaded. |
| `RAPTOR_CC_EFFORT` | unset | Emitted as `claude -p --effort`; valid `low\|medium\|high\|xhigh\|max`. Invalid values warn and are ignored (CLI default applies). |
| `RAPTOR_CC_BUDGET_USD` | `5.00` | Per-**call** abort ceiling (`--max-budget-usd`) for the claudecode provider — not the run budget (that is `--max-cost`). Non-numeric warns and uses the default. |
| `RAPTOR_CC_MAX_WORKERS` | `4` | Claudecode subprocess concurrency cap, clamped 1–32. **Precedence inversion:** `tuning.json max_llm_workers` beats this env var. |
| `RAPTOR_CC_PROBE_CACHE` | `~/.raptor/cache/cc-probe.json` | cc-probe cache path override. Read **once at import** — set before launch; changes after `core.llm` imports are ignored. |
| `RAPTOR_CC_PROBE_WARM` | `1` | Exactly `0` skips the run-start probe warm (one tiny `claude -p` call). Auto-skipped under pytest and on non-claudecode providers. |
| `RAPTOR_CC_CALIBRATE_NETWORK_PROBE` | off | Exactly `1` opts the sandbox-calibration probe into a real (token-billing) network call so calibrated `proxy_hosts` populate; requires an auth signal (`ANTHROPIC_API_KEY` or a `CLAUDE_CODE_USE_*` flag), else silently falls back to `claude --version`. |
| `RAPTOR_CC_TRANSPORT_DISABLED` | unset | Anything but `0`/empty refuses every **billed** `claude` spawn (dispatch and the live pre-flight probe) at the exec chokepoint with a named `RuntimeError` — no CLI process, no spend. Detection, model selection and mock-driven transport code are unaffected. The pytest root conftest sets it for every test session unless `RAPTOR_TEST_LIVE_LLM=1`: live-LLM invocation from tests is explicit opt-in, never a side effect of running a tier. |
| `RAPTOR_NO_CLAUDE` | unset | Set (non-empty) to force the login-free local path: `bin/raptor` skips Claude entirely and routes the local-capable analysis commands (agentic/scan/codeql/analyze/fuzz/web/sca/binary/openant) to `python3 raptor.py`, and the claude-bound skill passes (`/understand`, `/validate`) skip cleanly rather than prompting for login. For a local-only box where `claude` may be installed but unauthenticated. A non-routable subcommand under the flag prints guidance instead of launching. RAPTOR then works as if `claude` were not installed: no command starts it, also not when the configured model fails. |
| `RAPTOR_CC_STREAM_STDOUT_CAP` | `67108864` (64 MiB) | Retention ceiling (bytes) for a streamed `claude` child's stdout: the drain loop keeps reading past the cap (no pipe deadlock) but retains only the head plus a rolling tail, so a hostile or looping endpoint cannot balloon parent memory; the authoritative stream-json `result` event arrives last and rides the retained tail. Positive integer; zero/negative/non-numeric falls back silently. |
| `RAPTOR_CC_STREAM_STDERR_CAP` | `8388608` (8 MiB) | Same head-plus-tail retention ceiling for the streamed child's stderr. |
| `RAPTOR_CC_CREDENTIAL_MODE` | `env` | Credential posture for CC skill-pass children (`/understand` prepass, `/validate` postpass). `env` = current behaviour (backend credential overlay + AWS minting). `proxy` = child env carries ZERO provider credentials; the child authenticates to the local LLM dispatcher with a scoped minted token, sent by the CLI as `ANTHROPIC_AUTH_TOKEN` against the gateway route the CLI's backend mode reads — `ANTHROPIC_BASE_URL` on API installs; `ANTHROPIC_BEDROCK_MANTLE_BASE_URL`/`ANTHROPIC_BEDROCK_BASE_URL` with `CLAUDE_CODE_SKIP_MANTLE_AUTH`/`CLAUDE_CODE_SKIP_BEDROCK_AUTH` on Bedrock installs. The mint's model allowlist comes from the install's pins (`ANTHROPIC_MODEL`, `ANTHROPIC_SMALL_FAST_MODEL`, `ANTHROPIC_DEFAULT_HAIKU_MODEL`/`ANTHROPIC_DEFAULT_SONNET_MODEL`/`ANTHROPIC_DEFAULT_OPUS_MODEL`, `RAPTOR_CC_MODEL`, `RAPTOR_CC_FALLBACK_MODEL`) (budget = the pass budget, TTL sized to the pass timeout, model allowlist from the install's model pins) and the dispatcher fronts the provider. Requires the dispatcher route + the netns sandbox tier; setup failure fails the pass loudly (never a silent fallback to env credentials). Invalid values warn and use `env`. |

### Bedrock (`RAPTOR_BEDROCK_*`)

Setting `RAPTOR_BEDROCK_MODEL`, `RAPTOR_BEDROCK_PROFILE`, or
`AWS_BEARER_TOKEN_BEDROCK` is the explicit Bedrock opt-in — ambient
AWS credentials alone never select Bedrock.

| Variable | Default | Purpose |
|----------|---------|---------|
| `RAPTOR_BEDROCK_MODEL` | unset | Bedrock opt-in + model pin (SigV4 path). models.json entries override; mantle surface normalises ids, runtime ids pass verbatim. |
| `RAPTOR_BEDROCK_PROFILE` | unset | AWS named profile for SigV4 signing; also an opt-in signal. Per-model `aws_profile` > this > ambient `AWS_PROFILE`. |
| `RAPTOR_BEDROCK_REGION` | unset | Region pin. Per-model entry > this > ambient `AWS_REGION`/`AWS_DEFAULT_REGION`; never a silent default. |
| `RAPTOR_BEDROCK_API` | `mantle` | HTTP surface: `mantle` (SSE streaming) or `runtime` (legacy InvokeModel). Case-insensitive; unrecognised values quietly fall back to `mantle`. Per-model `bedrock_api` always wins. |
| `RAPTOR_BEDROCK_MAX_WORKERS` | `8` (`16` under `llm_account_posture=solo`) | Bedrock concurrency cap, clamped 1–32; quota is per-account-per-region. Beats the tuning posture in both directions; same inversion as CC: `tuning.json max_llm_workers` wins. |
| `RAPTOR_LOCAL_MAX_WORKERS` | `2` | Concurrency cap when the primary is a single local inference server (Ollama, or any provider whose `api_base` is a loopback host — vLLM / LM Studio / llama.cpp), clamped 1–32. One server shares a single GPU/weight/KV-cache pool, so N parallel requests queue/thrash/OOM; a local server emits no 429s, so the throttle can't back off — the cap is set a priori. Unlike CC/Bedrock, this cap also clamps `tuning.json max_llm_workers` — a stale global override must not flood a single GPU (cloud providers have 429 backpressure; a local server OOMs). |
| `RAPTOR_BEDROCK_PREFLIGHT_CACHE` | `~/.raptor/cache/bedrock-preflight.json` | Entitlement-preflight cache path (successes cached 24 h, failures never; the preflight is advisory and never blocks startup). Read at import — set before launch. |

### LLM response cache and scorecard

| Variable | Default | Purpose |
|----------|---------|---------|
| `RAPTOR_LLM_CACHE` | on | LLM response cache kill-switch: `off`/`none`/`0`/`false`/`no` disables the cache entirely (no reads, no writes). Use when re-measuring model behaviour — cached completions replay verbatim. Also for the resume of an audit whose report says that a stored model answer could not be used. The corpus runner's `--no-llm-cache` sets this for the whole run. |
| `RAPTOR_LLM_CACHE_TTL_S` | `86400` (24 h) | TTL of the on-disk LLM response cache (guards against same-name model drift). `none`/`off`/`0`/finite non-positive disables expiry entirely; invalid or non-finite values fall back to 24 h. |
| `RAPTOR_SCORECARD_PATH` | `out/llm_scorecard.json` | Per-model reliability scorecard location (feeds `/scorecard` and cross-model merge weights). Set by tests/sandboxed runs for isolation. |
| `RAPTOR_SCORECARD_TEST_FLUSH` | unset | Test-harness escape hatch. Under pytest the process-exit scorecard flush is suppressed (per-test isolation is torn down before atexit; flushing would corrupt real reliability data with mock usage). Any non-empty value opts the atexit flush back in — for tests exercising that path against an isolated `RAPTOR_SCORECARD_PATH`. No effect outside pytest. |
| `RAPTOR_LLM_TRANSCRIPT` | unset | LLM transcript seam (`core/llm/transcript.py`): `record:<path>` appends every client-level request/response pair (secret-redacted at write) to a JSONL trail during a live run; `replay:<path>` serves the recorded responses back through the same client surface — no provider, no network, no cost — for hermetic detection-quality evals. A directory path gets `llm-transcript.jsonl` appended. Garbled values raise instead of being ignored (dropping `replay:` silently would dispatch live). See [LLM guide](llm.md#transcript-record--replay). |

### Degraded-mode breaker (`RAPTOR_LLM_BREAKER*`)

Run-level breaker on sustained aggregate LLM degradation (provider
brown-out, systematic truncation loop) — see the Cost Management
section of [LLM Configuration](llm.md). Numeric overrides that are
non-numeric or out of bounds warn and keep the default.

| Variable | Default | Purpose |
|----------|---------|---------|
| `RAPTOR_LLM_BREAKER` | on | Kill switch: `0`/`false`/`no`/`off` disables the breaker for the run — for soaks where degraded-but-crawling beats stopping, with the budget cap as the only backstop. |
| `RAPTOR_LLM_BREAKER_THRESHOLD` | `0.5` | Failure fraction (counted transport-class failures / all provider outcomes in the window) at which the breaker trips. Bounds `0.05`–`1.0`. |
| `RAPTOR_LLM_BREAKER_WINDOW_S` | `600` | Sliding-window length (seconds) the fraction is computed over. Bounds `30`–`86400`. |
| `RAPTOR_LLM_BREAKER_MIN_SAMPLES` | `20` | Minimum outcomes in the window before the fraction is evaluated — the low-volume floor. Bounds `1`–`100000`. |
| `RAPTOR_LLM_BREAKER_SUSTAIN_S` | `300` | Minimum span between the window's oldest outcome and the tripping one — separates a real brown-out from burst blips the retry ladder rides out. Clamped to 90% of the window. Bounds `0`–`86400`. |
| `RAPTOR_LLM_BREAKER_TEST` | unset | Test-harness escape hatch. Under pytest the process-wide breaker is inert (the suite deliberately drives failure streams that would trip it across tests). Any non-empty value opts it back in — for tests exercising the breaker end-to-end against their own installed instance. No effect outside pytest. |

### Credential-isolation dispatcher knobs

Numeric knobs on the dispatcher server
(`core/llm/dispatcher/server.py`), plus the worker-side boolean
toggles (`RAPTOR_LLM_TOKEN_RENEW`, `RAPTOR_LLM_RETRY_CONSUMED`).
The numeric knobs resolve env > default —
only the token pair (`RAPTOR_LLM_DISPATCHER_TOKEN_TTL_S` /
`_TOKEN_BUDGET`) additionally accepts a caller argument, which wins
over both. Non-numeric, non-finite (nan/inf), or below-minimum values
fall back to the default with a debug log — a typo never breaks
dispatcher startup. The minimum is 1 unless a row says otherwise.

| Variable | Default | Purpose |
|----------|---------|---------|
| `RAPTOR_LLM_DISPATCHER_UPSTREAM_TIMEOUT_S` | `600` | Read/write/pool timeout in seconds on the dispatcher→provider forwarding leg, re-read per request. The connect timeout stays fixed at 10 s: a provider that cannot finish the TCP/TLS handshake in 10 s is down, and a long connect timeout only delays failover. |
| `RAPTOR_LLM_DISPATCHER_STALE_RETRY_CEILING_S` | `2.0` | Retry-eligibility ceiling for the forwarding leg's transparent fresh-connection re-send: an upstream connection that dies pre-response is retried only when the attempt died within this many seconds of the send — bounding both the double-send residual (a slow pre-response death plausibly followed billable upstream work) and the age of a re-sent SigV4 signature. Too low and genuine stale-connection deaths on a sluggish egress path lose recovery (churn resurfaces as 502 bursts); too high re-admits the mid-generation double-buy and stale-signature 403s. Float, minimum `0`; `0` disables the retry. |
| `RAPTOR_LLM_DISPATCHER_ORPHAN_POLL_S` | `2.0` | Poll interval (seconds) of the per-relay orphan watcher that notices a worker abandoning its relay mid-upstream-call (client-side timeout, crash, kill) and cancels the orphaned upstream generation. Lower notices abandonments sooner — the orphaned call keeps generating (and billing) for the whole interval after the worker left — at the cost of polling every in-flight relay's worker socket more often; higher approaches the worker's own client timeout, at which point most orphans are only noticed at write time again (the pre-watcher behaviour). Float, minimum `1.0` (no configuration may busy-poll). |
| `RAPTOR_LLM_DISPATCHER_STREAM_STALL_S` | `120` | Inter-chunk stall budget (seconds) on positively-identified streaming relays (request body carries a literal JSON `"stream": true`, or the request path names a URL-method streaming endpoint — Gemini `:streamGenerateContent`, Bedrock `invoke-with-response-stream` / `converse-stream`). Applies AFTER the first upstream body byte: once bytes flow, the per-relay watcher's stall arm tears down the upstream socket (HTTP/1.x) when the gap since the last received chunk exceeds this budget, so a silently wedged tunnel is detected at the next inter-chunk gap instead of holding the relay for the full upstream read timeout — the abort's `request.error` audit row carries `stall_abort: true`. Downstream, only SSE responses (content-type `text/event-stream`) receive a terminal SSE error frame naming the stream stall; other streaming content types — Bedrock's `application/vnd.amazon.eventstream` on the `invoke-with-response-stream` / `converse-stream` surfaces above — see a bare connection drop, with the stall provenance carried on the audit row alone. The span BEFORE the first body byte rides the separate `RAPTOR_LLM_DISPATCHER_STREAM_FIRST_EVENT_S` budget below. Too low and genuine generation pauses between SSE events (extended thinking, long tool deliberation) abort healthy streams mid-generation — unrecoverable, and deliberately NOT retried (the request may already be generating upstream; a re-send double-bills); in practice healthy streams' token-delta cadence keeps inter-chunk gaps far below the default. Too high and the wedge burns toward the full timeout ceiling before detection. On HTTP/2 relays (`RAPTOR_HTTP2=1`) the stall arm is flag-only — it cannot tear down one stream without collateral on the shared connection — so mid-stream wedge detection degrades to the first-event budget's native per-read bound. Non-streaming requests keep the full request timeout. Float, minimum `5`. |
| `RAPTOR_LLM_DISPATCHER_STREAM_FIRST_EVENT_S` | `300` | Pre-first-event budget (seconds) on the same positively-identified streaming relays: the native per-read timeout covering request send → first upstream body byte, response head included (on HTTP/1.x the response-body read timeout is captured once when the body reader is created, so this single value spans both the head dwell and the head-to-first-byte gap). A stream may legitimately idle here with nothing on the wire — reasoning dwell, prefill on a large prompt — so this budget is deliberately generous next to the inter-chunk stall window; a trip surfaces as `ReadTimeout` and is NOT retried (the request may already be generating upstream). Too low and healthy slow-starting streams are aborted at the open — the whole request fails; too high and a stream that is dead before its first byte holds the relay longer before detection. Tune from run telemetry: `request.error` audit rows with `response_started: false` and `elapsed_s` near the budget mean it is binding for your provider mix. Values below the stall window clamp up to it (the stream open is never policed more strictly than its steady state), and an operator upstream timeout stricter than this budget always stands (tighten-only). Known residual on HTTP/2 relays (`RAPTOR_HTTP2=1`): the watcher's stall arm is flag-only there, so a MID-stream wedge is detected by this budget's per-read bound instead of the stall window — later than `RAPTOR_LLM_DISPATCHER_STREAM_STALL_S`, never later than this value. Float, minimum `5`. |
| `RAPTOR_LLM_DISPATCHER_TOKEN_TTL_S` | `28800` (8 h) | Lifetime of a worker's one-shot auth token; bump for kernel-scale runs that outlive the default. The in-process self-serve route (`core/llm/dispatcher/lifecycle.py`) sizes its own token to 7 days when this is unset — an explicit value pins both. Workers renew a still-valid token in place before expiry (see `RAPTOR_LLM_TOKEN_RENEW`), so for a live worker the TTL bounds time-since-last-renewal, not total run length. |
| `RAPTOR_LLM_TOKEN_RENEW` | enabled | Worker-side proactive token renewal on the dispatcher socket (`POST /_token/renew` shortly before the token's TTL window closes). Set `0` / `false` / `no` to opt out — the worker then keeps the original fixed TTL and runs longer than it will 401 at expiry. |
| `RAPTOR_LLM_RETRY_CONSUMED` | off | Worker-side escape hatch on the spend-aware retry gate. By default a transport death AFTER the dispatcher relayed the upstream response head (its `X-Raptor-Upstream-State: response-started` stamp) is not re-sent: the upstream already processed — and billed — the generation, so a retry buys the same generation again; the attempt fails with a loud warning naming the spend and falls through to fallback models. Set `1` / `true` / `yes` to keep retrying anyway on a flaky provider — availability over cost, each retry a full re-purchase (still warned per failure). Pre-response failures and non-dispatcher transports are unaffected either way. |
| `RAPTOR_LLM_DISPATCHER_TOKEN_BUDGET` | `10000` | Requests allowed per worker token; bump alongside the TTL for runs whose workers legitimately make more calls. |
| `RAPTOR_LLM_DISPATCHER_MAX_BODY_BYTES` | `33554432` (32 MiB) | Request-body ceiling on the provider plane. Content-Length is peer-typed input even on the token-authenticated planes, so oversized or negative declared lengths are refused instead of allocated. Clears the largest legitimate Messages payloads (multi-image requests); the child-admin plane keeps its own fixed 1 MiB cap. |
| `RAPTOR_LLM_DISPATCHER_RELAY_MAX_BYTES` | `268435456` (256 MiB) | Cumulative byte cap on one upstream response relay — bounds what a fire-hosing (mis)behaving upstream can stream through the process. Exceeding it aborts the request mid-stream: partial usage is booked and a `request.error` audit row records the limit class. |
| `RAPTOR_LLM_DISPATCHER_RELAY_DEADLINE_S` | `3600` | Total wall deadline on one upstream response relay — bounds how long a drip-feeding upstream can hold a handler thread and connection slot. Same mid-stream abort path as the byte cap. |
| `RAPTOR_LLM_DISPATCHER_PREAUTH_DEADLINE_S` | `10` | Per-IO deadline on a connection that has not yet presented a valid token — bounds the request-line/header read on every plane, so a tokenless slow-header client cannot hold a handler thread for the relay deadline. Once the token clears, the connection stretches to `RAPTOR_LLM_DISPATCHER_RELAY_DEADLINE_S`. |
| `RAPTOR_LLM_DISPATCHER_TCP_MAX_CONNECTIONS` | `32` | Concurrent-connection cap on the loopback TCP plane (the one plane with no peer-UID gate). Over-cap connections are closed pre-thread with a `peer.reject` audit row. |
| `RAPTOR_LLM_DISPATCHER_CHILD_RESERVE_USD` | `0.25` | Fallback per-request budget reservation for scoped child tokens when the model is *unpriced* (no USD ceiling derivable from pricing); priced requests reserve their derived worst-case cost instead. Float, minimum `0.01`. |

Not to be confused with the dispatcher *route pair*
(`RAPTOR_LLM_SOCKET` / `RAPTOR_LLM_TOKEN_FD`) — that is per-child
internal plumbing, never operator-set (see below).

### `OLLAMA_HOST`

Ollama base URL, default `http://localhost:11434`. Re-read from the
environment on every access (`RaptorConfig.OLLAMA_HOST` descriptor),
so late changes are honoured. Consumers normalise (strip whitespace
and trailing `/`, prefix `http://` when schemeless — `host:port` is
valid). As in Ollama itself, a value without a scheme and a port means
port 11434 (`0.0.0.0`, `localhost`, `::1`), but `http://localhost` means
port 80. An Ollama on another machine cannot be reached over plain
`http://`: model calls leave through a proxy that only accepts HTTPS
tunnels (`CONNECT`). Logs substitute `[REMOTE-OLLAMA]` for non-loopback hosts; the
loopback check parses the URL properly so `localhost.attacker.example`
does not count as local.


## LLM HTTP transport

See "HTTP Transport Tuning" in [LLM Providers](llm.md) for the
full version. Pooled
`httpx` transports for the in-process SDK clients
(`core.llm.http_pool`); all numeric knobs must be strictly positive —
absent, unparseable, non-finite (nan/inf), or non-positive values
warn and fall back.

| Variable | Default | Purpose |
|----------|---------|---------|
| `RAPTOR_HTTP_KEEPALIVE_S` | `60` | Idle keepalive expiry (seconds) for pooled SDK transports (httpx default is 5 s — shorter than RAPTOR's inter-call think time). A local pool ceiling, not a path guarantee: middleboxes (egress proxies, provider edges) expire idle tunnels on their own clocks, and TCP-keepalive arming does not extend their horizon — on a measured proxied path, idle connections always survived 300 s gaps and never survived 600 s, armed and unarmed alike. Values above the path's idle window therefore buy nothing there; the pool re-dials transparently after a long silence at about one TLS handshake of cost. |
| `RAPTOR_HTTP_MAX_KEEPALIVE` | `20` | Idle connections kept in each SDK transport pool. |
| `RAPTOR_HTTP_MAX_CONNECTIONS` | `100` | Total concurrent connections per SDK transport. |
| `RAPTOR_HTTP2` | off | `1`/`true`/`yes`/`on` opts pooled transports into HTTP/2; additionally requires the `h2` package (opted-in-but-missing warns once and stays on HTTP/1.1). Off by default: TCP head-of-line blocking and middlebox risk are real. |
| `RAPTOR_HTTP2_SHARDS` | `4` under HTTP/2, `1` otherwise | Independent upstream clients on the LLM dispatcher's forwarding leg AND independent transports inside every pooled SDK client (`sdk_http_client`), least-in-flight selected per relay/request. At `1` (the HTTP/1.1 default) the SDK client collapses to a plain single transport with zero sharding overhead. Under HTTP/2 a single client funnels every concurrent relay onto ONE multiplexed connection, so one connection loss aborts all in-flight streams at once. Fewer shards re-concentrate streams toward that single point of failure; more shards each pay an independent CONNECT chain + TLS handshake while the blast-radius reduction plateaus (4 already caps the collateral of one dropped connection at roughly a quarter of in-flight streams). Floor `1`, ceiling `64` (shards are all built eagerly at pool construction, so an absurd count would hang the relay's pool build; values above the ceiling warn and fall back to the default). |
| `RAPTOR_HTTP2_SHARD_FAIL_THRESHOLD` | `3` | Consecutive transport failures (connect errors, read errors, protocol errors, stall-watchdog `ReadTimeout`s) before a shard — a forwarding-leg client or a pooled-SDK-client transport — is drained and replaced; a clean completion on the shard's own client resets the counter. A stale-reuse death that the transparent retry recovers still counts one failure — the death happened on the shard's own pooled connection, so a shard whose idle pool keeps getting condemned drains at the threshold instead of silently paying a one-shot fresh connection per relay; the retry's outcome itself neither adds nor erases evidence. Active in both HTTP modes. Lower rebuilds on every isolated keepalive blip — paying a CONNECT chain + TLS handshake for a client that was never sick; higher keeps routing relays onto a client whose connections have already failed repeatedly — every extra strike required is another aborted relay before the repair. Floor `1`, ceiling `100` (past it the drain repair would be de-facto disabled; values above the ceiling warn and fall back to the default). |
| `RAPTOR_HTTP2_SHARD_MAX_AGE_S` | `2400` | Proactive rotation age (seconds) for forwarding-leg and pooled-SDK-client shards under HTTP/2 — past it a shard drains at the next acquire and its connection is replaced at a moment of RAPTOR's choosing (zero live streams) instead of a middlebox's (which terminates a long-lived tunnel with every multiplexed stream still on it). Inert on HTTP/1.1, where the pool already manages per-connection lifetime. Lower churns handshakes and degenerates toward per-request clients — the pool stops pooling; higher loses the race to the imposed tunnel lifetime and protects nothing. Floor `60`. |
| `RAPTOR_LLM_STREAM_TRANSPORT` | off | `1`/`true`/`yes`/`on` carries non-streaming Anthropic calls over the SDK streaming transport (identical response object). Defeats corporate-proxy idle timers during long silent generations. |
| `RAPTOR_STUDY_MAX_OUTPUT_TOKENS` | `16384` | Output-token cap passed per call on `/understand --study` Phase 2 batch (and threat-frame derivation) structured generations, keeping responses inside upstream non-streaming request limits. Lower it if a provider truncates structured study output; raising it increases exposure to long-request aborts on non-streaming surfaces. |
| `RAPTOR_LLM_WORKER_KEYLESS` | off | `1`/`true`/`yes`/`on` spawns analysis workers WITHOUT provider keys in env (safe baseline + routing names only) — workers rely on the credential-isolation dispatcher alone for provider auth. Opt-in because the env-direct key fallback is the resilience path when the dispatcher route is unusable and for providers the dispatcher doesn't route; flip it once the install's providers are all dispatcher-routed. |


## Egress proxy

See "Egress proxy" and "Upstream proxy support" in
[Sandbox](sandbox.md) for the full version.

| Variable | Default | Purpose |
|----------|---------|---------|
| `RAPTOR_PROXY_UPSTREAM_HANDSHAKE_TIMEOUT_S` | `10` | One total budget (seconds) for connecting to and CONNECT-negotiating with the operator's upstream proxy. Widens only the handshake leg — the per-IO read budget is untouched (widening that would slow dead-target detection). Non-finite, invalid or non-positive values fall back. |
| `RAPTOR_LLM_EGRESS_STRICT` | off (fail-open) | Shared toggle spellings; any other value stops RAPTOR at the start. When truthy, a failure to bring up the in-process LLM egress chokepoint (`core.llm.egress`) aborts LLM client construction with `LLMEgressBringupError` instead of the default fail-open downgrade to direct, un-allowlisted outbound. The default downgrade is loud either way: a WARNING log, a once-per-process stderr notice that bypasses quiet-mode log floors, and an `egress_degraded` record in the run's `llm-telemetry.jsonl`. Fail direction: unset = fail-open (availability over enforcement); set = fail-closed. |
| `RAPTOR_PROXY_AUDIT_ENFORCE` | off (log-only) | In proxy **audit mode**, gate 1 (hostname allowlist) normally logs `would_deny_host` and allows. `1`/`true`/`yes`/`on` switches audit mode to log-AND-deny (403). Gate 2 (resolved-IP private/loopback block, the DNS-rebinding defence) is always enforcing; normal mode always denies regardless of this flag. |
| `RAPTOR_NAT64_PREFIXES` | unset (RFC 6052 well-known prefix only) | Comma-separated IPv6 `/96` networks treated as NAT64 prefixes by the proxy's resolved-IP gate. The well-known `64:ff9b::/96` is always decoded; deployments translating through a **network-specific prefix** (RFC 6052 §2.2) must declare its `/96` form here so an attacker DNS answer of `<NSP>::169.254.169.254` has its embedded IPv4 re-checked against the private/metadata blocklist instead of passing as a global IPv6. Exactly `/96` is accepted — RFC 6052's wider prefixes embed the IPv4 at a different position, and a low-32 decode of them would check the wrong address; a malformed or non-`/96` entry stops RAPTOR at the start. |


## Analysis pipeline

| Variable | Default | Purpose |
|----------|---------|---------|
| `RAPTOR_SANITIZER_CUT` | off | Legacy env interface for the sanitizer vertex-cut gate; truthy `1`/`true`/`on`/`yes`. **Prefer the `--sanitizer-cut off\|on\|strict\|shadow` flag** on `/agentic`, `/validate`, `/codeql`; the flag always wins. The pipeline also re-exports the resolved value to its own workers (internal transport). |
| `RAPTOR_SANITIZER_CUT_NO_LEXICAL` | off | Disables the lexical fallback (strict mode). Footgun-guarded: set without `RAPTOR_SANITIZER_CUT` it warns on stderr and is ignored — suppression never silently turns off. |
| `RAPTOR_SANITIZER_CUT_PARITY_LOG` | off | Parity-telemetry log path; boolean-style values resolve to the default filename `sanitizer_cut_parity.jsonl` rather than creating a file named `1`. |
| `RAPTOR_SANITIZER_CUT_AUDIT_DIR` | unset | Run directory where the value-bound gate writes its `suppressions.jsonl` audit records. Set by the pipeline for its own workers (internal transport, like the resolved `RAPTOR_SANITIZER_CUT` re-export); ignored when the gate is off. |
| `RAPTOR_TS_PARSE_BUDGET_S` | `20` | Per-parse wall budget (seconds, float) for every tree-sitter parse of target-repo content (`core.inventory._ts_cache`). On exhaustion the parse is abandoned: an analysis-gap record names the file on the run's `analysis-gaps.jsonl` trail and the call site degrades (regex fallback / lexical refusal). `<= 0` disables the bound — debugging escape hatch only; crafted input can then stall analysis for minutes per file. Non-numeric warns and uses the default. |
| `RAPTOR_NO_PERLASM` | unset | Any non-empty value (including `0`) disables the perlasm generated-asm inventory enrichment pass (`core.inventory.perlasm`); the `PERLASM_INVENTORY` config gate disables it too. Enrichment is best-effort — failures never break the inventory build. |
| `RAPTOR_PERLASM_CACHE_DIR` | `<repo>/.cache/perlasm` | Folder for the assembly that scripts of a target generate (environment variable > default). Set to relocate it. Each target keeps its own files in it, and a script runs again after any file of its target changed. |
| `RAPTOR_SCAN_THIN_COVERAGE_THRESHOLD` | `25` | Minimum unique applicable Semgrep rule count below which the thin-coverage hint fires (`packages/static-analysis`). `0` disables the hint; non-integer/negative warns and uses 25. |
| `RAPTOR_PATCH_GATE_SCOPE_SLACK` | `40` | Hunk slack (lines around the finding span) the patch gate tolerates (`packages/llm_analysis.patch_gate`). Per-call argument > env > default; malformed/negative values warn and use 40. |
| `RAPTOR_CORPUS_HISTORY` | `~/.local/share/raptor/corpus-history.jsonl` | Path of the append-only corpus run-history store (`core.audit.corpus.history`). Each corpus run appends a run header plus per-label verdict records after results.json is finalized; a write failure warns and never fails the run. Run headers record the run's profile (`cold`/`deployed`); `compare` warns across differing profiles. Reporting-only: the read side is the `python3 -m core.audit.corpus.history` CLI (`runs`/`compare`/`trend`/`stability`/`import`) plus one post-run operator report — nothing reads it to alter behavior. Tests must point this at a temporary path. |

One more knob rides in prose rather than a row because no static
in-repo read exists for the inventory to key on: the build script
`core/build/build_detector.py` *synthesises* for CodeQL database
creation reads `RAPTOR_COMPILE_TIMEOUT_S` at DB-build time (the read
lives inside the generated script's source text). Default `120`
seconds, capping each single-file compile the build prober runs, so a
pathological input
(fork-bomb template instantiation, deliberately slow untrusted
source) cannot hang a CodeQL DB build — a hung compile is killed and
counted as a failure and the pass continues. Non-numeric falls back
to 120. Raise it only for unusually slow toolchains.


## Feature packages

| Variable | Default | Purpose |
|----------|---------|---------|
| `CODEQL_CLI` | `codeql` on `PATH` | Path to the CodeQL CLI binary. Env (validated: must be an executable regular file) > `PATH` lookup; an invalid explicit value warns and falls back to `PATH`; neither resolving raises `RuntimeError` (fail-closed). |
| `CODEQL_QUERIES` | official packs | Path to a local CodeQL queries checkout; pack references are rewritten to absolute suite paths (offline/pinned query sets). Unresolvable suites log an error and fall back to the pack reference. |
| `RAPTOR_CODEQL_AUTO_INSTALL` | `1` | RAPTOR's first-use CodeQL wrapper: set to `0`, `false`, or `no` (case-insensitive) to require explicit installation with `codeql --raptor-install`. Verified cached bundles remain usable. Other values leave automatic installation enabled. `RAPTOR_CODEQL_OFFLINE` also blocks explicit downloads; verified local archive import remains available. |
| `RAPTOR_CODEQL_OFFLINE` | off | Set to `1`, `true`, or `yes` (case-insensitive) to prevent automatic CodeQL CLI downloads and query-pack installation/download retries. Other values, including unset, leave this mode off. Explicit installation from a verified local archive remains available. Missing dependencies, failed database creation, or failed enabled query passes fail the offline CodeQL workflow. RAPTOR's start also skips the PyPI version check and tests API keys only at a server on this machine. Preserved in safe child environments. See [CodeQL airgapped setup](codeql.md#airgapped-setup). |
| `RAPTOR_SEMGREP_OFFLINE` | off | Set to `1`, `true`, or `yes` (case-insensitive) to require local Semgrep configurations and cached registry packs. Other values, including unset, leave this mode off. Missing or invalid packs and remote configurations are refused without registry fallback or reachability probes; offline scans and version probes use network denial, and any failed dispatched pack makes the scanner exit unsuccessfully. RAPTOR's start also skips the PyPI version check and tests API keys only at a server on this machine. Preserved in safe child environments. See [offline provisioning](concepts.md#offline-and-airgapped-use). |
| `CVE_DIFF_DISABLE_RULES` | rules on | Truthy disables the cve-diff agent's mechanical no-evidence surrender rule (benchmarking/ablation). Shared toggle spellings; unrecognised values warn and leave the rules on. |
| `CVE_DIFF_SURRENDER_COST_FLOOR_USD` | `0.80` | Minimum spend before the surrender rule may fire. Read at module import; malformed falls back silently. |
| `CVE_DIFF_MIN_CLASSES_FOR_SURRENDER` | `5` | Distinct source classes that must be tried before surrender. Read at module import; malformed falls back silently. |
| `NVD_API_KEY` | unset | NVD API key (raises quota from 5 to 50 req/30 s). Must be a UUID — non-UUID values are silently dropped to avoid 401 retry storms. Unset is fine (public quota + backoff). |
| `DT_API_KEY` | unset | Dependency-Track API key for `raptor-sca dt-push` — the primary path (env > `--api-key`; the deprecated flag is world-readable via `/proc/*/cmdline` and warns when used); neither → exit 2 with a clear message. Export it in the shell profile / CI secret env — an inline `DT_API_KEY=<key> …` command prefix re-exposes it on transcripts and `bash -c` argv. |
| `GHIDRA_INSTALL_DIR` | auto-detected | Ghidra installation root for the pyghidra session backend (`packages/ghidra/session.py`). When unset, derived from `analyzeHeadless` on `PATH` (the wrapper lives in `$GHIDRA_INSTALL_DIR/support/`) and exported for pyghidra; neither present raises with a clear message. The subprocess headless backend uses `PATH` lookup only and ignores this variable. |
| `RAPTOR_GHIDRA_IN_PROCESS` | off | Truthy (`1/true/yes/on`) makes Ghidra operations prefer the in-process pyghidra JVM over the sandboxed `analyzeHeadless` subprocess (`packages/ghidra/detect.py::prefer_in_process`). The in-process JVM parses attacker-controlled project databases with full process privileges — set only for projects you trust. Without the flag, pyghidra engages only when `analyzeHeadless` is absent (with a posture warning). |
| `RAPTOR_SCA_AGENT` | in-tree agent | Path override for the sandboxed SCA agent entry point (legacy external checkouts). Must exist, be readable, carry the SCA marker import, and be one self-contained file: the sandboxed agent can read RAPTOR's own `core/` and `packages/` but no file beside the override — a bad override disables the subprocess launch rather than silently falling back. |
| `RAPTOR_SCA_STRESS_EPHEMERAL` | off | Any non-empty value (including `0`) makes SCA stress calibration clone into a throwaway temp dir instead of the persistent cache. Diagnostic only. |
| `RAPTOR_SCA_REGISTRY_PORTS` | unset | Comma-separated extra ports tolerated on repo-derived registry host strings (`packages/sca/__init__.py`), e.g. `5000,8081` for self-hosted registries like `reg.corp:5000`. Ports outside 1-65535 (or non-numeric) warn and are ignored. The port is always stripped before the hostname enters the proxy allowlist — this only widens which `host:port` spellings are considered well-formed; `80`/`443` are always accepted. |
| `RAPTOR_SCA_MAVEN_REGISTRY` | upstream | Maven mirror URL for SCA resolution (`packages/sca/private_registry.py`). Must be http(s) — other schemes warn and are ignored. PyPI and npm mirrors reuse the upstream tool conventions instead: `PIP_INDEX_URL` and `NPM_CONFIG_REGISTRY`. |
| `RAPTOR_SCA_PYPI_AUTH` | unset | `Authorization` header value sent to the PyPI mirror. Only honoured when the matching mirror URL var (`PIP_INDEX_URL`) is set — auth without a mirror is ignored. |
| `RAPTOR_SCA_NPM_AUTH` | unset | Same, for the npm mirror (`NPM_CONFIG_REGISTRY`). |
| `RAPTOR_SCA_MAVEN_AUTH` | unset | Same, for the Maven mirror (`RAPTOR_SCA_MAVEN_REGISTRY`). |
| `RAPTOR_FUZZ_SCRATCH_MAX_MB` | `51200` (50 GiB) | Aggregate campaign-scratch ceiling in MiB for fuzzing output trees (`packages/fuzzing/afl_runner.py`; shared with the libFuzzer runner). The sandbox's per-file size limit bounds each file the fuzzed target writes, not the tree — queue entries, crashes and tool temp files are many separate files — so the campaign monitor polls the output tree and stops the campaign (crashes found so far are preserved) once the tree exceeds this bound. `0` disables the check (for dedicated scratch filesystems whose mount provides the bound); malformed or negative values warn and use the default. Lower cuts runaway growth sooner but can stop legitimately corpus-heavy campaigns early; higher tolerates bigger corpora at the cost of later detection. |
| `RAPTOR_SAGE_AFL_PRIOR` | `1` | Falsy disables mechanical AFL flag injection from high-confidence SAGE cross-run priors. Shared toggle spellings (`off` now works); unrecognised values warn and leave it enabled. |
| `RAPTOR_SANDBOX_LIVE_ESCALATION_DISABLED` | unset | Truthy (`1/true/yes/on`) silences the live stderr escalation banners for HIGH-severity sandbox telemetry (escape-primitive syscalls, credential-path touches, blocked-resolved-IP CONNECTs). Alerting only — enforcement and the run-end `sandbox-triage.json` classification are unaffected. See [Sandbox](sandbox.md) triage section. |
| `RAPTOR_SANDBOX_TIMEOUT` | `1800` | Child wall-clock limit (seconds, positive integer) for `libexec/raptor-run-sandboxed` — the untrusted build/PoC wrapper. Raise per run for large/ASAN builds that legitimately exceed 30 minutes; a malformed value refuses loudly (exit 1), never falls back silently. |
| `RAPTOR_SANDBOX_PHASE_TRACE` | unset | Host-visible file path for sandbox spawn-phase tracing (`core/sandbox/mount_ns.py`). When set, the sandbox child appends one marker line per mount-namespace setup phase (append-only, symlink-refusing, never raises); after a wedged spawn times out, the file's last line names the phase that never completed. Markers stop at `pivot_root` by design — a trace ending at the pivot marker means the wedge is post-pivot. Diagnostic only; leave unset in normal operation. |
| `RAPTOR_SAGE_FP_SUPPRESS` | `1` | Falsy disables SAGE cross-run false-positive suppression entirely (every finding re-tests). The force gate for consumers without a `--force` flag of their own — /agentic's analysis loop suppresses pre-LLM through this hook. |
| `RAPTOR_SAGE_CVE_PRIOR` | `1` | Falsy disables mechanical reuse of SAGE-remembered verified CVE fix pointers in /cve-diff discovery. MAC-gated: rows without a verifying token are ignored regardless. |
| `RAPTOR_EF_CONFIG` | unset | Path to `packages/exploit_feasibility`'s analysis-settings JSON (chain: explicit arg > `RAPTOR_EF_CONFIG` > `./.raptor.json` > `~/.config/raptor/config.json`). Not to be confused with `RAPTOR_CONFIG` (core.llm models config) — this reader historically shared that name; each side's schema guard names the right variable on mismatch. See "Exploit-feasibility analysis settings" below for the rest of the `RAPTOR_EF_*` family. |

### cve-env (`CVE_ENV_*`)

`packages/cve_env` (the LLM-agentic CVE → Docker environment builder,
`bin/cve-env` / `libexec/raptor-cve-env`) reads its own `CVE_ENV_`
family. Precedence is env var > `cve-env.toml` config file > code
default; malformed values warn (or fall back silently where a row says
so) and never abort a run.

| Variable | Default | Purpose |
|----------|---------|---------|
| `CVE_ENV_CONFIG_FILE` | unset | Path to the optional `cve-env.toml` config file (the middle tier of the precedence chain). Unset, missing, or unreadable → no file, silently; env vars and code defaults still apply. Loaded once at module import — changing it later in the same process has no effect. |
| `CVE_ENV_REPO_ROOT` | marker walk | Pins the project root for pip-installed layouts where no `pyproject.toml`/`.git` marker is reachable above the installed package (site-packages). Unset: walk up from the package looking for a marker, then the legacy `parents[2]` fallback. |
| `CVE_ENV_ALLOW_DEVICES` | off | Exactly `1` keeps `devices:` bindings when a compose file is rewritten for local launch (equivalent to the tool's `allow_devices` parameter); any other value strips them. Fail-closed: device passthrough is opt-in. |
| `CVE_ENV_DENY_REGISTRY` | unset | Comma-separated registry denylist filtering the `image_resolve` candidate cascade (URL-ish forms accepted; `docker.io` also drops bare-name and `library/*` refs). Empty/unset = no-op. For experimental benches testing behaviour when the high-success registries are unavailable. |
| `CVE_ENV_IMAGE_RESOLVE_BUDGET_S` | `600` | Per-call wall budget (seconds, float) for one `image_resolve` candidate cascade; `0` disables. Malformed/negative falls back silently. Resolved at call time, so per-run overrides take effect. |
| `CVE_ENV_DOCKER_RUN_TIMEOUT_S` | `600` | Wall bound (seconds, float) for `docker run --pull always`. Accepted range 10–3600; malformed or out-of-range values fall back silently to 600. |
| `CVE_ENV_RECOVERY_GAP_TURNS` | `20` | Recovery audit telemetry: max turn gap between a build-path tool failure and a same-tool success for the success to count as a `recovery` audit row. Positive integer; malformed warns and uses the default. |
| `CVE_ENV_RECOVERY_ELIGIBLE_STAGES` | `ACQUIRE,RESOLVE,LAUNCH,VERIFY` | Comma-separated stage set (upcased) where recovery emission is enabled. DIAGNOSTIC and RESEARCH are excluded by default — retries there are routine, not load-bearing signals. |
| `CVE_ENV_EXTRA_PROMPT_PREFIX` | unset | Bench-harness experimental hook: text prepended at the very top of the composed system prompt. Capped at 2000 characters; values containing control characters are rejected (dropped entirely). |

More knobs are read through helper functions whose env-var key is an
opaque parameter (same scanner limitation as the `RAPTOR_EF_*` family
above), so they are listed as prose:

- `CVE_ENV_MODEL` (default `claude-opus-4-7`): model override, read
  once at import. The A/B bench harness also sets it per run.
- Stage budgets: `CVE_ENV_BUDGET_<STAGE>` (USD, float; `<STAGE>` one of
  `RESEARCH`/`RESOLVE`/`ACQUIRE`/`LAUNCH`/`VERIFY`/`DIAGNOSTIC`/
  `TERMINAL`/`OTHER`) overrides the per-stage soft budget used for
  over-budget telemetry; `0` or negative = unbounded; malformed falls
  back to the code default. Telemetry only — no termination rides on it.
- Adaptive cost extension: `CVE_ENV_COST_EXTENSION_PCT` (default
  `0.10`) and `CVE_ENV_MAX_COST_EXTENSIONS` (default `1`, `0` disables)
  control the soft-cost-cap extension; malformed warns and uses the
  default.
- Registry cooldowns (seconds, int): `CVE_ENV_RATE_LIMIT_COOLDOWN_S`
  and `CVE_ENV_TRANSPORT_COOLDOWN_S` (both default `30`) gate how long
  `image_resolve` avoids a registry after rate-limit / transport
  failures.
- `source_build` extraction bounds: `CVE_ENV_MAX_TARBALL_BYTES`
  (512 MiB), `CVE_ENV_MAX_JSON_BYTES` (64 MiB),
  `CVE_ENV_MAX_EXTRACT_BYTES` (2 GiB), `CVE_ENV_MAX_EXTRACT_MEMBERS`
  (500 000).
- Post-build housekeeping toggles (shared toggle spellings, default
  off; each has a CLI flag override): `CVE_ENV_AUTO_CLEANUP_CONTAINERS`
  (`docker rm -f` this run's labeled containers),
  `CVE_ENV_AUTO_PRUNE_IMAGES` (dangling-image prune),
  `CVE_ENV_AUTO_STOP_COLIMA` (`colima stop` when no other build holds
  the lockfile).

Internal transport, not knobs: `CVE_ENV_OUTPUT_ROOT` (artifact output
root; `bin/cve-env` / `libexec/raptor-cve-env` wire it to raptor's
`out/` tree before the package loads) and `CVE_ENV_AGENT_BACKEND` (set
per run by the A/B bench harness). The compose launcher similarly sets
`DOCKER_DEFAULT_PLATFORM` in the child environment it builds for
`docker compose` (platform pinning survives the env allowlist).

### OCI registry credentials

`core.oci.auth` resolves pull credentials per registry: an anonymous
bearer token is tried first (free, correct for public images); when
the registry demands credentials, the env pair
`RAPTOR_OCI_<HOST>_USER` / `RAPTOR_OCI_<HOST>_PASSWORD` wins over
`~/.docker/config.json` inline `auths`. The host is uppercased with
`.` and `-` replaced by `_`: `ghcr.io` → `RAPTOR_OCI_GHCR_IO_USER`,
`registry-1.docker.io` → `RAPTOR_OCI_REGISTRY_1_DOCKER_IO_USER`. Both
halves of the pair must be set or it is skipped.
`RAPTOR_OCI_<HOST>_HOST` pins the pair to one exact hostname. It is
required when that hostname contains a `-`, because another host could
then have the same variable names. `raptor.py sca` does not pass these
variables on; there, log in with `docker login`. `credsStore` /
`credHelpers` in the Docker config are deliberately ignored (honouring
them means shelling out to a helper binary); credential-helper users
use the env pair instead. See `DOCKER_CONFIG` in the external-standard
table for relocating the Docker config itself.

### Exploit-feasibility analysis settings

`packages/exploit_feasibility` reads its own `RAPTOR_EF_`-prefixed
family in `AnalysisConfig.from_env()` — env values override
config-file settings; invalid numeric values are silently ignored,
booleans use the shared toggle spellings (`1/true/yes/on` vs
`0/false/no/off`, case-insensitive; anything else warns and keeps
the default). The family previously used bare `RAPTOR_` names
(`RAPTOR_TIMEOUT_FAST`, `RAPTOR_CACHE_DIR`, ...), which read as
framework-wide knobs despite being package-local — those names are
no longer consulted. The reads go through a name→attribute mapping
table, which the inventory scanner cannot yet resolve, so the family
is listed as prose:

- Tool paths (empty = use `PATH`): `RAPTOR_EF_CHECKSEC_PATH`,
  `RAPTOR_EF_ROPGADGET_PATH`, `RAPTOR_EF_ONE_GADGET_PATH`.
- Timeout tiers in seconds: `RAPTOR_EF_TIMEOUT_FAST`,
  `RAPTOR_EF_TIMEOUT_NORMAL`, `RAPTOR_EF_TIMEOUT_MEDIUM`,
  `RAPTOR_EF_TIMEOUT_SLOW`, `RAPTOR_EF_TIMEOUT_VERY_SLOW`,
  `RAPTOR_EF_TIMEOUT_MAX`.
- Caching: `RAPTOR_EF_ENABLE_CACHING` (default on),
  `RAPTOR_EF_CACHE_DIR` (empty = temp dir; unrelated to
  `RAPTOR_BINARY_CACHE_DIR` / `RAPTOR_PERLASM_CACHE_DIR`),
  `RAPTOR_EF_ROP_CACHE_SIZE` (default 32).
- Analysis: `RAPTOR_EF_MAX_GADGETS` (default 10000),
  `RAPTOR_EF_VERIFY_FORMAT_N` (default on — empirical `%n` check),
  `RAPTOR_EF_VERBOSE` (package output verbosity; **not** a framework
  log level — that is `RAPTOR_LOG_FILE_LEVEL` above).

Config-file path: `RAPTOR_EF_CONFIG` (chain: explicit arg >
`RAPTOR_EF_CONFIG` > `./.raptor.json` > `~/.config/raptor/config.json`).

The numeric/boolean knobs above pass through `get_safe_env()` into
sandboxed subprocesses; the exec-path-class variables
(`RAPTOR_EF_*_PATH`, `RAPTOR_EF_CONFIG`, `RAPTOR_EF_CACHE_DIR`) are
deliberately scrubbed and only apply in the direct session environment.
Historically this package read `RAPTOR_CONFIG` for the same purpose —
that name now belongs exclusively to `core.llm`'s models config (see
Core runtime); pointing `RAPTOR_CONFIG` at analysis settings is a
stale configuration and each reader's schema guard says so.

### OpenAnt integration

`packages/openant` reads three operator-settable variables:

| Variable | Default | Purpose |
|----------|---------|---------|
| `OPENANT_CORE` | auto-detected | Path to the `openant-core` directory (the OpenAnt repository's `libs/openant-core`, checked out at the pinned commit in `packages/openant/config.py:OPENANT_PINNED_COMMIT`). Auto-detection probes exactly one path: `<parent-of-RAPTOR_DIR>/libs/openant-core`. Override when OpenAnt is installed elsewhere. Also settable via `--openant-core` — the flag surface is consent-gated (a core that is not a clean checkout of the pinned commit — wrong commit, modified/untracked files at the pin, unverifiable provenance — refuses at startup unless `--openant-core-unpinned` or the project `config` trust marker consents); via env / auto-detection a non-pinned checkout runs with a loud provenance warning. A core inside the scanned project is never used (see [security.md](security.md)). |
| `OPENANT_MODEL` | `sonnet` | LLM model for OpenAnt analysis (`sonnet` or `opus`). Explicit flags win: `--model` on `/openant`, `--openant-model` on `/agentic`. |
| `OPENANT_LEVEL` | `reachable` | Analysis depth (`all`, `reachable`, `codeql`, `exploitable`). Explicit flags win: `--level` on `/openant`, `--openant-level` on `/agentic`. |

None of the three is on the `get_safe_env()` allowlist — and that
boundary sits one level HIGHER than the OpenAnt subprocess: through the
`raptor.py` dispatch lane (`/openant`, `/agentic --openant`,
`libexec/raptor-openant`) the launcher scripts themselves run under a
safe-env-rebuilt child environment, so all three variables apply only
to direct `raptor_openant.py` / `raptor_agentic.py` invocations from an
unscrubbed shell. `OPENANT_CORE` stays off the allowlist deliberately:
it names a directory whose Python executes with network access and the
Anthropic API key (the exec-path class — same rule as
`RAPTOR_EF_*_PATH`), and its env surface is warn-not-refuse where the
equivalent `--openant-core` flag surface is consent-gated. Through the
dispatch lane, use the flags (`--openant-core`, `--model` /
`--openant-model`, `--level` / `--openant-level`) or the auto-detect
layout `<raptor-parent>/libs/openant-core` (found via the allowlisted
`RAPTOR_DIR`). Inside the pipeline, the resolved core reaches the
OpenAnt subprocess as its `PYTHONPATH` (absolute path), the model
travels as a staged llm-config profile (`--llm-config raptor-<model>`,
with the child's `XDG_CONFIG_HOME` pointed at a run-local merged copy
of the operator's `~/.config/openant/config.json`), and the level as a
command-line argument. OpenAnt itself runs as a sandboxed subprocess
(`core.sandbox.context.run`).

Child credential posture (the dispatcher gateway is the DEFAULT
whenever a dispatcher route exists): the OpenAnt child executes
external code over an untrusted repository with network access, so it
never sees the operator's raw credential unless the operator
explicitly consents. Under the RAPTOR LLM dispatcher
(`RAPTOR_LLM_SOCKET` present) the scan mints a scoped dispatcher
child token — even when a direct credential (`ANTHROPIC_API_KEY` in
env, or a key-bearing `anthropic` provider entry / legacy top-level
`api_key` in the operator's OpenAnt config.json) is configured.
Direct mode — the raw key forwarded into the child env, the child
calling the Anthropic API itself with the operator's proxy route —
runs only under the explicit per-run consent flag
(`--expose-api-key-to-child` on `/openant`,
`--openant-expose-api-key-to-child` on `/agentic`; argv-only, no env
twin). A direct-credential run with NO dispatcher route refuses with
a hard error naming both spellings instead of silently injecting the
key; keyless dispatcher-less runs keep the pre-gateway behavior (the
child's own startup probe reports the missing credential). The
gateway token is model-allowlist pinned to the run's model, TTL sized
to the scan timeout, and USD-budget- and request-capped; the scan
stages a RAPTOR-owned `raptor-gateway` provider entry pointing at the
dispatcher's loopback plane, and the child then carries no provider
credential and no proxy route at all. The gateway dials whichever front the dispatcher
serves, following the install's routing signal the way proxy-mode CC
children do: first-party API installs keep the integration's pinned
catalog model ids, while `CLAUDE_CODE_USE_BEDROCK` installs ride the
Bedrock Mantle leg with the install's own `ANTHROPIC_MODEL` pin
(Mantle-normalized; the substitution is logged) — a Bedrock account
serves what it is entitled to, not what a catalog id names. The token lives only inside the run-local staged config
(scrubbed when the child exits) and is revoked server-side on every
exit path; the spend it booked is written to
`openant-gateway-spend.json` in the scan output directory.


## SAGE

Prose and the container-side variables: [SAGE](sage.md),
"Configuration". The commands of `raptor.py` use SAGE after its setup, or with
`SAGE_ENABLED=1`. `SAGE_URL`, `SAGE_OLLAMA_URL`, `SAGE_SERVER_TRUSTED` and
`SAGE_IDENTITY_PATH` have to come from you, as described in
[Settings in the programs that RAPTOR starts](#settings-in-the-programs-that-raptor-starts).
Operator-settable:

| Variable | Default | Purpose |
|----------|---------|---------|
| `SAGE_URL` | `http://localhost:8090` | SAGE node base URL. |
| `SAGE_TIMEOUT` | `30.0` | API request timeout in seconds (float); non-float or non-positive warns and uses the default. |
| `SAGE_OLLAMA_URL` | `http://localhost:11435` | Ollama URL for the direct-embed path (CPU hosts bypassing the Go-side embed timeout). Read once at module import. |
| `SAGE_SERVER_TRUSTED` | unset (`false`) | Truthy skips the server-identity gate (`core/sage/server_identity.py`): by default, clients refuse a loopback SAGE/Ollama URL unless `docker ps` shows the compose-pinned image publishing that port (anti port-squat; see [SAGE](sage.md), "Server identity"). Set it for a local server the operator manages outside the shipped compose file. Canonical toggle spellings; unrecognised values warn and keep the gate on. |
| `SAGE_EMBED_MODEL` | auto-detected by setup | Embedding model override — set **before running `raptor-sage-setup`** (GPU hosts auto-select `nomic-embed-text`, CPU `snowflake-arctic-embed:m`); changing it later without re-running setup desyncs client and container. |
| `SAGE_FORCE_CPU` | unset | Pipeline hooks are disabled on CPU-only Ollama by default (fail-closed for latency); truthy forces them on. Shared toggle spellings — `0`/`false`/`no`/`off` no longer force; unrecognised values warn and leave them disabled. |
| `SAGE_PROPOSE_DELAY_MS` | `0` | Safety-valve delay between SAGE proposes, capped at 300 000 ms; invalid values silently mean 0. Rarely needed. |
| `SAGE_RECALL_WORKERS` | auto (4 GPU / 2 CPU) | Recall concurrency, clamped 1–8; malformed falls back to auto. |

`SAGE_ENABLED`, `SAGE_IDENTITY_PATH`, `SAGE_PROJECT`, `SAGE_PROVIDER`,
and `SAGE_EMBED_DIM` are written by `raptor-sage-setup` (into
`.claude/settings.local.json`, `.mcp.json`, and the compose
environment) — see the internal-plumbing section below.


## Provider credentials (`LLM_API_KEY_VARS`)

Declared in `core/config/__init__.py`. Deliberately **not** in the
subprocess allowlist: untrusted-code subprocesses (CodeQL builds, fuzz
harnesses) never see credentials. `RaptorConfig.get_llm_env()` layers
them onto the sanitised base env only for RAPTOR's own LLM-calling
children. The credential-isolation dispatcher pops the keys it can route
(including `AWS_BEARER_TOKEN_BEDROCK`) out of the parent's `os.environ`
into its in-memory store at start, and injects them per request over its
socket. Workers still receive the remaining credentials below unless
`RAPTOR_LLM_WORKER_KEYLESS=1` is set. If the dispatcher cannot start, the
run continues without it: depending on where startup failed, workers may
receive any of them, and the routable keys may be missing.

**Direct providers** — first-party API keys for providers RAPTOR
calls natively.

| Variable | Serves |
|----------|--------|
| `ANTHROPIC_API_KEY` | Anthropic direct API |
| `GEMINI_API_KEY` | Google Gemini |
| `GOOGLE_API_KEY` | Gemini (alternate name) |
| `MISTRAL_API_KEY` | Mistral |
| `OPENAI_API_KEY` | OpenAI |
| `COHERE_API_KEY` | Cohere |

| Variable | Effect |
|----------|--------|
| `OPENAI_BASE_URL` | An address, not a secret. RAPTOR's commands do not pass it on: without a models.json, `OPENAI_API_KEY` goes to OpenAI's own address. Set another address as `api_base` in the model's models.json entry. Only the OpenAI SDK itself reads the variable, in a process that has it, for an entry without `api_base` that goes to OpenAI or to a provider RAPTOR has no address for. |

**Model brokers** — credentials are derived from each broker's registry name
as `<UPPERCASE_NAME>_<credential_suffix>`. The suffix defaults to `API_KEY`
and can be `API_TOKEN` for provider naming compatibility. It is independent
of `auth_scheme`: a configured broker can use an `API_TOKEN` variable and send
Bearer authentication. The shipped registry is empty; operators add the
broker(s) they choose locally. There are no aliases. The parent dispatcher consumes the
key and injects authentication; broker workers receive no keys and have no
direct-network fallback. Broker routes are opt-in and do not change default
model selection. See the [registry guide](model-brokers.md) for configuration
and the JSON-only opt-in setup.


**Cloud gateways** — AWS Bedrock, Azure OpenAI, and GCP Vertex when
used as LLM backends.

| Variable | Serves |
|----------|--------|
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | Bedrock SigV4 static keys |
| `AWS_BEARER_TOKEN_BEDROCK` | Bedrock bearer auth — also an explicit Bedrock opt-in signal |
| `AZURE_OPENAI_API_KEY` | Azure OpenAI |
| `AZURE_OPENAI_ENDPOINT` | Azure OpenAI / Foundry — an endpoint URL, not a secret; carried here so Foundry children can resolve their endpoint (also feeds the proxy-allowlist host derivation) |
| `GOOGLE_APPLICATION_CREDENTIALS` | GCP service-account JSON *path* (Vertex as LLM gateway; also required by `/oss-forensics` BigQuery) |


## Transport routing family (`LLM_ROUTING_ENV_VARS`)

Selection flags and *names*, never secrets. Declared in
`core/config/__init__.py` alongside two prefix families
(`RAPTOR_BEDROCK_*`, `RAPTOR_CC_*`). Like the credentials, the family
is not allowlisted for ordinary subprocesses — untrusted code has no
business knowing the operator's LLM topology.

Members: `CLAUDE_CODE_USE_BEDROCK`, `CLAUDE_CODE_USE_MANTLE`,
`CLAUDE_CODE_USE_VERTEX`, `CLAUDE_CODE_USE_FOUNDRY`,
`ANTHROPIC_MODEL`, `ANTHROPIC_SMALL_FAST_MODEL`, `ANTHROPIC_BASE_URL`,
`AWS_PROFILE`, `AWS_REGION`, `AWS_DEFAULT_REGION`,
`AWS_SHARED_CREDENTIALS_FILE`, `AWS_CONFIG_FILE`, `OLLAMA_HOST`.

**Spawn behavior** — how the family travels to children:

- `RaptorConfig.llm_routing_env()` collects the members (plus
  `RAPTOR_BEDROCK_*`/`RAPTOR_CC_*`) present and non-empty in the real
  environment.
- `RaptorConfig.get_llm_env()` = safe env (proxy preserved) + API keys
  + routing family — used when spawning RAPTOR's own LLM-calling
  scripts. Without the family, a spawned child loses the operator's
  backend selection (a Bedrock parent's child would silently flip to
  the direct API, where a Bedrock-shaped model id is a guaranteed
  HTTP 400).
- `spawn_worker()` (`core.llm.dispatcher.spawn`) defaults to safe env
  + routing family and **no API keys** — the dispatcher injects
  secrets per request. It also sets the per-child
  `RAPTOR_LLM_SOCKET`/`RAPTOR_LLM_TOKEN_FD` route pair (see internal
  plumbing).
- `cc_subprocess_env()` (`core.llm.cc_adapter`) is the seam for
  `claude` CLI children: safe env + all `CLAUDE_CODE_`/`ANTHROPIC_`/
  `RAPTOR_BEDROCK_`/`RAPTOR_CC_`-prefixed vars + the operator's proxy
  snapshot; `AWS_*` is forwarded **only when** `CLAUDE_CODE_USE_BEDROCK`
  is set, so cloud credentials never flow to CLI children on
  non-Bedrock installs.
- `RaptorConfig.strip_llm_env_vars()` removes keys, the routing
  family, and the dispatcher route pair from RAPTOR's own non-LLM
  helper children that must otherwise mirror the full environment
  (SMT/Z3 probe children).

`RAPTOR_LLM_*` is deliberately **excluded** from the forwarded prefix
families: the dispatcher route pair is per-child state that only
`spawn_worker()` may set — an inherited socket path without its token
fd is a broken route.


## Browser automation

In an agent session, `raptor.py web` takes these variables only with the value
that the session was started with. Other values are ignored, with a line that
says so.

| Variable | Default | Meaning |
|---|---|---|
| `RAPTOR_WEB_BROWSER_EXECUTABLE` | Playwright default; `/usr/bin/chromium` in the Linux container | Absolute path to the Chromium executable used by web scanning and its availability check. Set only to a browser installation you trust. An invalid override fails rather than falling back to a bundled browser. |
| `RAPTOR_WEB_REQUIRED_HOSTS` | unset | Comma-separated exact public DNS hosts admitted to the active web transport proxy for login. The target host is admitted automatically. `--required-host` adds hosts; grants do not expand scan or browser navigation scope. The proxy is CONNECT-only, so ordinary HTTP clients may still need a tunneled transport. |
| `RAPTOR_WEB_INTERNAL_TARGETS` | unset | For scheduled and CI jobs: the internal targets that `raptor.py web` may scan without a terminal, as comma-separated `host:port` pairs, for example `staging.corp:8443,10.0.0.5:8080`. An IPv6 address with a port goes in brackets. Without a port the normal one of the scheme counts. Wildcards, address ranges and web addresses are refused. Only the target in `--url` is opened; see [commands.md](commands.md). |
| `RAPTOR_ORIGIN_VERIFY_FILE` | unset | Owner-only regular file holding the target's `X-Origin-Verify` value. `--origin-verify-file` overrides it. The value is sent only on target requests and stays out of command arguments. |

## External-standard variables

Variables defined by other ecosystems that RAPTOR consumes or forwards
with specific behavior.

### `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS`

The scratch supervisor uses the configured user runtime directory and D-Bus
session address to decide whether to attempt a delegated systemd user scope.
If neither supplies a user bus, tracking falls back to retaining scratch.
They do not grant cgroup permissions or relax analysis sandbox requirements.

### `PLAYWRIGHT_NODEJS_PATH`

`PLAYWRIGHT_BROWSERS_PATH` selects the trusted browser installation cache.
Web scanning preserves that read-only runtime selection while giving the driver
and browser a private HOME and profile. It does not copy account settings.

Selects the Node.js executable used by Playwright. Web scanning preserves this selection inside its confined driver and temporarily uses a private transport launcher; the parent environment is restored after driver startup. The Linux container sets it
to `/usr/bin/node` and removes Playwright's duplicate bundled runtime. Keep this
value in the environment when running browser automation in the container.
Manual installations use Playwright's own default unless configured otherwise.

### Proxy family (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, `ALL_PROXY`)

Both cases of all four are the declared `PROXY_ENV_VARS` family.
RAPTOR-specific behavior:

- **Stripped by default** from every sanitised subprocess env
  (`get_safe_env()`): CodeQL builds, fuzz harnesses, gdb and friends
  do not inherit an interactive-use proxy.
- **Preserved + normalised on opt-in** (`preserve_proxy=True`, used
  for children that legitimately need egress): URL-shaped values pass
  through `normalise_proxy_url()` (trailing-slash removal — strict
  parsers like the JVM's HttpHost break otherwise); `NO_PROXY` is a
  host list and passes verbatim.
- **The in-process egress chokepoint** (`core.llm.egress`) snapshots
  the operator's proxy values (`HTTP_PROXY`/`http_proxy`,
  `HTTPS_PROXY`/`https_proxy`, `ALL_PROXY`/`all_proxy`,
  `NO_PROXY`/`no_proxy`), then rewrites `HTTPS_PROXY`/`https_proxy`
  in-process to point at the loopback CONNECT proxy;
  the chokepoint chains upstream through the *original* operator
  proxy. Spawned `claude` CLI children receive the operator snapshot
  (`operator_proxy_env()`), never RAPTOR's loopback pointer. Requests of
  `/web` to an `http://` target also follow the snapshot. While a cloud
  model is configured, they do not follow the proxy in the system settings
  of macOS: set `HTTP_PROXY` if you need it.
- **`NO_PROXY` loopback augmentation**: RAPTOR unions the operator's
  `NO_PROXY` with `localhost, 127.0.0.1, ::1, 0.0.0.0,
  169.254.169.254` so loopback sidecars (Ollama, SAGE, Joern) and
  EC2 IMDS credential fetches never loop through the proxy, even on
  mandatory-proxy hosts whose `NO_PROXY` lacks those entries.
- **`core.http` client**: lowercase proxy vars win over uppercase
  (curl/requests precedence), `all_proxy` is the per-scheme fallback,
  `no_proxy` is suffix-matched with port stripping — and `no_proxy`
  can never override RAPTOR's pinned egress hosts (`no_proxy=*` is
  not a bypass).

See [dependencies.md](dependencies.md) "Proxied hosts" for setup and
the JVM-installer caveat.

### Other

| Variable | RAPTOR-specific behavior |
|----------|--------------------------|
| `DEPENDENCIES_OUTPUT`, `SUNPRO_DEPENDENCIES` | Compiler dependency-output settings. When either is set, Raptor reruns preprocessing for later checks instead of reusing prepared source. The existing sandbox policy still applies. |
| `SDKROOT` | macOS compiler children receive the installed macOS SDK path when their child environment has no explicit value. RAPTOR resolves fixed Apple developer tools and SDK metadata before sandbox entry; compilation remains sandboxed. The resolved compiler directory is prepended to the child’s `PATH` so linking avoids the system launcher’s host-cache writes. |
| `GOOGLE_APPLICATION_CREDENTIALS` | Required for `/oss-forensics` BigQuery; also a Vertex credential path in the LLM key table. Its absence is reported in the startup banner. |
| `GITHUB_TOKEN` | Used by cve-diff/forensics tooling to raise GitHub API limits; forwarded to the relevant children only. |
| `NIX_SSL_CERT_FILE` | Trust-root override stripped from caller environments. On macOS, mach-restricted seatbelt children receive the fixed root-owned system bundle at `/etc/ssl/cert.pem`; caller-supplied values are never inherited. |
| `CLAUDE_ENV_FILE` | Claude Code harness contract (set in `.claude/settings.json` to `.claude/raptor.env`): the SessionStart hook writes `RAPTOR_DIR` and a `PATH` extension into that file so every session Bash call inherits them. Not operator-set. |
| `CLAUDE_CODE_SUBAGENT_MODEL` | `bin/raptor` bridges it from `ANTHROPIC_MODEL` when unset (Bedrock roles entitled for only one model would otherwise 403 on subagents). An explicit operator export is never overridden. |
| `CLAUDE_SUBAGENT_BG_SHELL_MAX_MS` | Claude Code harness knob: per-SUBAGENT background-shell kill cap in ms (harness default 3,600,000). Read by `core.run.supervisor` so `/audit` can self-bound its wall budget to conclude gracefully inside the cap (cap − 300s, default 3300s; `--no-supervisor-bound` opts out). Non-numeric/non-positive values fall back to the default. See "Running long audits" in [audit.md](audit.md). |
| `AI_AGENT`, `CLAUDE_CODE_CHILD_SESSION` | Claude Code harness stamps on subagent shells; read (never set) by `core.run.supervisor.is_subagent_shell` — an `AI_AGENT` value ending `_agent` or a set `CLAUDE_CODE_CHILD_SESSION` marks a subagent background shell (main-thread shells are uncapped and never self-bounded). |
| `CLAUDE_CODE_USE_BEDROCK`, `CLAUDE_CODE_USE_MANTLE`, `CLAUDE_CODE_USE_VERTEX`, `CLAUDE_CODE_USE_FOUNDRY` | Claude Code backend selection; members of the routing family above. Also gate `AWS_*` forwarding to CLI children, pick Bedrock hosts for the proxy allowlist, and count as auth signals for the calibration probe. Foundry set without an endpoint URL results in proxy-denied Foundry traffic with a clear log. |
| `AWS_EC2_METADATA_DISABLED` | Standard AWS SDK switch that disables EC2 IMDS lookups. RAPTOR never sets it; `raptor doctor` (`core.startup.aws_imds`) cross-checks it against the effective AWS credential chain and warns when a truthy value would break an IMDS-dependent chain (`credential_source = Ec2InstanceMetadata`, or no other credential source so SDKs fall through to IMDS). On proxied hosts whose chain does not depend on IMDS, doctor suggests it as *optional* probe-noise hygiene — never set it on instance-role hosts. |
| `AWS_ENDPOINT_URL_BEDROCK` | Honoured when deriving Bedrock hosts for the egress proxy allowlist (custom/VPC endpoints). |
| `VERTEX_LOCATION`, `CLOUD_ML_REGION` | Read when deriving Vertex hosts for the egress proxy allowlist. |
| `_RR_TRACE_DIR` | rr's recording-root override. The contained replay launcher resolves `latest-trace` there when no recording path is supplied; otherwise it uses `$XDG_DATA_HOME/rr` (default `~/.local/share/rr`). Only the selected recording is granted to the sandbox. |
| `RR_TMPDIR` | rr's override of `TMPDIR`. The contained replay launcher removes this inherited override from its child environment so rr uses the sandbox-selected private `TMPDIR`. The parent environment is unchanged. |
| `XDG_DATA_HOME` | Allowlisted through to children; RAPTOR stores its per-purpose HMAC keys under `$XDG_DATA_HOME/raptor/` (default `~/.local/share/raptor/`): the SAGE row key `rowmac.key` and the scorecard-sidecar key `scorecard-mac.key`. Per-purpose by design — deleting one key resets only its own subsystem's provenance. The sandbox trust anchors live under the same layout but do NOT honour this variable: the sandbox-telemetry key `telemetry-mac.key` and the WSL host-consent marker `wsl-host-consent.json` ([wsl.md](wsl.md)) resolve from the passwd-database home for the current euid (`~/.local/share/raptor/`), because the variable is allowlisted into children and an env-steered anchor could be relocated by a composed environment. Deleting the key or marker still resets/revokes exactly that subsystem. |
| `XDG_CACHE_HOME` and other `XDG_*` | Allowlisted through; `fake_home` sandbox runs override `HOME` and the `XDG_*_HOME` set to a fresh directory. Sandbox calibration profiles live under `~/.cache/raptor/` (also passwd-derived — the cache feeds containment decisions, so its location ignores `HOME`/`XDG_CACHE_HOME`). |
| `OLLAMA_HOST` | See the LLM section above (re-read per access, remote hosts redacted in logs). |
| `PYTEST_CURRENT_TEST` | Detection only: suppresses the probe warm and attributes live-API leaks to test contexts. Never set manually. |
| `ASAN_OPTIONS`, `UBSAN_OPTIONS` | Written by RAPTOR into fuzzing/crash-verification child envs (sanitizer contracts); operator values are not consumed. |
| `AFL_PATH` | Read when probing for AFL++ binary-only tracers (`afl-qemu-trace`, `afl-frida-trace.so`); also set in the campaign child env (setdefault) to the resolved tracer's directory so `afl-fuzz -Q`/`-O` finds a tracer that is not adjacent to the afl-fuzz binary. |
| `CONDA_DEFAULT_ENV`, `VIRTUAL_ENV` | Read only to phrase install hints for missing tools. |
| `SEMGREP_ENABLE_VERSION_CHECK`, `SEMGREP_SEND_METRICS` | Semgrep's own phone-home switches. Force-set to off by RAPTOR in every sanitised child env so every semgrep invocation shape stays offline — the argv flags only cover subcommands that accept them; operator values do not reach those children. The test conftest only *defaults* them off, so an ambient value survives in the test session's own process. |
| `RUNNER_TEMP` | GitHub Actions runner scratch directory; the sandbox feature-matrix harness defaults its results base under it (see `RAPTOR_MATRIX_RESULTS` in Core runtime). |
| `GIT_AUTHOR_NAME`, `GIT_AUTHOR_EMAIL`, `GIT_COMMITTER_NAME`, `GIT_COMMITTER_EMAIL` | Pinned by RAPTOR in child envs for internal git operations (deterministic identity); operator values are not consumed. |
| `GOPATH`, `GOCACHE`, `TMPDIR` | Redirected by RAPTOR into per-run scratch space when spawning build/tool children (Go builds in cvefix/dark-verify, the run-scoped `TMPDIR` in `core.run.scratch`) so untrusted builds cannot write into the operator's real caches. |
| `CARGO_HOME` | Honoured (with the standard `~/.cargo` default) when locating the Rust toolchain for corpus builds; also on the dangerous-env scan list for target-repo settings. |
| `DOCKER_CONFIG` | Honoured when locating registry credentials for OCI auth (`core.oci.auth`), standard `~/.docker` default. |
| `GEM_HOME` | Sandboxed Ruby inspection uses a private directory under its disposable HOME. Ambient overrides are not inherited. |
| `GEM_PATH` | Sandboxed Ruby inspection supplies discovered tool-library roots. Declare a custom gem root with `--sandbox-tool-path`; target settings and ambient overrides cannot widen these reads. |
| `JAVA_HOME` | JDK home used when resolving Java tools. RAPTOR passes the selected JDK home explicitly to JVM children such as Jazzer and Joern; target-repository settings cannot supply this executable-search override. |
| `GRADLE_USER_HOME` | Gradle configuration and cache home, including init scripts and repository settings. Jazzer uses a per-run Gradle home; SCA resolution consults Gradle configuration/cache metadata. |
| `RUSTUP_HOME` | Rust toolchain home (normally `~/.rustup`). Toolchain discovery resolves it and passes the selected home explicitly to Rust build children. |
| `LC_ALL` | Standard locale override. RAPTOR forces `C` for deterministic tool-output parsing and launcher byte checks where required. |
| `TZ` | Standard time-zone setting retained by the relevant sanitized child environments for date/time-handling tools. |
| `NO_COLOR` | The informal [no-color.org](https://no-color.org/) standard: any non-empty value disables ANSI colour in RAPTOR's own terminal output (currently the `/project` CLI status colouring). `TERM=dumb` has the same effect, and colour is only emitted on a TTY in the first place. |


## Test-suite and CI knobs

Read only by the test infrastructure (root `conftest.py`, per-suite
gates) — no production code path consults them, with one narrow
exception: the two launcher message-shape fixtures at the end of the
table are read by `bin/raptor` so the WSL PATH-drop aggregation is
testable off-WSL, and by construction they can only change how a
warning is grouped, never whether an entry is dropped. Everything
here changes what a pytest run does, so anyone debugging CI needs
them. The workflow files under `.github/workflows/` are the
reference for what each CI tier sets.

| Variable | Default | Purpose |
|----------|---------|---------|
| `RAPTOR_PYTEST_NO_MOUNT_NAMESPACE` | unset | Test-only flag for hosts without mount namespaces. Leave unset outside CI. |
| `RAPTOR_PYTEST_FRESH_REPORTS` | unset | Report path for an isolated test. Leave unset. |
| `RAPTOR_PYTEST_FRESH_ABSENT_CONFIG` | unset | Marks a test that requires an absent models configuration. Leave unset. |
| `RAPTOR_PYTEST_PROGRESS` | unset | Progress file for supervised test runs. Leave unset outside the test runner. |
| `RAPTOR_TEST_LIVE_LLM` | unset | Set to exactly `1` to allow live model calls during tests. Charges may apply. By default, pytest blocks Python connections to known provider hosts and sets `RAPTOR_CC_TRANSPORT_DISABLED=1` for the session and its subprocesses. |
| `RAPTOR_CGROUP_ACCEPTANCE` | unset | Set to `1` to run native session-cleanup acceptance tests in a disposable delegated cgroup. Missing delegation fails the opted-in check; ordinary CI does not require a user service manager. Registered as the manual `delegated-cgroup` native family in `.github/sandbox-wrapper-tests.json`: run `python3 .github/scripts/run_sandbox_wrapper_tests.py --lane native --family delegated-cgroup --include-manual --report-dir <dir>` inside `systemd-run --user --scope -p Delegate=yes`, which sets the variable for you. |
| `RAPTOR_INSTALL_PROTECTION_ACCEPTANCE` | unset | Set to `1` to run native Linux installation-protection acceptance checks. Requested acceptance fails if required namespaces or mount support are unavailable. Exercised in CI by the `install-protection` native family in `.github/sandbox-wrapper-tests.json` (sandbox-wrapper acceptance lane), which sets the variable itself. |
| `RAPTOR_MAX_TEST_SECONDS` | unset = guard off | Per-test wallclock budget (seconds) for the slow-test guard: a test whose SETUP or CALL phase exceeds it is flagged and the session fails at the end naming the offenders (tests still run to completion — the signal is "this test got slow", not "killed mid-run"). Overruns of *half* the budget get a warn listing only. The default-tier CI matrix sets it; nightly (legitimately slow `slow`/`integration` tests) and local runs leave it unset. |
| `RAPTOR_MAX_SESSION_SECONDS` | unset = guard off | Per-tier aggregate wallclock tripwire, companion to the per-test guard: catches suite-wide drift no single test explains. Flags at session end, never kills; workflows set it to the tier's measured baseline plus headroom. |
| `RAPTOR_RANDOMISE_TESTS` | unset | Randomises collected test order so order-dependent failures surface early (no plugin needed). Scope-grouped shuffle: module order, then class-bucket order per module, then items per bucket — bounds expensive module/class fixtures to one setup per session. A numeric value is the seed; any other value hashes to one. Deterministic per seed, and the seed prints in the terminal header for reproduction. |
| `RAPTOR_TEST_EMULATE_PLATFORM` | unset | Exactly `darwin` runs the pytest session with `sys.platform` patched to `darwin` before collection, pytest's basetemp relocated under a darwin-shaped `/private/var/folders` path, and every `darwin_native`/`linux_native`-marked test deselected (emulation never stacks on real kernel behaviour; the markers declare a real-kernel binding). Catches Linux-authored assertions against platform-resolved values in the Linux CI lane. Any other value is a hard error. In-process only — subprocess children observe the real platform. |
| `RAPTOR_REQUIRE_AUDIT_TESTS` | unset | Exactly `1` converts the audit-suite prerequisite skips into one loud failure naming each missing prereq (`core/sandbox/tests/test_audit_skip_budget.py`). For CI jobs asserting "audit tests must run on this host"; unset, the audit tests keep skipping silently when prereqs are absent. |
| `RAPTOR_SKIP_PROXY_TESTS` | unset | Exactly `1` skips the sandbox proxy/lane test modules — for hosts whose network posture breaks loopback-proxy tests. |
| `RAPTOR_BEDROCK_E2E_MODEL` | `claude-haiku-4-5` | Model pin for the credential-gated live Bedrock e2e suites (`core/llm/tests/test_bedrock_e2e.py`, `test_bedrock_live_features.py`; both auto-skip without Bedrock credentials in env). Bare RAPTOR names gain the `anthropic.` provider segment; IDs already carrying one pass verbatim. |
| `RAPTOR_BEDROCK_E2E_RUNTIME_MODEL` | derived | Full model ID override for the live suite's runtime-API leg, which needs a Cross-Region Inference Profile ID; unset, the regional prefix (`us.`/`eu.`/`apac.`/`au.`) is derived from `AWS_REGION`. |
| `RAPTOR_BEDROCK_E2E_APIS` | `mantle,runtime` | Which Bedrock HTTP surfaces the live feature suite exercises: `mantle`, `runtime`, or both. |
| `RAPTOR_TEST_PROC_VERSION` | `/proc/version` | Launcher test fixture: file the PATH-scrub's WSL kernel-identity check reads when deciding whether to aggregate world-writable interop-mount drops into one summary line. Message shape only — the drop decision is identical either way. |
| `RAPTOR_TEST_INTEROP_ROOT` | `/mnt` | Launcher test fixture: path prefix treated as the Windows-interop automount root by the same PATH-drop aggregation. Message shape only, same guarantee. |

Leave `RAPTOR_GIT_AMBIENT_ENV`, `RAPTOR_EGRESS_LEAK_DIR` and
`PYTEST_XDIST_WORKER` unset. The test runner manages the first two.
The pytest-xdist plugin sets the last one to identify a worker.

Fixture sentinels (`RAPTOR_TEST_*` and similar names that exist only
as test data, with no behavioural contract to document) are tracked in
the machine inventory but deliberately not documented; run
`python3 .github/scripts/check_env_docs.py --list test-only` for the
current list.


## Internal plumbing — do not set

Set by RAPTOR (launcher, sandbox, dispatcher, setup scripts) for its
own children. Documented so child environments are explicable;
setting them manually either does nothing or weakens a boundary.

| Variable | Set by | Purpose |
|----------|--------|---------|
| `CARGO_NET_OFFLINE` | CargoFuzz runner | Set to `true` for offline builds; required dependencies must already be cached. |
| `CARGO_TARGET_DIR` | CargoFuzz runner, Rust binary-oracle corpus builder | Redirects Cargo build artifacts into the run or fixture build directory. |
| `RUST_BACKTRACE` | CargoFuzz runner | Set to `1` so panic output includes stack frames used to identify findings. |
| `YARN_ENABLE_SCRIPTS` | SCA Yarn resolver | Set to `false` to disable package lifecycle scripts during resolution. |
| `YARN_IGNORE_PATH` | SCA Yarn resolver | Set to `1` so that Yarn does not start another program named by a project's `yarn-path`. |
| `RAPTOR_FRIDA_RUNDIR_NONCE` | Frida active runner | Nonce matching the child helper's run-directory announcement to its parent invocation; the helper unsets it after the handoff. |
| `RAPTOR_GCOV_OUT` | Coverage collector | Output path used by the child shell wrapper to capture gcov output. |
| `RAPTOR_PROJECT_PIN_THREADED` | Project-dispatch harness | Set to `1` when forwarding a project selection to a child, distinguishing an inherited selection from an operator-supplied `--project`. |
| `_RAPTOR_LEFT_OUT` | Set by RAPTOR | The folders and variables that the last cleaning of `PATH` left out because they belong to the scanned project. Only shown in the messages about missing dependencies and an unsupported Python; it allows nothing. |
| `_RAPTOR_DEP_CHECK` | Process initialization override | Exact value `0` suppresses the startup dependency-presence check; unset defaults to checking outside CI. Private startup override; it does not install missing dependencies. |
| `_RAPTOR_LAUNCH_METADATA` | Launcher | Path to launcher-owned metadata used for protected launches and scratch/session setup. Caller-supplied values are discarded before launch setup. Not passed into a sandbox. |
| `_RAPTOR_SCRATCH_AUTH` | Launcher and scratch/session helpers | Private authorization packet for launcher-created scratch/session state. Caller-supplied values are discarded; do not publish packet contents. Not passed into a sandbox: a sandboxed agent child uses the temporary folder of its sandbox. |
| `_RAPTOR_SEATBELT_EGRESS_PROXY` | Sandbox spawn layer | Parent egress-proxy address used by RAPTOR HTTP clients in restricted macOS children. Inbound caller values are dropped before the trusted handoff. |
| `RAPTOR_DIR` | `bin/raptor` (exported after symlink resolution) | Installation root; RAPTOR's own children derive libexec/tool paths. `get_safe_env()` **re-pins** it to the current tree so a multi-checkout operator's ambient value cannot cross-import trees. The only value ever added to `sys.path`. Stripped from EVERY sandboxed target env by default (member of `TARGET_ENV_STRIP_SET`) — the checkout path is a pure "inside RAPTOR" tell; only keep-trust dispatch children retain it. |
| `RAPTOR_CALLER_DIR` | `bin/raptor` | Operator's `$PWD` at launch; default-target resolution for commands run without a path. Refuses control bytes. |
| `_RAPTOR_TRUSTED` | `bin/raptor`, sandbox shims | Trust marker: `libexec/` scripts exit 2 unless it or `CLAUDECODE` is present. Stripped from target-bound envs BY DEFAULT at the sandbox env chokepoint (`TARGET_ENV_STRIP_SET` — trust markers + the session credential; the keep-trust skill dispatch is the only exception) so target-spawned processes cannot invoke libexec as trusted callers. Power users may set `_RAPTOR_TRUSTED=1` to drive libexec scripts directly — with the understanding that it bypasses the dispatch guard. |
| `CLAUDECODE` | Claude Code | Same trust-marker role, set by the harness for its child processes; allowlisted, stripped from untrusted targets. |
| `_RAPTOR_KEEP_TRUST_MARKERS` | legacy in-band key (no writer) | Carried NO authority even before the unshare-CLI lane was deleted (the keep decision travels as the sanctioned call kwarg); still defensively stripped from every target-bound env. |
| `_RAPTOR_ENV_RESTORE` | `core/sandbox/_env_quarantine` (launcher-bound envs only) | JSON payload of quarantined loader variables (`LD_*`/`DYLD_*`/`GCONV_PATH`/`GLIBC_TUNABLES`) so they never load code into the trusted launcher chain; the seatbelt shim pops it and re-applies the pairs at target exec. RAPTOR-minted: a caller-supplied copy is dropped, never merged, and never reaches a child. |
| `_RAPTOR_STATUS_FD` | sandbox spawn | fd where the seatbelt shim writes one readiness byte after the profile applies — absence fails loud ("sandbox did not engage"). |
| `_RAPTOR_DEATH_FD` | macOS seatbelt spawn | Read end of a liveness pipe; orchestrator death (even SIGKILL) closes it and the watcher shim kills the sandbox process group — no leaked process trees. (The Linux spawn backend passes its death pipe as an inherited fd, not via env.) |
| `_RAPTOR_GRANT_PINS` | sandbox spawn | Grant-path identity pins (path + dev/ino JSON) for the macOS seatbelt watcher shim; a granted directory swapped mid-run (symlink/rename) is detected and the sandbox tree killed. Minted only by the spawn layer (caller-env copies are dropped) and stripped before the target runs. |
| `RAPTOR_LLM_SOCKET`, `RAPTOR_LLM_TOKEN_FD` | `spawn_worker()` / dispatcher lifecycle | Credential-isolation dispatcher route: UDS path + fd carrying a one-shot worker auth token (fd passed via `pass_fds`). Never set manually — a socket path without its freshly allocated token fd is a broken route; presence of the socket var is itself a "dispatcher exists" signal. |
| `RAPTOR_LLM_QUIET` | `raptor-llm-ask` | Suppresses the run-end scorecard summary line for pipeable output (any non-empty value). |
| `RAPTOR_PARENT_WATCHDOG` | spawn chokepoints for detached long-lived children (`raptor_agentic.py` → scanner) | Opt-in for `core.run.parent_liveness`: the child polls `getppid()` and SIGKILLs its own process group when its spawner dies, so a SIGKILLed/OOM-killed orchestrator cannot strand a detached (`start_new_session`) analysis tree. Value is the spawner's pid (detects a parent lost inside the spawn window) or `1`. Never set manually and never set on deliberately-detached runs — the variable asserts the child leads its own process group and must not outlive its spawner. Not in `SAFE_ENV_ALLOWLIST`, so grandchildren never inherit it. |
| `RAPTOR_COORD_FROM_LAUNCHER` | privileged coord launcher | Marks "namespace setup already done" on the re-exec path of the netns coordinator. |
| `RAPTOR_COORD_REEXEC_GUARD` | netns coordinator | Breaks infinite re-exec loops; re-entry with the guard but without the launcher marker exits 2 with a structured error. |
| `RAPTOR_TRAJECTORY_DIR` | `raptor-cve-diff`, `raptor-understand` shims | Enables trajectory persistence into the run's output dir; the shims deliberately override any pre-set value. Unset → no-op; write failures warn only. |
| `RAPTOR_SAGE_BOOT_CAPTURE` | `raptor-sage-setup` (capture pipeline only) | Sanctioned guard bypass in `libexec/raptor-sage-mcp`: the setup probe that CREATES the boot-payload stamp must not run through `raptor-sage-mcp-guard` (it would record the guard's own no-stamp warning text and every real session would mismatch forever). The variable alone never arms the bypass — its value must match a fresh random nonce file `raptor-sage-setup` writes under `.sage/` immediately before the probe and deletes after, so ambient env (e.g. an `.mcp.json` env map) cannot disable the guard. Setting it manually does nothing but print a notice. |
| `OUTPUT_DIR`, `R2_TARGET_DIR` | callers of the sandboxed wrappers | Env contract of `libexec/raptor-run-sandboxed` (writable dir, fail-closed validation; the `--output-dir` flag takes precedence and the session run ledger's live run is the last-resort fallback — dispatched agent shells don't persist exports) and `libexec/raptor-r2-sandboxed` (scratch dir + read-only binary parent, set by `packages/binary_analysis/radare2_understand`). |
| `TARGET` | `packages/llm_analysis/exploit_verify` | Path of the binary under attack, exported to compiled/generated PoC scripts — PoCs must reference `$TARGET`, not hard-coded paths. |
| `SAGE_ENABLED` | `raptor-sage-setup` | Written as `true` into `.claude/settings.local.json`, which switches SAGE on in sessions and in the commands of `raptor.py`. From you it counts as well, from a scanned project it does not. Default `false`, canonical boolean spellings via `core.config.env_flag` (`1`/`true`/`yes`/`on`, case-insensitive; unrecognised values warn and keep the default). Removed by teardown. |
| `SAGE_IDENTITY_PATH`, `SAGE_PROJECT`, `SAGE_PROVIDER` | `raptor-sage-setup` → `.mcp.json` | Agent identity/namespace for the SAGE MCP wrapper (container-internal defaults). |
| `SAGE_EMBED_DIM` | `raptor-sage-setup` | Compose-time embedding dimension (default 768); no Python reads it at runtime — pairs with `SAGE_EMBED_MODEL` before setup. |

Child-env transport with no table row of its own: `_JAVA_OPTIONS`
(the Joern server child env pins `-Djava.io.tmpdir` to a run-scoped
scratch dir — unlike a launcher argv flag it reaches every JVM the
launcher shell nests; also on the dangerous-env scan list), and the
sandbox feature-matrix harness's driver→lane plumbing (`SXV_LANE`,
`SXV_TIER`, `SXV_REQHASH_MATCH`, `SXV_UNMASK`, `SXV_SG_REEXEC`,
`MATRIX_PY`, plus `run-matrix.sh`'s own script-to-container
transport: `LANE`, `LANES`, `LANE_ARR`, `LANE_OPTS`, `LANE_TIMEOUT`,
`TIER`, `TIERV`, `IMG`, `IMAGES`, `IMAGE_SEL`, `DUR`, `REF`, `REPO`,
`RESULTS_BASE`, `SKIP_BUILD`, `PY_VERSION`). The harness's operator
knobs are `RAPTOR_MATRIX_RESULTS` / `RAPTOR_MATRIX_APT_MIRROR` in
the Core runtime section.

Namespace look-alikes that are **not** environment variables: grep
also surfaces `RAPTOR_GD_*` / `RAPTOR_FLOW_*` (Joern guard-dominance
and flow-verification stdout sentinels, `core/audit/joern_verify.py`),
`RAPTOR_BATCH_*` (pip-resolver batch-output markers,
`packages/sca/resolvers/pip.py`), `RAPTOR_STUDY_PROBE` (compile-probe
static-assert marker, `core/audit/compile_probe.py`) and the
`RAPTOR_HELPERS_TEST` / `RAPTOR_GIDMAP_MAX_TRIPLES` C compile-time
macros (`core/sandbox/helpers/`). These are output-stream sentinel
strings or preprocessor symbols; none is read from a process
environment, so none belongs in the tables above.


The inventory also detects shell-local names: `BUILD_ONLY` is initialized
by the sandbox feature-matrix script and set by its `--build-only` flag;
`CHECK_TARGET` is computed by `bin/raptor` for the target trust check.
Neither is an environment configuration interface.

## Policy tables

Declared in `core/config/__init__.py`; the code is the source of
truth for membership — these tables are enforced at every subprocess
seam and scanned for drift.

- **`SAFE_ENV_ALLOWLIST` + `SAFE_ENV_PREFIXES`** — the primary,
  default-deny subprocess filter (`get_safe_env()`): only ~30 named
  variables (`PATH`, `HOME`, `USER`, `LOGNAME`, `PWD`, locale/terminal — `LANG`,
  `TERM` —, the `XDG_*` set, `DEBIAN_FRONTEND`, `PYTHONUNBUFFERED`,
  trust markers, `RAPTOR_OUT_DIR`/`RAPTOR_DIR`/`RAPTOR_TARGET_KIND`)
  plus the `LC_*` prefix survive. Unknown variables never flow to
  children.
- **`DANGEROUS_ENV_VARS`** — belt-and-braces blocklist overlaying the
  allowlist and the authoritative reference for scanning untrusted
  repo content: shell-eval vectors (`BASH_ENV`, `PAGER`, `EDITOR`,
  `VISUAL`, `IFS`, ...),
  loader redirection (`LD_PRELOAD`, `DYLD_*`), glibc data-module
  hijacks (`GCONV_PATH`, `LOCPATH`, ...), Python injection
  (`PYTHONPATH`, `PYTHONUSERBASE`, ...), tool auto-load vectors.
- **`PROXY_ENV_VARS`** — both cases of the proxy family; stripped by
  default, preserved + normalised on opt-in (see above).
- **`GIT_ENV_VARS`** — git-config isolation applied to *every*
  sanitised subprocess env: `GIT_TERMINAL_PROMPT=0`,
  `GIT_ASKPASS=/usr/bin/true`,
  `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_SYSTEM=/dev/null`,
  `GIT_CONFIG_NOSYSTEM=1` — operator gitconfig (gpg signing,
  credential helpers, fsmonitor) never influences internal git.
- **`LLM_API_KEY_VARS`**, **`LLM_ROUTING_ENV_VARS`** +
  **`LLM_ROUTING_ENV_PREFIXES`** — documented in their sections above.

Test-infrastructure knobs and fixture sentinels are covered in
"Test-suite and CI knobs" above.
