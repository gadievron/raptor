# Environment variables for developers

[Documentation index](README.md) | [Environment Variable Reference](environment.md)

This page lists the variables for development and tests, and those that
RAPTOR sets itself. Settings for users are on the
[user page](environment.md). When a change introduces a variable, add its
row to one of the two pages in the same change. A daily CI check
(`.github/scripts/check_env_docs.py`) reads both pages. It fails if a
setting is missing or if a listed variable no longer exists in the code.

**On this page:**

- [Core runtime](#core-runtime)
- [Analysis pipeline](#analysis-pipeline)
- [Test-suite and CI knobs](#test-suite-and-ci-knobs)
- [Internal plumbing — do not set](#internal-plumbing--do-not-set)
- [Policy tables](#policy-tables)

## Core runtime

| Variable | Default | Purpose |
|----------|---------|---------|
| `PYTHONPYCACHEPREFIX` | Python's default | Protected launches ignore inherited cache-prefix overrides and prepare trusted installation bytecode before making the installation read-only. Runtime imports reuse those caches. |
| `PYTHONDONTWRITEBYTECODE` | Python's default | Protected launches set this after preparing source-checked bytecode, preventing attempted writes during runtime imports. |
| `RAPTOR_INSTALL_PROTECTED` | unset | Launcher marker for an explicitly protected session. Routes default CodeQL databases and the startup banner into writable output. Setting it does not enable kernel protection; use `bin/raptor --protect-install`. |
| `RAPTOR_RUN_FOLDER` | set by `raptor.py` | Run folder for the program that it starts, which records there the connections that RAPTOR itself makes. Ignored if the folder is no run. |
| `RAPTOR_SESSION_PID` | set by `bin/raptor` | Launcher-set session identity. Never set manually; stripped from target environments. [Details](#raptor_session_pid-details). |
| `RAPTOR_SESSION_TARGET` | unset | Launcher-resolved initial target for session-title display. Used only for projectless naming when no witnessed session run supplies a target; never project or execution authority. |
| `RAPTOR_SESSION_TOKEN` | set by `bin/raptor` | The launcher-minted random token paired with `RAPTOR_SESSION_PID` — makes the env credential unforgeable against env injection (an attacker able to write the 0700 registry already owns every project file, so the pair grants nothing new). Same strip rule: target code never sees it. |
| `_RAPTOR_SERVICE_TMP_BASE` | captured by the launcher | Original operator-selected temporary base for service IPC. macOS uses compact socket directories there when nested session paths exceed Unix-socket limits. Internal bookkeeping; stripped from target environments. Choose the base with RAPTOR_WORK_DIR or TMPDIR before launch. |
| `_RAPTOR_JOERN_TMP_BASE` | captured by the launcher | Preserves the original scratch base for service-owned Joern files before session TMPDIR is created. Internal bookkeeping, stripped from target environments; set RAPTOR_WORK_DIR or TMPDIR before launching RAPTOR to choose the base. |

### `RAPTOR_SESSION_PID` details

The launcher session's PID — one half of the session identity credential that lets deep
children (skill dispatches, nested `claude -p` subagents, PID-namespace-blind helpers)
resolve this session's project binding in `~/.local/share/raptor/sessions.d/`.

Validated on every read: digits, the paired token must match the 0700 registry entry
(constant-time compare), and the entry's identity stamp (starttime + boot_id + pidns)
must match the live process — a recycled or guessed PID resolves nothing.

Never set it by hand; stripped from every target-bound sandbox env
(`TARGET_ENV_STRIP_SET`).

## Analysis pipeline

| Variable | Default | Purpose |
|----------|---------|---------|
| `RAPTOR_SANITIZER_CUT_AUDIT_DIR` | unset | Run directory where the value-bound gate writes its `suppressions.jsonl` audit records. Set by the pipeline for its own workers (internal transport, like the resolved `RAPTOR_SANITIZER_CUT` re-export); ignored when the gate is off. |

Internal transport, not knobs: `CVE_ENV_OUTPUT_ROOT` (artifact output
root; `bin/cve-env` / `libexec/raptor-cve-env` wire it to raptor's
`out/` tree before the package loads) and `CVE_ENV_AGENT_BACKEND` (set
per run by the A/B bench harness). The compose launcher similarly sets
`DOCKER_DEFAULT_PLATFORM` in the child environment it builds for
`docker compose` (platform pinning survives the env allowlist).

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
| `RAPTOR_SCORECARD_TEST_FLUSH` | unset | Test-harness escape hatch. Under pytest the process-exit scorecard flush is suppressed (per-test isolation is torn down before atexit; flushing would corrupt real reliability data with mock usage). Any non-empty value opts the atexit flush back in — for tests exercising that path against an isolated `RAPTOR_SCORECARD_PATH`. No effect outside pytest. |
| `RAPTOR_LLM_BREAKER_TEST` | unset | Test-harness escape hatch. Under pytest the process-wide breaker is inert (the suite deliberately drives failure streams that would trip it across tests). Any non-empty value opts it back in — for tests exercising the breaker end-to-end against their own installed instance. No effect outside pytest. |
| `RAPTOR_PYTEST_NO_MOUNT_NAMESPACE` | unset | Test-only flag for hosts without mount namespaces. Leave unset outside CI. |
| `RAPTOR_PYTEST_FRESH_REPORTS` | unset | Report path for an isolated test. Leave unset. |
| `RAPTOR_PYTEST_FRESH_ABSENT_CONFIG` | unset | Marks a test that requires an absent models configuration. Leave unset. |
| `RAPTOR_PYTEST_DEFAULT_MODELS` | unset | Process and path of the empty models configuration that a test run made for itself. Leave unset. |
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
the [Core runtime section](environment.md#core-runtime).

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
  default, preserved + normalised on opt-in (see [Proxy family](environment.md#proxy-family-http_proxy-https_proxy-no_proxy-all_proxy)).
- **`GIT_ENV_VARS`** — git-config isolation applied to *every*
  sanitised subprocess env: `GIT_TERMINAL_PROMPT=0`,
  `GIT_ASKPASS=/usr/bin/true`,
  `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_CONFIG_SYSTEM=/dev/null`,
  `GIT_CONFIG_NOSYSTEM=1` — operator gitconfig (gpg signing,
  credential helpers, fsmonitor) never influences internal git.
- **`LLM_API_KEY_VARS`**, **`LLM_ROUTING_ENV_VARS`** +
  **`LLM_ROUTING_ENV_PREFIXES`** — documented under [Provider credentials](environment.md#provider-credentials-llm_api_key_vars) and [Transport routing family](environment.md#transport-routing-family-llm_routing_env_vars).

Test-infrastructure knobs and fixture sentinels are covered in
"Test-suite and CI knobs" above.
