# Configuration

[Documentation index](README.md)

Use `models.json` to choose LLM providers and models, `tuning.json` to set
resource limits, and environment variables for runtime overrides. Start with
the relevant section below; each setting has its own precedence rules.

**Related documentation:**
[LLM Providers](llm.md) |
[Model broker registry](model-brokers.md) |
[Sandbox](sandbox.md) |
[Dependencies](dependencies.md)

**On this page:**

- [LLM and model configuration](#llm-and-model-configuration)
- [tuning.json — resource tuning](#tuningjson--resource-tuning)
- [Environment variables](#environment-variables)
- [Sandbox calibration cache](#sandbox-calibration-cache)

## LLM and model configuration

See [LLM Providers](llm.md) — covers `models.json` format and location,
provider API keys, model selection, budget cap (`--max-cost-usd`), and
cost tracking.


## tuning.json — resource tuning

**Path:** `tuning.json` in the RAPTOR repo root.

Hardware-aware resource limits. Values of `"auto"` are resolved at runtime
based on system hardware.

| Field | Default | Description |
|-------|---------|-------------|
| `codeql_enabled` | `true` | Master toggle for CodeQL |
| `codeql_ram_mb` | `"auto"` | RAM for CodeQL; auto = 25% system RAM, clamped 2048–16384 |
| `codeql_threads` | `"auto"` | CPUs for CodeQL; auto = all available |
| `codeql_max_disk_cache_mb` | `0` | CodeQL internal build-cache limit (`--max-disk-cache`); 0 leaves its default. Does not cap all retained database directories |
| `joern_enabled` | `true` | Master toggle for Joern CPG |
| `joern_heap_mb` | `"auto"` | JVM heap for Joern; auto = 25% system RAM, min 1024 MiB, subject to `joern_heap_ceiling_mb`. Derived values in the compressed-oops dead zone clamp to 31 GiB. Explicit heap values are not ceiling-capped. |
| `joern_heap_ceiling_mb` | `"auto"` | Ceiling on the derived heap; auto = min(25% system RAM, 65536 MiB), with a 1024 MiB floor |
| `joern_cpg_timeout_s` | `"auto"` | CPG generation timeout; auto = derived from in-scope source size at build time |
| `joern_import_timeout_s` | `"auto"` | Timeout for importing a built CPG into the Joern server; auto = derived from the serialized CPG size at import time |
| `joern_query_timeout_s` | `300` | Per-query timeout (the pre-sweep window additionally scales this by CPG size) |
| `max_llm_workers` | `"auto"` | Parallel LLM calls; an explicit number overrides RPM/posture/Claude Code auto ceilings, but remains clamped to 1–32 and to `RAPTOR_LOCAL_MAX_WORKERS` for a local primary (default 2) |
| `llm_account_posture` | `"shared"` | Who else spends the LLM account: `shared` keeps the fair-share auto ceilings; `solo` asserts the account belongs to this host's runs and raises the account-contention (Bedrock) ceiling. Profiles own it: `max` writes `solo`, `balanced`/`default` write `shared`. Unrecognised values warn and read as `shared` |
| `throttle_cooldown_s` | `30` | Cooldown after an LLM rate-limit response |
| `default_max_cost_usd` | `"auto"` | Standing USD ceiling applied when a run configures **no** LLM cost cap anywhere; a CLI/programmatic cap always wins. `"auto"` (or any non-positive/non-numeric value) = no default — uncapped runs print a warning banner instead |
| `semgrep_jobs` | `1` | Positive native job count per Semgrep process. Parallel packs also respect their CPU share. Explicit `build_cmd` job arguments override this default. |
| `max_semgrep_workers` | `"auto"` | Parallel Semgrep packs; auto = half CPUs. Each pack's `--jobs` is divided so concurrent packs share the host instead of each claiming every core |
| `max_codeql_workers` | `"auto"` | Parallel CodeQL DB builds/analyses; auto = half CPUs, capped at 8 and RAM-limited. Per-invocation `-j` is divided between concurrent builds when `codeql_threads` is auto; an explicit numeric `codeql_threads` is never second-guessed |
| `max_fuzz_parallel` | `"auto"` | AFL++ parallel instances ceiling; auto = half CPUs |
| `max_inventory_workers` | `"auto"` | Tree-sitter extractor pool; auto = half CPUs, cap 8 |
| `max_json_memo_mb` | `128` | Budget in MiB per in-memory JSON cache. The cache drops the least recently used entries first but keeps the newest entry even if it exceeds the budget. This does not limit total process memory. |
| `sca_cache_max_mb` | `2048` | Disposable SCA disk-cache budget in MiB, including stress checkouts; 0 disables automatic cleanup |
| `sca_stress_cache_max_mb` | `512` | Idle stress-checkout sub-budget in MiB; 0 removes all idle checkouts during maintenance |

Inspect resolved values with `/tune`. `/tune max`, `/tune balanced`, and
`/tune default` rewrite resource settings; `max` also selects the `solo`
LLM account posture. Unknown keys warn and are ignored.

SCA disk budgets are soft: periodic maintenance runs between online scans,
while active scans can temporarily exceed them. See [SCA cache cleanup](sca.md#cache-cleanup).


## Policy file

With a policy file you ask for more protection once, and it holds for every
RAPTOR command and session. There are two places. Both are optional:

| File | Applies to |
|---|---|
| `/etc/raptor/policy.toml` | Everyone on the computer. If it belongs to root, programs running as you, such as an AI agent, cannot change it. |
| `~/.config/raptor/policy.toml` | You. Programs running as you can change it. |

```toml
[protection]
minimum_sandbox = "full"
protect_install = true
```

| Name | Effect |
|---|---|
| `minimum_sandbox = "full"` | Code from a scanned project runs in the [full sandbox](sandbox.md#containment-floor) or not at all. Refused are `--no-sandbox`, `--sandbox` with anything but `full` or `strict`, a weaker `--sandbox-floor`, `--audit`, `--allow-unsandboxed-chromium`, and `--unsafe-attach` of `/frida` and `/binary`. `RAPTOR_ALLOW_DEGRADED_UNTRUSTED`, `RAPTOR_ALLOW_UNSANDBOXED_TOOLS`, a weaker project setting `sandbox-floor` and a saved WSL consent are ignored. |
| `protect_install = true` | `raptor` starts every session with [`--protect-install`](installation-protection.md) (Linux). |
| `air_gap = true` | RAPTOR makes no connection that leaves the computer, and starts no Claude Code or Codex session: [air gap mode](air-gap.md). |

`raptor-sandbox-observe`, which runs a program to record what it does, keeps its
own limits under `minimum_sandbox`.

A policy file can only ask for more protection. If one of the two files asks for
something, the other cannot take it back. An unknown name, a wrong value or a file
that cannot be read stops RAPTOR, and the message names the file and, where there is
one, the line. Only `raptor cleanup` still works then.
`raptor doctor` lists what the files ask for.


## Environment variables

The canonical, drift-checked registry of every environment variable —
operator knobs, provider credentials, the LLM routing family, proxy
behavior, and the internal plumbing RAPTOR sets for its own children —
is [Environment Variables](environment.md).


## Sandbox calibration cache

**Path:** `~/.cache/raptor/sandbox-profiles/`

Auto-calibration profiles for external binaries (CodeQL, pip, etc.). Cache
key is `sha256(realpath(binary)) + env_signature`. Clear one entry or all:

```bash
libexec/raptor-sandbox-calibrate --bin <path> --clear
libexec/raptor-sandbox-calibrate --clear-all
```

### Scanner address space and native stacks

Sandboxed tool limits come from `~/.config/raptor/sandbox.json`.
`memory_mb` bounds virtual address space, not resident RAM; `0` leaves it
inherited. `stack_mb` sets a native per-thread hard stack ceiling; `0`
preserves inherited stack limits. Semgrep uses 64 MiB when `stack_mb` is
absent; other callers retain their existing behavior. A tighter inherited
hard limit always wins. A requested stack cap that cannot apply refuses
execution. Existing per-call `limits` overrides retain precedence.
On macOS, a finite inherited soft stack limit also bounds the requested
hard cap; RAPTOR does not attempt to enlarge the usable stack.
Some macOS Python framework builds cannot change stack limits at runtime.
If the runtime rejects a requested cap, RAPTOR refuses execution rather
than silently proceeding with different limits.

For an ASAN-free scanner workload, for example:

```json
{"memory_mb": 2048, "stack_mb": 64}
```

Do not apply a finite address-space cap to ASAN workloads. External
launch limits also constrain children: setting 2048 here cannot raise an
inherited 1024 MiB hard address-space limit. Semgrep's Python launcher can
otherwise request a roughly 1 GB native stack, starving threads under a
small address-space cap even when resident memory is low. Control
`semgrep_jobs` in `tuning.json` separately from `max_semgrep_workers`,
which limits simultaneous packs. Restart a running session after changing
resource configuration so the new values are loaded.
