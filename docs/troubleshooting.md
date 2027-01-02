# Troubleshooting

[Documentation index](README.md)

Start with the self-test after installation or upgrades. For an active run,
use run introspection before diagnosing the failing subsystem below. Keep
the run directory and exact error message available when checking a failure.

**Related documentation:**
[Sandbox](sandbox.md) |
[Dependencies](dependencies.md) |
[LLM Providers](llm.md) |
[Static Analysis](static-analysis.md)


**On this page:**

- [Self-test](#self-test)
- [Run introspection](#run-introspection)
- [Verified outcomes](#verified-outcomes)
- [Session scratch cleanup](#session-scratch-cleanup)
- [Sandbox](#sandbox)
- [Running under endpoint security (EDR)](#running-under-endpoint-security-edr)
- [Coccinelle](#coccinelle)
- [CodeQL](#codeql)
- [LLM providers](#llm-providers)
- [Semgrep](#semgrep)
- [Fuzzing](#fuzzing)
- [Validation pipeline](#validation-pipeline)

## Self-test

After an install, upgrade, or environment change, run the smoke suite
before debugging individual commands:

```bash
libexec/raptor-self-test
```

The default tier makes **no LLM calls**: children run with a scrubbed
environment (API keys, dispatcher socket, Ollama, and the `claude` CLI
all hidden) plus an isolated `HOME`, so it never touches your real
`~/.raptor`, project registry, or caches.  Everything runs in a
temporary scratch directory that is deleted on success (kept on failure,
or with `--keep`).  It exercises the command surface end to end:
doctor, describe, scan, CodeQL scan-only, SCA, agentic (no-LLM paths),
fuzz plan-only, exploit feasibility, project and run lifecycle,
annotate, diagram, review, coverage, and the audit mechanical sweep.

Two opt-in tiers extend it:

| Flag | Adds |
|------|------|
| `--with-llm` | Budget-capped LLM runs (`/audit`, `/agentic` analysis, `/ask`); default total under ~$2, tunable with `--max-llm-cost` and `--model` |
| `--deep` | Long-running mechanical extras (binary-oracle end-to-end) |

Other useful flags: `--list` (show cases), `--only <substr>` (filter,
repeatable), `--json <file>` (machine-readable results),
`--timeout <seconds>` (per-case cap).  Exit codes: 0 all selected cases
passed or were skipped, 1 any failure, 2 usage error.  Run it from a
RAPTOR session (or with the libexec trust marker set, as for any
libexec script).


## Run introspection

To diagnose a run that looks stuck, slow, or expensive, point the
read-only status viewer at it — it reads existing artifacts only and
is safe against an in-flight run:

```bash
libexec/raptor-run-status <run-dir>       # one run
libexec/raptor-run-status --project       # every run of the active project
```

It shows the lifecycle status, heartbeat age (artifact mtime
freshness — stale on a `running` run means no progress), booked spend
vs the run's cap, LLM call / failed-attempt / timeout counts, breaker
trips, and the newest call class as a phase hint.  `--raw` prints the
same as JSON.  After completion, `raptor-review digest <run-dir>`
gives the ranked what-matters summary (verified findings first).


## Verified outcomes

### Outcomes verified before an upgrade show as Inconclusive

Verified-outcome records are authenticated: each producer stamps the
record with an installation-local message-authentication token when it
writes the trail, and the viewer (`libexec/raptor-verified-outcomes`)
accepts a decisive verdict (Verified / Refuted) only from records whose
token checks out. Records written by a RAPTOR version from before
outcome authentication carry no token, so after an upgrade they are
shown as Inconclusive — the summary prints one note counting them. The
same happens to trails copied in from another installation (each
installation has its own key).

This is deliberate, not data loss: an unauthenticated line in a run
directory is indistinguishable from one planted by a hostile target, so
it must not be able to assert a confirmed (or suppress-a-finding
Refuted) verdict. The records themselves remain visible and intact.

To restore verified status, re-run the validation that produced the
outcome (e.g. `/validate` on the finding, or the original `/fuzz` /
`/agentic` / `/crash-analysis` flow); newly written records are stamped
and count as verified again.


## Session scratch cleanup

`bin/raptor cleanup` removes registered launcher-session scratch with recorded
process-tree closure or prior removal authorization. It does not clear general
caches, build outputs, or unregistered temporary directories. Use
`bin/raptor cleanup --dry-run` to see eligibility and `--list` to inspect recorded
states; see `bin/raptor cleanup --help` for selection and limits.

A retained session has no recorded proof that all its users finished. A dead
launcher alone is insufficient because descendants can still use its files.
After confirming the selected session and its descendants have stopped, explicit
removal is available through `bin/raptor cleanup --session ID --force`.
Cleanup errors include a reason; resolve that condition and retry the selected
session. Previously removed records are historical receipts, not newly freed space.


## Sandbox

### Exit code 3: sandbox cannot engage

The `SandboxSetupError` includes `reason`, `instructions`, and
`setup_category` fields. `setup_category: "X"` means every isolation
layer engaged and the target's own exec failed inside the sandbox (the
errno is named in the message, e.g. `ETXTBSY` from a lingering writer)
— a per-invocation condition that is safe to retry at full isolation.
Every other category means isolation itself could not engage: RAPTOR
does not auto-degrade — if you can't fix the underlying cause,
downgrade explicitly: `--sandbox network-only` or `--sandbox none`, in
your own terminal. RAPTOR refuses both
[inside an agent session](sandbox.md#inside-an-agent-session).

### macOS: another sandbox is already running

macOS cannot start RAPTOR's sandbox inside another one. If Claude Code's own
sandbox is on, scans stop with a message that says so. Run the command in your
own terminal:

```sh
python3 raptor.py scan --repo <path>
```

Or switch Claude Code's sandbox off with `/sandbox` and keep RAPTOR's. If your
organisation manages that setting, use the terminal.

### Mount namespace on Ubuntu 24.04+

AppArmor blocks unprivileged user namespaces by default. Both are required:
```bash
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
sudo apt install uidmap
```

### Tool binary invisible inside sandbox (exit code 127)

A tool may be installed in your home folder: with pipx, `uv tool install`,
`pip install --user`, in a Python environment, or unpacked into a folder of
its own. RAPTOR finds the files that belong to it and makes only those
readable in the sandbox. Your home folder itself, folders that many programs
share, and places with login data such as `~/.ssh` stay closed. A program
that lies directly in a shared folder, for example `~/tool` or
`~/Downloads/tool`, is readable as a single file. A tool made of several
files, such as CodeQL, therefore needs a folder of its own.

Two kinds of tool still need help:

- A small script that starts another program elsewhere, or a tool that reads
  its data from a folder of its own choice. Name that folder with
  `--sandbox-tool-path <dir>`, or a single file with
  `--sandbox-readable-path <path>`, on a command that takes these options.
- A tool inside a place with login data. Install it somewhere else.

### Landlock missing / untrusted-exec refuses under WSL2

Stock WSL2 kernels ship without Landlock, so untrusted-exec runs
refuse at the default `mount-ns` floor. Three remedies — a custom
kernel with Landlock via `.wslconfig`, explicit per-run/per-project
`ns-only` containment consent (`--sandbox-floor ns-only` /
`/project set sandbox-floor ns-only`), or standing host-scoped
consent via `bin/raptor wsl-consent grant` — with recipes,
verification steps, and the drvfs mount guidance in
[wsl.md](wsl.md). Give either consent in your own terminal: RAPTOR does not
accept it from an agent session.


## Running under endpoint security (EDR)

RAPTOR is an offensive-security tool: parts of what it does are, by
design, the same actions endpoint-security products watch for. On a host
with an EDR agent you should expect alerts during normal operation, and
you should NOT silence all of them — some are the product working as
intended on code RAPTOR deliberately executes under containment.

### What RAPTOR legitimately does that EDRs flag

| Behavior | Where it comes from | Expected during |
|---|---|---|
| Unprivileged user/mount/network namespaces (`unshare`-family), tmpfs over `/tmp`, Landlock rulesets, seccomp filters | the sandbox (`core/sandbox/`) — this IS the containment layer | any sandboxed tool run |
| ptrace attach to child processes | sandbox syscall observation (`observe`, tracer) and crash analysis (rr, gdb) | `/crash-analysis`, sandbox audit modes |
| Anonymous in-memory file (`memfd`) handed to a child | sandbox audit-config channel — deliberately not an on-disk file | sandboxed runs |
| Compile-then-execute of small C/Go/script programs | dark-verify witnesses, dynamic-sweep harnesses, PoC compile/execute verification, toolchain probes (`%n`, sanitizer support) | `/audit`, `/agentic`, `/validate`, `/exploit`, `/fuzz` setup |
| Fork-server + shared-memory fuzzing, instrumented targets crashing on purpose | AFL++ / libFuzzer | `/fuzz` |
| Dynamic instrumentation / injection | Frida (opt-in) | `/frida` |
| Running the TARGET's own build scripts and binaries | build detection, binary-oracle enrichment, exploit feasibility probes | most analysis commands |

Sandboxed TARGET code is intentionally left visible to the EDR: if a
scanned repository's build script or a generated PoC does something
hostile-shaped, that is signal, not noise — for both RAPTOR and the EDR.

### One workspace prefix for RAPTOR's own artifacts

Everything RAPTOR itself writes-then-executes (witnesses, harnesses,
probe binaries, PoC stubs) is consolidated under a single family:

```
<base>/raptor-<uid>/session-<pid>-<rand>/
```

`<base>` is `RAPTOR_WORK_DIR` if set, else the operator’s `TMPDIR`, else
`/tmp` on Linux or the OS-provided private temporary directory on macOS
(see docs/environment.md). The `bin/raptor` launcher points the per-session
`TMPDIR` at the `tmp/` subdirectory there; processes started outside the launcher consolidate to the
same family via `core.run.workdir`. Setting `RAPTOR_WORK_DIR` to a
dedicated directory (e.g. `/opt/raptor-work`) gives your endpoint team
one stable, documentable path prefix.

What a path-scoped exclusion on that prefix does: stops the generic
"executed a file from a temp directory" heuristic from firing on
RAPTOR's own verification machinery — the persistent false-positive
flood. What it does NOT do: hide process behavior (namespace creation,
ptrace, network calls), silence behavioral detections on anything the
sandbox runs, or cover the scanned repository's own tree, output
directories, or the sandbox's private tmpfs views. An exclusion scoped
to file-origin heuristics on this prefix is narrow by construction.

### What NOT to exclude

Do not blanket-suppress RAPTOR's process tree or the sandbox's
execution surface. The sandbox exists because RAPTOR runs untrusted,
attacker-shaped code (target build scripts, LLM-generated harnesses,
PoCs); your EDR is a second, independent detection layer over exactly
that code. Full-tree suppression would turn a compromised scan target
into an invisible one. Keep behavioral monitoring on; scope exclusions
to file-path heuristics on the workspace prefix above.

### Expected-alert quick reference

| Alert shape (generic) | Verdict |
|---|---|
| "Execution from temp directory" on `raptor-<uid>/session-*` paths | Expected — RAPTOR verification artifact; candidate for the path-scoped exclusion |
| "Container/namespace escape technique" (unshare, setns, pivot/mount) from RAPTOR processes | Expected — sandbox construction, not escape |
| "Debugger/ptrace activity" during crash analysis or sandbox audit | Expected |
| "Suspicious script interpreter" on files under the scanned repo or sandbox view | Investigate — this is target code; treat as real until triaged |
| Anything network-shaped not going through the configured egress proxy | Investigate — RAPTOR's sandboxed children are network-denied by default |

If your EDR supports it, prefer alert *annotation* (mark as expected,
keep recording) over suppression for everything except the temp-path
heuristic on the workspace prefix.


## Coccinelle

### Version too old (need >= 1.3)

Ubuntu 22.04 and 24.04 ship 1.1.1 via `apt`, which can't parse some rules.
Install from source:
```bash
git clone https://github.com/coccinelle/coccinelle.git
cd coccinelle && ./configure && make && sudo make install
```


## CodeQL

### "Failed to download pack" through sandbox

Allowlist these hosts in your egress proxy:
`ghcr.io`, `codeload.github.com`, `objects.githubusercontent.com`,
`pkg-containers.githubusercontent.com`.

### Build timeout with fingerprint sanitisation

Host fingerprint sanitisation caps at 4 CPUs, throttling parallel builds on
larger machines. Pass `cpu_count=HOST_CPU_COUNT` (value `-1`) to preserve
the real core count.

### "JDK not found" despite being installed

`get_safe_env()` strips `JAVA_HOME` by design. Install the JDK to a
standard location (`/usr/lib/jvm/`) so auto-detection finds it, or pass
the path explicitly.


## LLM providers

### Rate limiting (HTTP 429)

RAPTOR retries with backoff and halves concurrency automatically. If it
still exhausts, the run continues with the findings it has.

### Timed-out calls

Timeout-class failures are retried once by the client (per-call
`timeout_retry_cap`, default 1); orchestrators may layer one
reduced-context retry on top. Each call's disposition is recorded in
the run's `llm-telemetry.jsonl` with its `call_class`.

### Temperature rejected (Anthropic >= 4.7)

Anthropic dropped the `temperature` parameter for reasoning-tier models.
RAPTOR handles this automatically — if you hit it anyway, the model name
wasn't recognised. Check the model identifier in `models.json`.


## Semgrep

### Registry packs unreachable

A 3-second TCP probe runs first — to `semgrep.dev:443` directly, or to
the configured HTTPS proxy when one is set (semgrep honours proxy env,
so proxy reachability is the meaningful signal there). If the probe
fails, uncached registry packs are dropped (loudly, with an operator
banner per pack); packs already in the local registry cache and local
rules still run. For airgapped deployments, pre-cache:
```bash
engine/semgrep/tools/cache-packs.py update
```

### Zero findings when findings expected

Semgrep scans git-tracked files only — check `git status` for untracked
files.


## Fuzzing

### macOS

macOS blocks AFL++'s fork server and shared memory. RAPTOR auto-routes
to the orchestrator path (libFuzzer / radare2-assisted) when AFL++ is
unusable, but for real AFL++ fuzzing use Linux.


## Validation pipeline

### Stage C hallucination

A file path doesn't exist or code doesn't match source. Stage C records
the failed sanity check on the finding (it does not change statuses);
Stage D then rules the finding out.

### Stage B stuck

After 5 attempts on a branch without progress, validation logs to
`disproven.json` and tries a different path. Check PROXIMITY to see
whether it's converging.
