# Core Concepts

[Documentation index](README.md)

How RAPTOR fits together: the two-layer model, what a run produces, how
findings move through the pipeline, and the mental model for choosing which
commands to reach for.  For the detailed file-by-file map, see
[architecture](architecture.md).  For the command surface, see
[commands](commands.md).

**Related documentation:**
[architecture](architecture.md) |
[commands](commands.md) |
[LLM providers](llm.md) |
[Python CLI](python-cli.md) |
[sandbox](sandbox.md) |
[security](security.md)


For a first run, start with [Choosing a command](#choosing-a-command).
For an existing run, use [Runs and output](#runs-and-output) and
[The finding lifecycle](#the-finding-lifecycle) to interpret its artefacts.

**On this page:**

- [Two layers](#two-layers)
- [Analysis dispatch](#analysis-dispatch)
- [Cost model](#cost-model)
- [Runs and output](#runs-and-output)
- [Projects](#projects)
- [The finding lifecycle](#the-finding-lifecycle)
- [Sandbox](#sandbox)
- [Progressive loading](#progressive-loading)
- [Model scorecard](#model-scorecard)
- [Coverage tracking](#coverage-tracking)
- [Annotations](#annotations)
- [SAGE persistent memory](#sage-persistent-memory)
- [Offline and airgapped use](#offline-and-airgapped-use)
- [Choosing a command](#choosing-a-command)
- [Source vs. binary](#source-vs-binary)

## Two layers

RAPTOR is split into an execution layer and a decision layer.

The **Python execution layer** (`raptor.py`, `packages/`, `core/`, `engine/`)
does the mechanical work: running Semgrep and CodeQL, managing subprocesses,
parsing SARIF, deduplicating findings, dispatching LLM API calls, tracking
costs, writing output files.  It does not make judgement calls.

The **Claude Code decision layer** (`.claude/`, `tiers/`, `CLAUDE.md`) makes
the calls: which findings to prioritise, how to interpret results, what the
attack scenario is, whether the exploit is realistic.  Implemented as Claude
Code skills, commands, and agents that load progressively -- the context window
only carries the expertise the current step needs.

```
Claude Code session
├── CLAUDE.md              bootstrap, routing, security rules (always loaded)
├── .claude/commands/      slash commands (/agentic, /scan, /validate, ...)
├── .claude/skills/        methodology detail (loaded on demand)
├── tiers/                 adversarial thinking, recovery, expert personas
└── .claude/agents/        specialist sub-agents (crash analysis, forensics, ...)

Python layer
├── raptor.py              unified launcher / CLI entry point
├── packages/              independent capabilities (static-analysis, codeql, sca, ...)
├── core/                  shared utilities (config, sandbox, inventory, LLM substrate, ...)
├── engine/                detection rules (Semgrep, Coccinelle, CodeQL queries)
└── libexec/               internal helper scripts
```

The split means you can run the Python layer from a CI pipeline
(`python3 raptor.py scan --repo ...`) and get structured SARIF output without
Claude Code, or run it interactively with the full agentic workflow.  See
[Python CLI](python-cli.md).


## Analysis dispatch

RAPTOR uses LLMs in two distinct roles -- it is worth knowing both before
changing the configuration.

The **orchestration model** is always Claude Code.  The skills, commands, and
decision logic all execute inside a Claude Code session.  Change it with Claude
Code's `--model` flag or the `/model` command.

The **analysis dispatch model** is the LLM that analyses individual
vulnerability findings (Stages A--F).  This is a separate call path and can be
any [supported provider](llm.md): Anthropic, OpenAI, Gemini, Mistral, Bedrock,
Ollama, or Claude Code itself as a fallback.  Configure it in
`~/.config/raptor/models.json` or via environment variables.

When no external provider is configured, Claude Code handles both roles.  When
an external provider is configured, it takes priority for analysis dispatch and
Claude Code becomes the fallback.


## Cost model

RAPTOR has two separate cost surfaces:

**Orchestration (Claude Code subscription).** The Claude Code session that runs
RAPTOR uses your subscription (Max, Pro, Team, or Enterprise) or an Anthropic
API key.  This covers all interactive reasoning: reading code, interpreting
results, deciding what to do next.

**Analysis dispatch (per-token API calls).** When `/agentic` or `/codeql
--analyze` dispatches findings to an external LLM, those calls are billed per
token to the configured provider. Claude Code dispatch follows the billing
arrangement configured for that CLI, which can be subscription-backed or use
an API/cloud backend. The transport name alone does not establish billing.
External provider calls are billed under the selected provider account.

Use `--max-cost-usd` to set an explicit dispatch budget. The default $10
finding-analysis budget does not automatically cap every workflow or
post-pass: an audit without a configured ceiling can run uncapped.
`default_max_cost_usd` supplies a standing ceiling for otherwise uncapped
clients. Cost reservations are atomic across concurrent workers sharing a
tracker; interactive orchestration spend is separate.

| Scenario | Orchestration cost | Dispatch cost |
|----------|--------------------|---------------|
| `/scan` (no LLM) | Subscription | None |
| `/agentic` with Claude Code as analyser | Configured Claude Code billing | Configured Claude Code billing |
| `/agentic --model gemini-2.5-pro` | Subscription | Gemini API |
| `/agentic` with Ollama | Subscription | Free (local) |

See [LLM providers](llm.md) for token pricing, budget configuration, and
credential isolation.


## Runs and output

Every command that performs analysis (`/scan`, `/agentic`, `/codeql`, `/fuzz`,
`/validate`, `/understand`, `/web`) creates a **run** -- a timestamped
directory under `out/` containing all artefacts for that execution.

```
out/agentic_myrepo_20260723_143000_pid12345/
├── agentic-report.md                  human-readable summary
├── autonomous_analysis_report.json    structured findings + analysis
├── findings.sarif                     scanner output
├── suppressions.jsonl                 findings skipped before analysis, with the reason
├── coverage-read.json                 which source files the LLM read
├── llm-telemetry.jsonl                per-call LLM telemetry
└── annotations/                       per-function annotations
```

The run lifecycle is managed by `libexec/raptor-run-lifecycle`: `start` creates
the directory and emits `OUTPUT_DIR=<path>`; `complete` and `fail` stamp the
final status.  Commands invoked via `python3 raptor.py` manage the lifecycle
internally.


## Projects

Without a project, each run gets its own timestamped directory.  With a
**project**, runs are corralled into a shared directory and you get merged
findings, coverage tracking, and diffs between runs:

```
/project create myapp --target /path/to/code
/project use myapp
/scan                          # output goes to the project directory
/agentic                       # subsequent runs land in the same project
/project findings              # merged findings across all runs
/project coverage --detailed   # which files were reviewed
```

Projects also support persistent binary-oracle configuration (`/project binary
add <path>`) so you do not need to pass `--binary` on every run.  See
[commands.md](commands.md#project) for the full project surface.


## The finding lifecycle

A finding moves through a defined sequence from discovery to verdict:

```
scanner  →  dedup  →  prep  →  analysis (A-D)  →  validation (0, A-F, 1)  →  exploit / patch
```

1. **Discovery** -- a scanner (Semgrep, CodeQL, Coccinelle) emits a SARIF
   finding.
2. **Deduplication** -- overlapping findings are collapsed so the same bug is
   not analysed twice.
3. **Prep** -- the code around each finding is read, surrounding context is
   extracted, and dataflow information is attached.  This is the ground truth
   the LLM reasons over.
4. **Analysis (Stages A--D)** -- the LLM assesses whether the finding is real,
   reachable, and exploitable.  See [agentic](agentic.md#analysis-stages-a--d)
   for stage details.
5. **Validation (Stages 0, A--F, 1)** -- optional deeper pipeline that
   independently proves exploitability.  See [validation](validation.md).
6. **Exploit / patch** -- for findings that survive, PoC exploit code and a
   secure patch are generated.

At each stage a finding can be ruled out.  The pipeline is deliberately
reductive: start with many candidates, end with the ones that matter.

**Known limitation — finding identity is location-anchored.**  A finding's
stable id derives from its producer, rule id, and source/sink file:line
locations, and cross-run views key findings by file, function, and line.
Renaming or moving a file — or any edit that shifts line numbers — therefore
gives the same defect a new identity, which weakens cross-run correlation
(`/project correlate`, `/project findings`) across such changes.  A
content-anchored redesign is deliberately deferred; treat cross-run identity
as reliable only while the surrounding code has not moved.


## Sandbox

RAPTOR scans untrusted code, and the code being analysed is also trying to
attack the analyst.  Every subprocess that handles untrusted content runs inside
a sandbox that composes Linux namespaces, Landlock, and seccomp-bpf (or
`sandbox-exec` on macOS).

Two trust levels apply:

| Level | API | Used for | Restrictions |
|-------|-----|----------|--------------|
| **Untrusted** | `run_untrusted()` | LLM-generated PoCs, target build scripts, CodeQL, Semgrep, fuzz targets | Network blocked, filesystem restricted (read-only target, writable scratch), rlimits, seccomp |
| **Trusted** | `run_trusted()` | Binutils (readelf, nm, objdump, c++filt) | Environment sanitised, rlimits, no namespace isolation |

Nine named profiles control how strict the sandbox is:

| Profile | Network | Landlock | Seccomp | Typical use |
|---------|---------|----------|---------|-------------|
| `full` (default) | blocked | yes | full | Standard analysis |
| `strict` | blocked | yes | full | Same policy, fail-closed if host lacks a layer |
| `debug` | blocked | yes | debug | Permissive seccomp for troubleshooting |
| `rr` | blocked | yes | rr | Record-replay (rr) crash recording; counter-syscall exception only under mandatory namespace + seccomp enforcement |
| `frida` | allowed | yes | frida | Frida needs Unix sockets |
| `chromium` | allowed | yes | chromium | Headless browser; seccomp exceptions for Chromium's nested renderer sandbox |
| `target_run` | allowed | yes | full | Harness-authored target binaries |
| `network-only` | blocked | no | none | Tools that need unrestricted filesystem |
| `none` | allowed | no | none | Explicit opt-out |

Environment variables that tools might shell-evaluate (`TERMINAL`, `EDITOR`,
`VISUAL`, `BROWSER`, `PAGER`) are stripped before any subprocess runs.  File
paths from scanned repositories are never interpolated into shell strings.

See [sandbox](sandbox.md) for the full threat model, API, and configuration.


## Progressive loading

RAPTOR does not load all of its expertise at session start.  The `CLAUDE.md`
bootstrap is always present, but everything else loads on demand as the task
requires:

| Trigger | What loads |
|---------|-----------|
| Scan completes | `tiers/analysis-guidance.md` -- exploit feasibility triage |
| Validating exploitability | `.claude/skills/exploitability-validation/SKILL.md` -- gates and methodology |
| Validation error | `tiers/validation-recovery.md` -- stage-specific recovery |
| Developing exploits | `tiers/exploit-guidance.md` -- constraints and techniques |
| Any error | `tiers/recovery.md` -- general recovery protocol |
| Running `/understand` | `.claude/skills/code-understanding/SKILL.md` plus the mode file (`map`, `trace`, `hunt`, `teach`, `study`) |
| Operator requests persona | `tiers/personas/<name>.md` -- expert perspective |

This keeps the context window small for simple tasks (`/scan` loads almost
nothing beyond the bootstrap) while bringing deep expertise for complex ones
(`/agentic --validate` progressively loads analysis guidance, validation
methodology, and recovery protocols as each stage fires).


## Model scorecard

The scorecard (`out/llm_scorecard.json`) tracks how reliably each model handles
each type of finding.  It is global -- lessons carry across projects and
persist between sessions.

Each `(model, decision_class)` cell records correct and incorrect verdicts.
When a cheap-tier model (e.g. Haiku) accumulates enough correct answers on a
decision class (e.g. `codeql:py/sql-injection`), RAPTOR trusts it to
short-circuit the expensive flagship call for that class.  The trust threshold
is a Wilson 95% confidence bound on miss rate -- the model must demonstrate
at most 5% miss rate before it earns trust.

A shadow rate (default 5%) randomly runs the full analysis on trusted cells to
detect model drift.

The practical effect: early runs are expensive (everything goes to the flagship
model), but as the scorecard fills, subsequent runs on the same codebase get
cheaper without sacrificing accuracy.  Inspect with `/scorecard`.


## Coverage tracking

The coverage plugin (`plugins/coverage/`) records which source files the LLM
reads during analysis via a `PostToolUse` hook.  It runs automatically when a
run is active and has no run-side effect otherwise (the async hook
still fires per Read and exits early when no run is active).

Coverage produces per-tool records (`coverage-read.json` for LLM reads,
`coverage-<tool>.json` for scanners) in the run directory -- a manifest of
every file the LLM examined.  Use this to answer "what did the analysis
actually look at?" and to find gaps:

```
/project coverage              # summary for this session's project
/project coverage --detailed   # per-file table
libexec/raptor-coverage-summary --gaps   # unreviewed functions
```

Coverage is per-run.  Project-level coverage merges across all runs, so
running `/scan` then `/codeql` on the same project gives a combined view.


## Annotations

Annotations attach free-form prose to individual functions, stored as markdown
files that mirror the source tree.  They are human-only: operators write
manual review notes with `/annotate add`.  Every add/edit records an
invocation-context stamp (which std fds were TTYs), and `source`
defaults to `human` only for interactive invocations (`agent`
otherwise); readers grant human-grade weight only to `source=human`
notes with an interactive stamp (or legacy pre-stamp notes).  LLM
review outcomes go to the review journal (`review-journal.jsonl`)
instead, and the storage layer keeps any programmatic writer from
clobbering operator notes.

Each annotation carries a status:

| Status | Meaning |
|--------|---------|
| `clean` | Reviewed, no concern |
| `suspicious` | Real bug, not exploitable |
| `finding` | Exploitable |
| `dormant` | Real bug, currently unreachable |
| `error` | Analysis failed on this function |

Annotations are stamped with a hash of the function's source, so `/annotate
stale` can detect when code has changed since the note was written.


## SAGE persistent memory

SAGE is an optional consensus-validated knowledge layer that gives RAPTOR
institutional memory across conversations.  Memories go through BFT
consensus, carry confidence scores, and decay over time.  Only committed
memories are returned to the LLM.

SAGE runs as a Docker sidecar (`libexec/raptor-sage-setup` installs it).
Once running, `/sage` exposes the operator CLI: `status`, `recall`,
`remember`, `forget`, `domains`, `timeline`, `backlog`, `task`, `link`,
`corroborate`, and `get`.  The MCP integration feeds relevant memories
into each conversation turn automatically.

SAGE is not required.  Without it, RAPTOR works identically but has no
cross-session memory.  See the [SAGE guide](sage.md) for setup, the HMAC
row-authentication key, CPU/GPU behaviour, and upgrade paths, and
[commands](commands.md#sage) for the full subcommand reference.


## Offline and airgapped use

RAPTOR's capabilities degrade gracefully without network access:

| Component | Online | Offline |
|-----------|--------|---------|
| Custom rules (200+ across Semgrep, Coccinelle, CodeQL) | works | works |
| Registry Semgrep packs | fetched from semgrep.dev | requires pre-cached bundle (see below) |
| Analysis dispatch (Ollama) | not needed | works (free, local) |
| Analysis dispatch (cloud LLM) | works | unavailable |
| SCA advisory matching | fetches from OSV/KEV | unavailable |
| Claude Code orchestration | requires connection | unavailable |

For airgapped environments, install Semgrep itself on the destination host,
then fetch registry packs on a connected machine using the same RAPTOR revision:

```bash
python3 engine/semgrep/tools/cache-packs.py fetch --output semgrep-cache.zip
# Retain the printed SHA256 separately from the transferred bundle.
# Transfer semgrep-cache.zip to the airgapped host:
python3 engine/semgrep/tools/cache-packs.py import semgrep-cache.zip --sha256 <retained-sha256>
python3 engine/semgrep/tools/cache-packs.py check
export RAPTOR_SEMGREP_OFFLINE=1
```

The default bundle includes every registry pack referenced by RAPTOR's baseline,
policy groups, and target-type catalog. For a deliberately smaller pack selection,
pass the same `--packs security-audit,secrets` list to `fetch` and `check`. Which
packs a scan needs depends on the type of project. Refresh by repeating fetch and
verified import. Bundles preserve rule metadata, including upstream licenses;
fetching rules does not change their license terms.

Import verifies the retained bundle checksum, complete manifest, member sizes and
hashes, and rule-list structure before writing any packs. Existing bundles from
older versions of the tool must be fetched again. `check` validates selected local
packs with Semgrep inside a network-denied sandbox and fails if the binary,
cache, rules, or isolation are unavailable.

`RAPTOR_SEMGREP_OFFLINE=1` resolves `p/` identifiers to the imported local files
and never contacts the registry. If rule packs are missing or damaged, the scan
goes on with the other packs and RAPTOR's own rules. It names the packs that it
left out, with the commands that add them, on screen and in the report. Such a
scan is not complete, so no findings does not mean that the project is clean:

- `/scan` saves its results, marks them as partial and exits with code 4. It does
  the same if a rule pack fails during an offline scan. If no rule pack gave a
  usable result, the exit code is also 4, but the scan is recorded as failed. To
  tell the two apart, read `execution_status` in `scan_metrics.json`: `partial`
  or `error`.
- `/agentic` uses the findings, reports NOT COMPLETE and names the gaps.

Local rule scans use
network denial, with metrics and version checks disabled. Apply this environment
setting in the shell that launches RAPTOR. It controls Semgrep acquisition and
execution; it is not a framework-wide airgap switch. Without this setting, the
existing connected behavior can drop unreachable registry packs with a warning.

For CodeQL, use the [offline preparation and import workflow](codeql.md#airgapped-setup)
to transfer the pinned CLI bundle and dependencies for the selected shipped
query packs. Import checks the transferred files and query sources, then
validates the selected queries with network connections denied. Apply the
printed environment settings before analysis. `RAPTOR_CODEQL_OFFLINE=1`
controls CodeQL acquisition; local-only model configuration and host/container
egress denial are separate requirements for a fully airgapped run.

With either setting on, RAPTOR's start does not ask PyPI for a newer Semgrep
version. It tests API keys only at a model server on this machine, not at
their providers.

Note that Claude Code itself requires a network connection -- fully airgapped
use means running through the Python CLI (`python3 raptor.py scan --repo ...`)
with a local Ollama model for analysis dispatch.


## Choosing a command

| You want to... | Use | Notes |
|-----------------|-----|-------|
| Quick scan, no LLM | `/scan` | Semgrep + optionally CodeQL; SARIF output.  Fast, free (no API calls). |
| Full autonomous analysis | `/agentic` | Scan, deduplicate, analyse, exploit, patch.  See [agentic](agentic.md). |
| Deep CodeQL analysis | `/codeql` | CodeQL-only with SMT dataflow pre-screening.  Use `--analyze` for LLM analysis on top. |
| Map the attack surface first | `/understand --map` | Produces entry points, trust boundaries, sinks.  Feed into `/agentic --understand` or `/validate`. |
| Prove a finding is exploitable | `/validate` | Multi-stage pipeline, standalone or chained after `/agentic --validate`. |
| Fuzz a binary | `/fuzz` | AFL++ or libFuzzer; crash triage and dedup.  See [fuzzing](fuzzing.md). |
| Dependency audit | `/sca` | Advisory matching, SBOM, supply-chain signals.  See [SCA](sca.md). |
| Investigate a crash | `/crash-analysis` | Root-cause analysis using rr, function tracing, and coverage data. |
| Inspect a binary | `/binary` | Evidence-first binary investigation.  See [binary analysis](binary-analysis.md). |

Most of these compose.  The typical thorough-review workflow:

```text
/project create myapp --target /path/to/code
/project use myapp
/agentic --understand --threat-model --validate
/project findings
```


## Source vs. binary

Source-level analysis and binary fuzzing are separate workflows:

| You have... | Use | Finds |
|-------------|-----|-------|
| Source code | `/scan`, `/agentic`, `/codeql` | Design flaws, logic bugs, injection, taint propagation |
| A compiled binary | `/fuzz`, `/binary` | Memory corruption, runtime faults, parser bugs |
| Both | Run both; use `--binary` to feed the compiled artefact into source analysis for [reachability information](binary-analysis.md) | |

The binary oracle bridges the two: when you pass a debug binary to a source
scan, RAPTOR notes which findings are in functions that are missing from the
final artefact. It does not remove those findings.
