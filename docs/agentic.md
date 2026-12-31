# Autonomous Workflow

[Documentation index](README.md)

`/agentic` is the primary command for end-to-end security analysis.  It
chains scanning, deduplication, LLM-powered analysis, exploit generation,
and patch writing into a single autonomous run.  Point it at a codebase and
read the report.

Nothing is applied to the target.  All output -- analysis, PoCs, patches --
is written to the run's output directory.

**Related documentation:**
[commands](commands.md) |
[validation](validation.md) |
[LLM providers](llm.md) |
[agent security](agent-security.md) |
[binary analysis](binary-analysis.md) |
[static analysis](static-analysis.md) |
[CodeQL](codeql.md)


**On this page:**

- [Usage](#usage)
- [Pipeline](#pipeline)
- [Enrichment flags](#enrichment-flags)
- [LLM dispatch](#llm-dispatch)
- [Multi-model analysis](#multi-model-analysis)
- [Binary-oracle reachability](#binary-oracle-reachability)
- [Output](#output)
- [Flag reference](#flag-reference)

## Usage

```
/agentic [<target_path>]
```

Dispatches to `python3 raptor.py agentic`.  See
[commands.md](commands.md#agentic) for the full flag table.

```text
/agentic                          # active-project or caller target
/agentic /path/to/code            # explicit target
/agentic --understand --validate  # pre-map, then validate exploitable findings
```


## Pipeline

The core flow is four steps, with optional passes layered on top:

```
scan  →  dedup  →  prep  →  analyse (per finding)
```

1. **Scan** -- Semgrep, with CodeQL in parallel by default (disable with
   `--no-codeql`, or set `codeql_enabled: false` in tuning.json).
   C/C++ CodeQL databases build in buildless mode by default (no repo
   build scripts execute); pass `--traced-build` to opt into
   full-fidelity traced extraction on a repo you trust (see
   [CodeQL](codeql.md)).
   Two opt-in channels ride the Semgrep stage on C/C++ targets (so both
   are skipped under `--codeql-only`): `--compiler-scan` runs gcc
   `-fanalyzer` / clang `--analyze` per translation unit (capped by
   `--compiler-scan-max-tus`, default 2000), and `--expanded-semgrep`
   re-runs the ruleset over preprocessor-expanded views of macro-heavy
   TUs.
   `--taint-crossfile` runs the mechanical cross-file taint engine after
   the scan phase (spec packs → per-function taint summaries →
   interprocedural propagation → SARIF with codeFlows; zero LLM calls)
   and merges its candidate findings into the same dedup/classifier/
   validation pipeline as every other producer.  `--taint-crossfile-mad`
   stages the taint seed packs (plus the project's operator-grade IRIS
   taint specs) as CodeQL models-as-data extension packs on the standard
   python/javascript suites; the CodeQL agent records the augmented sink
   surfaces in `taint-mad-augmentation.json`.  Additive detection only;
   default off.
   The [dependency check](sca.md) runs beside these scanners and needs no
   model.  Every vulnerable package and every advisory about it is a finding
   of its own, and is analysed like the findings in the code.
   External SARIF can be imported with `--sarif` instead of scanning
   (repeatable; add `--also-scan` to merge with a fresh scan).
   URI bases resolve relative report locations before source-path rebasing.
   An absolute URI is not prefixed with another base, and
   `file://localhost/...` is treated as local. If an explicit dataflow hop
   cannot be resolved, that path is omitted
   while the finding and usable alternative paths remain available.
   `--openant` adds the [OpenAnt](commands.md#openant) LLM semantic scan
   as a further channel alongside the pattern scanners.  `--openant-only`
   replaces Semgrep/CodeQL entirely with OpenAnt (combining it with
   `--codeql`/`--codeql-only` or `--joern-scan` is refused at parse
   time).  Configure it
   with `--openant-core`, `--openant-model`, and `--openant-level`.
   `--openant-core` is consent-gated: a core that is not a clean
   checkout of the pinned commit (wrong commit, modified/untracked
   files at the pin, unverifiable provenance) refuses at startup
   unless `--openant-core-unpinned` or the project `config` trust
   marker consents (the `$OPENANT_CORE` env / auto-detect default
   keeps warn-not-refuse).
   A sandboxed dependency scan runs beside the scanners. If it fails, the
   console, the closing list and both reports say that this run has no
   dependency findings, which does not mean that the dependencies are safe.
2. **Dedup** -- collapse duplicate and overlapping findings so the same bug is
   not analysed twice.  Skip with `--skip-dedup`.
   Results of the informational level `note`, and results without a file or
   line, are left out here.  The run says how many and why, and names the
   result files that still hold them.
3. **Prep** -- read the code around each finding, pull surrounding context, and
   extract dataflow.  This is the ground truth the analysis reasons over.
4. **Analyse** -- each finding runs the exploitation-validator chain (Stages
   A--D) in a single pass.

`--max-findings` caps the analysis set.  The default is provider-aware: a
local primary (Ollama or a loopback endpoint — free inference) analyses ALL
findings, while a cloud primary defaults to 10 (each finding runs the full
multi-pass chain, so that cap is deliberately low).  Pass an explicit value
to override either way; `0` means no cap.  Use `--prefer <glob>` to push
attack-surface files to the front of the queue before the cap applies.
Dependency findings count towards the cap.  They come after the findings of the
code scanners; with `--taint-crossfile`, all sources take turns.  The run says
how many findings were not analysed; `sca/report.md` lists all dependency
findings.


### Runtime and spend

As an illustrative first-run estimate, a medium-sized codebase with roughly
50 findings can take 10–30 minutes and $2–8 in analysis-layer API spend,
depending on the model and analysis selected. These are estimates rather
than a benchmark or guarantee; finding caps and optional passes affect how
much work runs. Subscription-backed Claude Code analysis has no separate
API bill, while API-backed transports follow their provider billing.
See [cost management](llm.md#cost-management) for limits and accounting.

### Reading the validation stages

- Stage A: is the pattern actually a vulnerability, or is the tool pattern-matching
  noise?
- Stage B: what does an attacker need to reach it, and what gets in the way?
- Stage C: does the code path actually exist? can it be reached from outside?
- Stage D: final call -- is this test code, does it need unrealistic preconditions, is
  the model hedging?
- Stage E: binary exploit feasibility (when a compiled artefact is available)
- Stage F: self-review -- did any earlier stage hedge or contradict itself?

Findings that clear validation get exploit PoCs and patches generated. A cross-finding
analysis runs at the end to find shared root causes and attack chains.

`/validate` runs this same pipeline as a standalone step if you already have findings
from a previous scan.

See the [validation guide](validation.md) for stage gates, evidence, and limitations.

### Post-analysis passes

After per-finding analysis completes, the pipeline runs these in order.  Steps
marked *(flag)* only fire when explicitly requested:

1. **Cross-family check** -- re-checks suspicious verdicts with a different
   model family.
2. **Self-review (Stage F)** -- self-consistency check; retries contradictions
   and low-confidence rulings.
3. **Consensus** *(`--consensus`)* -- a blind second model votes on the true
   positives.
4. **Judge** *(`--judge`)* -- a non-blind model critiques the primary reasoning.
5. **Correlation** -- with 2+ `--model` values, builds the multi-model agreement
   matrix and confidence signals.
6. **Aggregation** *(`--aggregate`)* -- LLM synthesis into `aggregation.json`,
   consumed by the final report.
7. **Exploit PoCs** -- for findings with a final exploitable verdict (skip:
   `--no-exploits`).
8. **Patches** -- secure fixes for exploitable findings (skip: `--no-patches`).
9. **Cross-finding analysis** -- structural grouping, shared root causes, attack
   chaining.
10. **Gap audit** *(`--gap-audit`)* -- audits the coverage residual as a
    sibling `/audit` run (see [Enrichment flags](#enrichment-flags)).
11. **Validation** *(`--validate`)* -- validates exploitable findings
    (merged with the gap-audit findings when both flags are set).

The finding-analysis client defaults to a $10 budget. Without an explicit
cap, `--gap-audit` can run uncapped unless `default_max_cost_usd` supplies a
standing ceiling. An explicit `--max-cost-usd` is split between finding
analysis and the reserved gap-audit share.

The `--understand` and `--validate` Claude Code helpers inherit the original
explicit cap before that split; without it, they retain their $5/$10 defaults.
Standalone audit validation likewise inherits its audit cap. These are
per-process ceilings with separate cost ledgers, not one end-to-end spend
limit covering every helper and analysis process.


### Analysis stages (A--D)

| Stage | Purpose |
|-------|---------|
| A | Is the pattern actually a vulnerability, or is the tool pattern-matching noise? |
| B | What does an attacker need to reach it?  What gets in the way? |
| C | Does the code path actually exist?  Can it be reached from outside? |
| D | Final call -- test code?  Unrealistic preconditions?  Model hedging? |


## Enrichment flags

By default `/agentic` scans and analyses findings in isolation.  Three opt-in
flags add architectural context, a coverage audit, and a validation post-pass:

| Flag | What it does |
|------|--------------|
| `--understand` | Runs `/understand --map` **before** scanning, producing `context-map.json` (entry points, trust boundaries, sinks).  Per-finding prompts carry the architectural role so the analyst knows whether a function is an entry point, a sink, or interior code. |
| `--gap-audit` | **After** analysis, runs the [/audit](audit.md) orchestrator over the coverage residual -- functions no phase reviewed -- as a sibling audit run.  See below. |
| `--validate` | **After** the pipeline completes, runs the full [validation pipeline](validation.md) on findings flagged exploitable or high-confidence.  Creates a sibling validate run that auto-discovers the `--understand` map. |

Use them independently or together:

```text
/agentic --understand --validate     # pre-map, then validate exploitable findings
/agentic --understand --gap-audit --validate  # full-coverage review
/agentic --understand                # enrich this run's analysis only
/agentic --validate                  # validate what looks exploitable
```

### Gap-audit post-pass

Runs without `--gap-audit` end with a coverage nudge when most of the
inventory was never reviewed ("~N of M inventory functions have no review
record").  `--gap-audit` is the answer: it hands the coverage residual to
the audit orchestrator as a sibling run, reviewing the most promising
functions first.  The audit inherits this run's checklist, every CodeQL
database the scan phase built (dispatch routes per file language), the
binary-oracle inputs, and the analysis models.  The run's own per-finding
analyses ride in as prior claims (`--prior-journal`), never as coverage.
See [audit.md](audit.md#agentic--audit) for the kind-aware journal
semantics.

Sub-flags: `--gap-audit-budget N` (max functions),
`--gap-audit-strategy NAME`, `--gap-audit-scope DIR` (repeatable),
`--gap-audit-share FRACTION` (slice of `--max-cost-usd` reserved up front
for the audit; default 0.35, clamped to 0.05--0.95), and
`--gap-audit-no-adversarial`.

Notes on the moving parts:

- **Adversarial reviewer** -- two or more analysis models auto-enable the
  audit's adversarial reviewer; `--gap-audit-no-adversarial` suppresses
  the auto-enable.  The decision is recorded in the report's phase block
  (`adversarial`, plus `adversarial_opted_out` when suppressed).
- **LLM transport** -- an explicit `--model` or a configured external LLM
  carries the audit; otherwise Claude Code on PATH runs it via the
  claudecode transport, gated on the target-repo trust check.  Only a
  blocked repo or a truly LLM-less environment skips the pass (with a
  reason).
- **Map dependency** -- with no `--understand` and no context map (even a
  stale one) discoverable for the target, the pre-map pass is enabled
  automatically.
- **Validation** -- with `--validate`, the audit findings join the same
  validate pass and the verdicts feed back into the audit journal via
  `raptor-audit feedback`; without it, the run ends with a loud
  UNVALIDATED warning.
- **Interrupted audits** -- if the audit is interrupted, `/agentic`
  prints the `raptor-audit resume` command for the sibling run.  Because
  the parent normally validates the merged findings, a resumed segment
  that completes with findings also prints the deferred `/validate` and
  `raptor-audit feedback` steps so its findings don't ship unvalidated.

The final report inlines the audit outcome: the **Gap Audit Post-Pass**
section of `agentic-report.md` carries the review counts, a severity
roll-up, and a findings table (location, severity, tool evidence; capped
at 10 rows, with the overflow pointed at the sibling run's
`findings.json`).  The table reflects post-review corrections, and when
the merged validate pass ran, each row also shows its validation
outcome -- so the main report answers what the audit found and whether
it survived validation without opening the sibling run.

### Threat-model integration

`--threat-model` implies `--understand` and additionally creates
`threat-model.json` and `THREAT_MODEL.md` if the project does not already have
them.  Mapped unchecked flows become candidate SARIF so scanner misses do not
kill the run.  Existing project threat models are preserved unless
`--threat-model-refresh` is passed.  See [threat-model](threat-model.md).


## LLM dispatch

Findings are dispatched for analysis one of two ways:

- **Claude Code on PATH** -- spawns `claude -p` sub-agents in separate
  processes (parallel by default; `--sequential` forces one at a time).
- **External LLM configured** -- dispatches via API calls using the provider
  configured in `models.json` or environment variables.  When both are
  available, the external LLM is preferred; Claude Code is the fallback.

If **neither** is available, the pipeline produces prep-only output (scan,
dedup, prep, dataflow -- no analysis).  In that mode the findings sit in
`autonomous_analysis_report.json` with code and dataflow attached, ready for
manual analysis.

Every finding stays in the report, the summary and the console table; one
without a verdict is shown as **Not analysed**. The report, the closing text
and the run record say why and what to do about it. Inside a Claude Code
session this is the normal course: the findings are prepared for the session.

Findings that `--exclude-dir` leaves out are your choice. The run can still be
complete, and a note says how many were left out by which value. If the option
leaves out every finding, the run counts as not complete.

### Persona injection

Expert persona content from `tiers/personas/` is injected into analysis
system prompts automatically.  The crash agent gets the crash analyst
and binary exploitation specialist personas; the autonomous analyser
gets the security researcher for analysis and the exploit developer for
exploit generation.  This happens transparently -- no flags needed.


## Multi-model analysis

Pass two or more `--model` values to get independent parallel analysis from
each model, followed by automatic correlation:

```text
/agentic --model gemini-2.5-pro --model gpt-5 --model claude-opus-4-6
```

Optional review layers:

```text
/agentic --model claude-opus-4-6 --model gpt-5.4 \
  --consensus claude-haiku-4-5 \
  --judge claude-opus-4-6 \
  --aggregate claude-sonnet-4-6
```

| Flag | Role |
|------|------|
| `--model MODEL` (repeatable) | Each model independently analyses every finding; 2+ models triggers correlation |
| `--consensus MODEL` | Blind second opinion -- re-analyses without seeing the primary verdict |
| `--judge MODEL` | Non-blind review -- sees the primary reasoning and critiques it |
| `--aggregate MODEL` | LLM narrative synthesis on top of the deterministic correlation.  Requires 2+ `--model` values |

With 3+ analysis models, an auto-loaded consensus model is stripped as
redundant (the analysis panel already provides independent opinions).  An
explicit `--consensus` flag is still honoured.

On multi-model runs each non-primary panel member's verdict is journaled
under its own model (the primary is covered by the merged post-pipeline
entry), so cross-model disagreement per function is a journal query --
see `/review`.

See [LLM providers](llm.md) for model configuration, roles, and the scorecard.


## Binary-oracle reachability

When the target is native code (C/C++/Rust/Go), `/agentic` uses the
[binary oracle](binary-analysis.md) to note which findings are in functions that
are missing from the compiled program. The finding stays in the report and is
analysed as usual.

**Default behaviour (no flags):** auto-detects debug binaries under the target's
build directories and uses only locally-built ones (untracked by git).  If none
is found, the analysis continues without this check.

| Flag | Effect |
|------|--------|
| `--binary <path>` | Compiled program of the project (repeatable for hybrid targets).  RAPTOR reports its protections and tells the model when the function of a finding is missing.  Bypasses the git-tracked filter and suppresses auto-detect. |
| `--binary-auto` | Louder auto-detect with `--target-kind` support |
| `--binary-edges` | Tell the model the function calls that the program makes to the function of each finding.  Slow (~10--30s per binary via r2, then cached). |
| `--no-binary-oracle` | Do not compare the source with a compiled program.  Use for library-only targets, runs where every finding should stay unfiltered, or build-mismatch over-suppression.  Overrides `--binary`/`--binary-auto` with a warning if combined. |
| `--allow-unreachable` | Admit findings on functions marked `NOT_CALLED` (for CTF challenges, vendor snippets, deliberate dead-code review) |

Persistent per-project binaries set via `/project binary add` are picked up
automatically.

### Other pre-LLM checks

These checks run before each finding's LLM call and can skip it.  Each skip is
recorded in `suppressions.jsonl` with a verdict naming the check, and per-check
counters join the report:

- **Guard dominance** -- findings whose claimed flow is dominated by a
  refuting guard skip the LLM call (`guard_dominance_refuted`).
- **Fail-open channel** -- findings whose reasoning makes a fail-open
  (swallowed-error) claim are adjudicated mechanically first (see the
  [audit tool menu](audit.md#tool-menu)).  A refuted claim skips the LLM
  call (`fail_open_refuted`); a confirmed claim rides along as
  corroboration and the LLM still rules on exploitability.
- **SAGE prior verdicts** -- with SAGE installed, cross-run
  false-positive verdicts for the same finding (source unchanged) skip
  re-analysis (`sage_<verdict>`).  Set `manual_override` on a finding to
  force it through to fresh review.  The operator surface for both is
  `raptor-review verdict <finding-id> fp|tp|retest` -- `fp` records a
  suppressing verdict, gated on the live-context operator grant (its
  row carries pipeline-grade suppression authority). In practice the
  grant refuses the dispatch trust markers every shipped launcher
  route carries (`bin/raptor` exports `_RAPTOR_TRUSTED=1`; the
  libexec preamble requires a marker), so a plain `fp` does not mint
  in production. The sanctioned production route is the typed-consent
  ceremony at the operator's own terminal --
  `raptor review verdict <finding-id> fp --ceremony` -- which
  requires every standard fd to be a terminal, shows what is being
  suppressed (finding, effect, TTL, the recorded invocation
  context), and mints only after the operator types the confirmation
  phrase naming that finding id; the row is stamped
  `minted=ceremony` with the grant result and invocation context
  recorded alongside — MAC-bound into the row's verified fields, so
  the mint authority cannot be edited after the fact — and
  `retest` revokes it at any time. Record operator FP assertions
  without a standing suppression with `/annotate` (human grade,
  production-reachable); `tp` clears prior suppression and sets
  `manual_override` on the stored records, `retest` clears the
  stored verdict so the next run re-analyzes (both work
  non-interactively; they only cause re-analysis).


## Output

Everything lands in the run's output directory
(`out/agentic_<target>_<timestamp>_pid<N>_<seq>/`, or
`agentic-<timestamp>-pid<N>-<seq>/` inside this session's project
directory).

| File | Contents |
|------|----------|
| `agentic-report.md` | Human-readable summary |
| `autonomous_analysis_report.json` | Structured data -- all findings with analysis, verdicts, and metadata |
| `suppressions.jsonl` | Pre-LLM suppression audit trail (guard dominance, fail-open channel, SAGE prior verdicts) |

The report carries one of three modes:

- **`prep_only`** -- no LLM ran; findings have `code`, `surrounding_context`,
  `dataflow`, and `feasibility` attached for manual review.
- **`full`** -- sequential LLM analysis (`--sequential`, or no Claude Code).
- **`orchestrated`** -- parallel analysis; findings carry `analysed_by`,
  `cost_usd`, `duration_seconds`, plus `cross_finding_groups` and any
  `consensus`/`judge` metadata.

Analysed findings include `is_exploitable`, `reasoning`, `exploit_code`, and
`patch_code`.

### When something was left out

A run can finish without having done everything: no model was set up, the limit
of findings or money was reached, a scanner failed, or rules could not be
loaded. The headline then says "finished, but not complete", followed by each
reason with the next step. The same list stands at the top of
`agentic-report.md` and `summary.md`, and under `outcome` in
`raptor_agentic_report.json` (`state`: `ok`, `prepared` or `partial`). The
`extra` part of `.raptor-run.json` has `execution_status`, `missing_coverage`,
`next_steps` and the counts (`findings_count` counts all findings;
`analysed_count`, `not_analysed_count` and `failed_count` divide them).
If the Semgrep scan was lost while CodeQL went on, `extra` also has
`semgrep_failed` (exit code and reason) or `semgrep_timeout`.
A scanner that did not finish has no number of findings in the summary: it says
"did not finish", or "at least 3 (not complete)" if it left something out.

A step after the scan can fail, or the sandbox can refuse to start a program for
it: the check of the findings, the data flow check, consensus or judge, writing
exploits and patches, `--gap-audit`, `--validate` or `--fuzz`. The run then goes
on with the other steps and writes its report. The step is named in the list
with its reason. It does not count as passed, it says nothing about a finding,
and it is not tried again with less protection. If the sandbox refuses the
analysis itself, the answers that had arrived are kept and the other findings
are listed as not analysed.

After some failures no further step is started. The report is still written, and
the run then ends as failed. The table also has the two results of a failed check
before the analysis:

| What happened | Why the run stops or goes on | Exit code |
|---|---|---|
| The check of the findings before the analysis failed; the report lists the findings of the scan | The run goes on with those findings. It is recorded as `partial`, and the last lines on the screen say what is missing | 0 |
| The same check failed and no finding could be listed | There is no usable result; zero findings would be misleading | 1 |
| Switching the sandbox off was asked for and refused | How much protection the run may use is undecided | 3 |
| A start was withdrawn | The run is being stopped | 3 |
| It is unknown whether a program ran with its limits | Programs could be running without protection | 3 |
| The preparation of the findings met a refusal | Which one is unknown to the run | 3 |
| The preparation of the findings failed without a report | There is nothing to analyse | 1 |

A scanner counts as finished only if it ended without an error and its record
and result files can be read. Otherwise the report says "Semgrep did not
finish" or "CodeQL failed" with the reason, and that findings are missing. In
`raptor_agentic_report.json`, `enabled` says that a scanner was started and
`completed` that its results are in the report, also if they are not complete.
`findings` is `null`, not 0, for a scanner that gave no results. If no scanner
gave results, the run fails.

The reason is the scanner's own if it gave one, with the path of its log. If
Semgrep or CodeQL is not installed, the next step says how to install it. A
project without a language that CodeQL supports is not a failure: the summary
says "no supported language in this project", `execution_status` is
`not_applicable`, and the run is complete. Only `/codeql` and `--codeql-only`
fail then, because nothing else was to run.

A run into the folder of an earlier run does not use its results. RAPTOR
renames its own result files there to `<name>.previous`.
The list of source files in that folder is brought up to date first. A list
that fails its signature check is made again, and the list of another project
is set aside in the same way.

Files that no scanner has read are named with the reason. A file that is too
large for Semgrep is not named if CodeQL has read it. If no file was scanned at
all, the headline says so. See
[What a scan leaves out](static-analysis.md#what-a-scan-leaves-out).

`/project status` shows a run that left something out as "completed (partial)",
and a run without any scanned file as "nothing was scanned".


## Flag reference

See [commands.md](commands.md#agentic) for the complete flag table.  For the
authoritative argparse surface:

```
libexec/raptor-agentic --help
```

That command is side-effect-free: it prints help and exits.
