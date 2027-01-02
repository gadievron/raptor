# Systematic Code Review

[Documentation index](README.md)

`/audit` is RAPTOR's hypothesis-driven, tool-grounded security review.  It
works through coverage gaps systematically: for each unreviewed function, the
LLM forms hypotheses about assumption violations; deterministic tools
(Semgrep, Coccinelle, CodeQL, SMT, Joern) validate or refute them.  The LLM
never directly classifies code as vulnerable -- tool output is the verdict.

The output is a per-function audit trail with tool evidence, coverage
records that accumulate across runs, and a findings file compatible with
`/validate`.

**Related documentation:**
[commands](commands.md#audit) |
[validation](validation.md) |
[understand](commands.md#understand) |
[annotations](commands.md#annotate) |
[coverage](commands.md#review)


**On this page:**

- [Usage](#usage)
- [Pipeline](#pipeline)
- [Execution Model](#execution-model)
- [Additional context](#additional-context-and-follow-up-reviews)
- [Strategies](#strategies)
- [Tool Menu](#tool-menu)
- [Gates](#gates)
- [Statuses](#statuses)
- [Open Discovery](#open-discovery)
- [Checker Synthesis (Mode 2)](#checker-synthesis-mode-2)
- [Vocabulary Packs](#vocabulary-packs)
- [Cost forecasting](#cost-forecasting)
- [Running long audits](#running-long-audits)
- [Post-run Workflows](#post-run-workflows)
- [Output](#output)
- [Integration](#integration)

## Usage

```
/audit <target_path> [flags]
```

The command maps the target with `/understand --map` before starting review.
Use the examples below to choose a scope and budget.

```text
/audit /path/to/code                       # review all gaps
/audit /path/to/code --strategy memory     # focus on memory safety
/audit /path/to/code --scope net/ipv4/     # restrict to a subsystem
/audit /path/to/code --budget 50           # cap at 50 functions
/audit /path/to/code --model claude-opus-4-7 --model gpt-5 --adversarial
```

### One-time journal registration (Linux)

In-session reviews save each result with `raptor-audit record`. On Linux that
command works only after the account has registered where its journal lives.
Close every RAPTOR session first, then run this once from the RAPTOR directory
in your own terminal:

```bash
_RAPTOR_TRUSTED=1 libexec/raptor-audit register
```

It lists every file and directory that it will create, and creates them only
after you type `register`. These are `~/.config/raptor/journal-owner.json` and,
if they do not exist yet, the journal key and its lock file in
`~/.local/share/raptor`. The home directory comes from the system account file,
not `HOME`. The registration stops a changed environment variable from pointing
`record` at a different journal key.

- Close other RAPTOR sessions because a program that one of them already started
  is not prevented from reading a key created later.
- If you set `XDG_DATA_HOME`, name it: `register --data-home "$XDG_DATA_HOME"`.
  Later sessions must keep the same value. A custom directory must already exist.
- `register --check` runs the checks that `record` runs when it starts, reads the
  key, and creates nothing. It needs no terminal.
- Nothing is registered if `record` would refuse the result. The data
  directory's `raptor` folder and `~/.config/raptor` must have mode 0700, and
  everything in the data folder must belong to you, with no group or other access
  and no second hard link. The command reports a problem but does not change
  permissions, except that RAPTOR makes `~/.config/raptor` and
  `~/.local/share/raptor` private when it starts. If an older version left a
  data folder that you chose yourself at mode 0755, run `chmod 700` on it first.
- An existing registration is never replaced. To move the journal, copy the
  `raptor` folder with its key to the new data home, remove
  `~/.config/raptor/journal-owner.json` yourself, and register again.
- A lost journal key is not replaced either, because results signed with it could
  no longer be verified. `register` refuses if the account is already registered,
  or if a signed result is in RAPTOR's output folder or a known project. Restore
  the key from a backup, or follow the error message if it is gone for good.
  `register` also refuses if it cannot read one of those folders or a project
  record. The prompt lists known result folders that do not exist, for example on
  a disk that is not mounted. Results kept anywhere else are not found, so the
  prompt also says when the key will be new.
- If `register` is interrupted, the disk is full or the machine stops, no partial
  registration file is left, but a partial journal key may be. `register` then
  refuses and names the file and its size. It never replaces the key. If there is
  no backup, close every RAPTOR session, remove that file yourself, and run the
  command again. In every other case, just run the command again.
- `record` accepts at most 128 files and folders in the data folder. If there are
  more, the error names the folder that holds the most. Move what you no longer
  need elsewhere, but never a file whose name ends in `.key`.

The confirmation is read from the terminal, not from standard input, and no
option or environment variable skips it. This stops a program that can only send
input through a pipe. A coding agent, or any other tool that can allocate a
terminal, can type the word itself. Nor does this stop a program that runs under
your account and writes the file directly.

`record` does not work in a session started with `--protect-install`, whether or
not the account is registered. Inside that session the system account file no
longer appears to belong to root, so `record` and `register --check` refuse with
`file permission policy refused: owner`. Use an ordinary session for in-session
reviews.

### Flags

Use the command help for the complete flag reference and current defaults:

```bash
libexec/raptor-audit run --help
libexec/raptor-audit resume --help
```

Set `--budget` to limit reviewed functions, `--max-cost` to limit LLM spend,
and `--max-time` to bound a run. Use `--scope` to focus on a subsystem and
`--model` to select the review model. See [Running long audits](#running-long-audits)
for checkpoints and resume behavior.

`--discovery-budget FRACTION` reserves a fraction of the LLM cost cap for
[open discovery](#open-discovery) (default 0.20).
`--probe-determine-value` resolves claim-less constant study questions
("what is the value of X?") by compile-probe bisection over static
assertions — the final equality probe is the only verdict. Up to ~66
sandboxed compiles per constant, capped per run; off by default.

## Pipeline

1. Map the target and identify functions that still need review.
2. Review source and calling context to form testable hypotheses.
3. Use available tools to check those hypotheses and record their evidence.
4. Search for related issues and review additional candidates within budget.
5. Save findings, unresolved concerns, coverage, and costs.
6. Run `/validate` on findings unless `--no-validate` is set.


## Execution Model

Each concern starts as a testable claim about the source or binary. Available
analysis tools check the claim, and the journal records the evidence and the
result. A pattern match or mathematical model is useful only within its stated
scope; inspect assumptions before treating it as proof of an application bug.

A tool returning no matches is not automatically a refutation. Failed,
incomplete, unsupported, or inconclusive checks leave the claim unresolved.
A `clean` result records the outcome of that review, not a guarantee that the
function is safe. Changes and newly available evidence can require re-review.

Adversarial review records objections and missing evidence. A second model's
disagreement, including a proposed guard or caller guarantee, does not itself
confirm or refute a concern. The audit retains the assessment until applicable
evidence supports a change.

A knowledge re-review can explicitly withdraw an unsupported theory when it
identifies the mistaken premise and cites the function source it reviewed.
Every prior concern must be accounted for before the assessment becomes
`clean`; omitting a concern or guessing an unseen caller guarantee is
insufficient. The journal records these withdrawals as model judgments,
separately from mechanical refutations. Existing mechanical support still
requires evidence reconciliation.

Some checks execute test witnesses and require explicit repository trust.
See the [project trust controls](commands.md#project) before enabling execution
of target code. Binary reviews also compare relevant decompiler claims with
machine-code evidence where supported. Unsupported architectures or incomplete
binary evidence remain limitations rather than evidence of safety.


### Additional context and follow-up reviews

A reviewer can request a language rule, a target-source definition or recorded
binary context when the supplied material is insufficient. Language-reference
lookup reads a local reference library. Target-source explanations use the
existing study budget and retain the source fragments supplied to that study.
These contexts do not confirm or refute a security concern.

Use `raptor-audit run TARGET --study-job-call-limit N` to opt into an explicit
shared model-call allowance for each source-study job in the current study session. `N` must be a positive
integer; no shared-job allowance is inferred when the option is omitted. The
chosen allowance must fit the participating functions' call limits and leave
capacity for review; it does not increase per-function or whole-run budgets.
The configured value is restored on resume; shared-job accounting starts with
the new study session, while the existing whole-run spending cap still applies.
A request waiting on another live study keeps its original inputs and can retry
only after that study retires and remaining allowances permit it.

Requests for the same reviewed function can share a bounded knowledge
follow-up. Repeating a request or asking another question does not reset its review
allowance. A panel needs capacity for its configured reviewers; exhausted
budgets, unknown call counts or unavailable context can leave the request
deferred. Deferred work is not a completed review.

The report distinguishes context that was available from context fitted into a
completed review prompt. Prompt inclusion does not show that the provider
accepted it or that the model used it. Partial explanations and omitted
material remain visible as limitations.

For binaries, recovered types and pseudocode are descriptions of the recorded
representation. Field layouts, signedness and calling relationships can be
incomplete or inferred. The review does not invent source declarations or
source locations to fill those gaps.

A function judged clean gets one more paid review when the run learns something
that its first review did not have: another review names a function it calls as
dangerous, or a Joern data flow arrives late. The call counts towards the
spending, time and per-function call limits. If such a review fails or the
limits leave no room for it, the first verdict stands and the closing summary
says so. If the audit is stopped during it, the resume repeats that review
only. A resume also tries such a review again if it ended with an error.

These bounded knowledge follow-ups retain their original input identities
through publication. A stale result remains in history with its consumed cost,
while the earlier assessment is retained. Restoring identical bytes does not
refresh an invalidated live binding. These checks do not make the target
filesystem immutable.

### Cross-entry shared-state analysis

C/C++ reviews can carry bounded shared-state context — how other entry
points touch the same structures the reviewed function touches.
`--cross-entry MODE` selects the mode (default `context`):

| Mode | What it does |
|------|--------------|
| `off` | Disabled. |
| `index` | Builds/advances the resumable repository catalogue (functions, accesses, calls) only; nothing is delivered to reviews. |
| `shadow` | Builds the study slices and writes the `cross-entry-slices.json` / delivery artifacts, but delivers nothing into review prompts (artifact-only dry run). |
| `context` | Injects the bounded shared-state context batch into per-function review prompts. |
| `study` | `context` plus experimental LLM semantic study of the slices, using the run's budget-governed client (capped by `--cross-entry-max-calls`, default 8). |

Cross-entry candidates are investigation context, never mechanical proof
of a bug. `--cross-entry-root PATH` names an explicit larger source root
for the shared-state context when the audited report scope is a subtree
of the real program — the report scope itself is unchanged, but the
context can read beyond it. `--cross-entry-include-dir PATH`
(repeatable) adds header search directories whose referenced headers are
followed without scanning the directory. Catalogue work is resumable:
`--cross-entry-drain-index` keeps repository indexing batches running
until discovery completes, and the remaining `--cross-entry-*` flags
bound files, slices, source characters, and input tokens per batch (see
`libexec/raptor-audit run --help` for defaults).

## Strategies

Strategies are selected per-function based on file paths, parameter types,
and return types.  Multiple strategies can apply to the same function.

| Strategy | When | Key questions |
|----------|------|---------------|
| **General** | Default | What does it trust?  What happens when assumptions are violated? |
| **Input handling** | Parsers, decoders, protocol handlers | Input format/size assumptions?  Length fields trusted before use? |
| **Concurrency** | Lock APIs, mutexes, atomics | Lock windows?  Concurrent interleavings?  Memory barriers? |
| **Memory** | Allocators, refcounts, pools | Ownership model?  Symmetric refcounting?  Cleanup on failure? |
| **Auth/privilege** | Permission checks, ACLs, credentials | Check bypass?  Error path security?  Unvalidated transitions? |
| **Crypto** | Crypto APIs, key material, RNG | Correct algorithm usage?  Timing side channels?  Key lifecycle? |
| **Aliasing** | splice, zero-copy, scatterlist, sk_buff | Alias assumptions?  Who owns backing pages?  Concurrent writes? |
| **Integer** | Arithmetic feeding sizes, indices, or allocations | Overflow?  Truncation?  Sign confusion before a bounds check? |

Each strategy includes CVE-backed exemplars showing the hypothesis →
tool → verdict chain that found the bug, injected into the LLM context
alongside the target code.


## Tool Menu

Tool availability depends on the target language, installed dependencies, and
build information. Missing tools reduce coverage; they do not clear a concern.

| Tool | What it checks |
|------|----------------|
| Semgrep | Source patterns, missing checks, and supported taint flows |
| Coccinelle | C/C++ structural patterns and related variants |
| CodeQL | Dataflow and reachability through supported languages |
| SMT | Supported arithmetic, bounds, and path constraints under recorded assumptions |
| Compiler analyzers | Compiler-detected memory, resource, and control-flow problems |
| Joern | Dataflow and call relationships |
| Test witnesses | Observed behavior of a specific test, when execution is authorized |
| Binary analysis | Machine-code corroboration and supported binary checks; when a compiled binary is associated with the target, the model receives its build-time protections (RELRO, PIE, NX, canary, FORTIFY) and cross-reference call edges as INFORM-tier context |

Additional checks look for inconsistent caller contracts, lifecycle errors,
lock misuse, resource bounds, and protocol-state violations. Historical fixes
can supply context, but do not establish a new finding on their own.


## Gates

Findings require a testable hypothesis, recorded tool evidence, and relevant
source or binary context. Reachability is checked before an issue is reported
as an active finding. Issues identified as unreachable are recorded separately
as `dormant`.

Mechanical detections need appropriate evidence to be dismissed. Model wording
alone does not establish that a reported issue is safe. Unresolved concerns
remain visible in the journal and status reports.

## Statuses

Each reviewed function gets exactly one status:

| Status | Meaning |
|--------|---------|
| `clean` | Reviewed, no concern found |
| `suspicious` | Concern identified but not tool-confirmed |
| `finding` | Tool-confirmed, reachable vulnerability |
| `dark` | Suspicious claim with no tool coverage — the hypothesis is plausible but no available tool could verify or refute it.  Exported for `/validate` |
| `dormant` | Real bug but currently unreachable (dead code, no callers) |
| `error` | Review blocked (e.g. parse failure, tool error) |

A `dormant` bug becomes a `finding` when reachability changes.  `dormant`
is not `clean` -- the bug is real, it just can't be triggered today.

`dark` is distinct from `suspicious`: a `suspicious` item has tool
evidence that was inconclusive; a `dark` item has none at all because
the claim fell outside the tool menu's coverage.  Open-discovery items
without tool evidence resolve to `dormant` instead — see [Open
Discovery](#open-discovery).


## Open Discovery

Open discovery (default on; disable with `--no-open-discovery`) extends
the audit beyond the static checklist.  The baseline pipeline reviews
only functions in the gap inventory; open discovery adds three
LLM-driven perspectives that generate hypotheses the checklist cannot:

1. **Cross-scope contracts** — boundary mismatches, caller/callee
   contract violations, cross-module assumptions.
2. **Architectural negative space** — controls, checks, or invariants
   that *should* exist but don't.
3. **Unconstrained sweep** — a free-form pass with no CWE or strategy
   constraint, looking for anything the structured strategies miss.

Hypotheses feed a composition engine that walks call-graph edges to
pair individual weaknesses into composite vulnerabilities.  Verifiable
compositions go through the same tool-grounded verification as
checklist items; non-verifiable ones are exported as
`composition-leads.json`.

Discovery-generated hypotheses that lack tool evidence resolve to
`dormant` (below the reporting threshold) rather than `dark`.
Checklist hypotheses without tool evidence still resolve to `dark`
(exported for `/validate`).

With multi-model consensus (`--model` x2+), disagreements where one
model calls suspicious and the other clean — with no mechanical
evidence — resolve to the lower status rather than the higher.


## Checker Synthesis (Mode 2)

When a confirmed finding suggests a repeatable pattern, the orchestrator
generates a codebase-wide checker:

1. Abstract the pattern from the specific finding
2. Generate a Semgrep or Coccinelle rule
3. Validate the rule with dual control: a positive fixture it must match
   and a negative control it must not (over-broad rules are refuted and
   refined iteratively)
4. Run it across the entire codebase
5. Each match is a new candidate to review

This is the KNighter pattern: one hypothesis → sweep the whole codebase.
Rules are stored in the project's rule library and can be replayed across
runs.

The same synthesis channel also runs on demand for chain-less suspicious
hypotheses during a run, and post-run against the witness backlog's dark
rows (see "Witness-backlog drain" under Post-run Workflows).


## Vocabulary Packs

RAPTOR uses vocabulary packs and concepts learned during study to recognize
project-specific APIs. Malformed packs produce warnings and reduce recognition;
they do not establish that an API is safe.

For extending detection rules and vocabulary, see the
[rule-authoring guidance](developers.md#engine-authoring-detection-rules).

## Cost forecasting

`--forecast` prints a low/central/high cost estimate and exits without LLM
calls. Uncapped runs also show a forecast before review starts.

```bash
libexec/raptor-audit run /path/to/code --out out/myrun --forecast
```

The estimate includes first-pass reviews, follow-up investigation, and support
work such as study and checker generation. Prior project results can improve
the estimate; unfamiliar projects have wider uncertainty. Follow-up work can
cost more than the initial reviews.

A forecast does not cap spending. Set `--max-cost` to enforce a budget. At run
completion, the report compares the forecast with recorded spend; detailed
costs are saved in `cost-breakdown.json`.


## Running long audits

Launch long audits from the main session or a terminal that can remain alive.
Claude Code subagent background shells have a time cap, commonly one hour.
Raise `CLAUDE_SUBAGENT_BG_SHELL_MAX_MS` before launching the harness if needed.

When RAPTOR detects that cap and no explicit `--max-time` is set, it reserves
time to save results before the shell is stopped. `--no-supervisor-bound`
disables that automatic time limit. A completed bounded run may still have
coverage gaps; start a new run to continue those gaps.

A first SIGTERM requests a graceful interruption and saves resumable state.
A second requests immediate exit after a best-effort save. Allow cleanup to
finish before restarting.

Watch progress without interrupting the run:

```bash
libexec/raptor-run-status <run-dir>
```

The status view shows heartbeat age, spend, and recent activity. Use
`--project [name]` to view a project's runs together.

### When model reviews fail

A function whose model review failed stays unreviewed. It gets no verdict, and
the summary and the report give the number of failed reviews with their error
classes. `review-failures.json` in the run directory lists the functions.
The console names them and the cause. An audit that went through its list but has
such functions ends with "Terminated: reviews_missing" and not with "complete".

RAPTOR stores model answers for 24 hours. An audit uses a stored answer only if it
leads to the finished review that it came from. If there is no such review, for
example because the earlier audit was deleted with `/project clean`, or if it was
made by another RAPTOR version, with other settings or when the file had other
content, the audit asks the model again. That is a normal call with a cost, and it
counts against the limits. A warning gives each reason once. Copies of a project in
different folders do not share answers for reviews, so a project that was moved or
renamed asks again once. Stored answers of other commands are not affected. An audit
asks a question at most once because of this rule; each of several review passes has
its own. If an audit was stopped after an answer arrived and before the review was
finished, the resume asks that question once more, and the first call keeps its cost.

If an answer cannot be kept for later audits, for example because the machine is
so slow that a time limit passes first, a warning says so. The finished reviews of
the audit are not affected. Each later audit asks such a question again once.

RAPTOR never uses a stored answer that was altered or damaged. If the file with the
answer cannot be verified, it counts as missing, and the model is asked again at
normal cost. If the link to the earlier review or that review itself was altered or
damaged, RAPTOR does not ask again by itself. The report names the function and the
reason. To continue, resume with `RAPTOR_LLM_CACHE=off`:

```bash
RAPTOR_LLM_CACHE=off libexec/raptor-audit resume <run-dir>
```

The resume then asks the model again for the functions without a review. Finished
reviews are kept, and the limits of the audit still hold.

If a very busy machine could not check a stored answer in time, the answer is not used
and nothing is charged. A resume checks it again. `RAPTOR_LLM_CACHE=off` helps here
too, at normal cost.

Every model call for a function counts against `--unit-model-call-limit`, also when the
audit was interrupted before the answer came. A resume goes on counting. If a function
has used up its limit and still has no review, the audit names it and prints the command
that helps: a resume with a higher `--unit-model-call-limit`. The higher limit holds for
that resume only and is recorded in the audit log. Finished reviews and stored model
answers are kept, and all earlier calls still count against `--max-cost`.

A new audit first brings the function list up to date with the source. This also
holds in a project, whose audits share one list: changed and new files are read
again, deleted files leave the list, and reviews of unchanged functions stay valid.
A function whose source changed after that is not reviewed, because its lines can
hold other code now. If a file is edited while the audit runs, the audit keeps its
finished reviews and stops after the present round of reviews. The console prints
the command that makes the list again and the one that resumes the audit.
If the file has the listed content again, for example after a save without changes,
only the function that the model had at that time stays open, and the resume
reviews it without a new list.

Some scripts in a target generate assembly. The list holds the generated functions as
well. If such a script cannot run, or fails, its functions are not in the list and are not
reviewed; the end of the audit and the report name the script and the reason.

| Outcome over the whole run | Exit code | Run status |
|---|---|---|
| At least one model review succeeded, others failed or were refused | 0 | Interrupted |
| Model reviews were due and none succeeded | 1 | Interrupted |
| Nothing to review, or everything skipped on purpose | 0 | Completed |
| Stopped by a cost or time limit with some reviews finished and others still open | 0 | Interrupted |
| Stopped by a cost or time limit before any review was finished | 1 | Interrupted |

A run is completed only when every function that was due has a model review. The
report and the console name the functions without one; a resume reviews them.
Earlier segments of a resumed run count. A verdict reused from another run does
not count as a review by this run. When no review succeeded, the report is still
written and marked as not reviewed. Fix the cause, such as the API key or the
model name, and resume the run.

### Resuming an interrupted run

Resume an interrupted run from its output directory:

```bash
libexec/raptor-audit resume "$OUTPUT_DIR"
```

Previously recorded decisions are checked against the target, remaining gaps
are recomputed, and the report combines all resumed segments. Booked spend
still counts against the original cost cap. Use `resume --help` for per-segment
budget overrides.

Changed source blocks resume by default. `--allow-drift` permits continuation
and re-reviews affected functions. The function list is made again first if
listed files changed. Completed runs require a new audit rather
than resume; prior eligible verdicts can be reused there.

With changed source, earlier CodeQL and Semgrep results of a changed file are not
used. A CodeQL database that no longer fits the source is made again and scanned.
The audit says so in one line.

Only one audit may write a run directory at a time. If another worker is still
active, wait for it to finish. Unverifiable or invalid lock state is reported
with recovery guidance; do not remove a live run's lock.

## Post-run Workflows

### Feedback loop

After `/validate` completes, import its results:

```bash
libexec/raptor-audit feedback --validation-report <dir>/findings.json \
    --annotations-dir "$OUTPUT_DIR/annotations" --audit-out "$OUTPUT_DIR"
```

Feedback appends corrections to the review journal while preserving earlier
entries. Supported human review notes can prevent automated feedback from
overriding a function's assessment.

A model-only disagreement cannot fully dismiss a tool-evidenced finding.
Without an appropriate mechanical disproof, the issue stays unresolved and is
flagged for re-review. Inspect the updated journal and supporting evidence.

### Witness-backlog drain

Hypotheses that available tools could not adjudicate can remain in
`witness-backlog.json`. The backlog commands attempt static checker generation
for those concerns without executing target witnesses.

```bash
libexec/raptor-audit backlog list --out "$OUTPUT_DIR"
libexec/raptor-audit backlog drain --out "$OUTPUT_DIR" \
    --target "$TARGET_PATH" --budget 5.00
```

`list` shows the ranked queue without LLM spend. `drain` requires a positive
USD budget and runs after the audit worker has stopped. Unanswered study
questions can delay attempts until the relevant contract is better understood.

A checker must pass its controls and produce a recorded tool result before a
row leaves the backlog. That result supplies evidence for review rather than
automatically confirming a vulnerability or completing function coverage.
Failed or refused attempts remain visible in `drain-report.json`; repeated
failures eventually stay parked. Use command help for sampling and study-ledger
options.

Two mechanical recovery verbs (no LLM spend) repair a damaged backlog.
`backlog reimport --out <dir> --graded <findings-graded.json>`
additively re-lists dark rows from a graded findings export when the
producer truncated the original listing. `backlog regrade --out <dir>
--overlay <grading.json>` moves listed unclassified dark rows into
concrete-CWE clusters named by a grading overlay (rows without a
well-formed `cwe_id` are counted and skipped; site dicts and the
drained ledger stay untouched).

### Staleness check

After source code changes:

```bash
libexec/raptor-audit stale --annotations-dir "$OUTPUT_DIR/annotations" \
    --target "$TARGET_PATH"
```

### Critique

Identify tool coverage gaps:

```bash
libexec/raptor-audit critique --out "$OUTPUT_DIR"
```

Reports functions with low sweep coverage, confirmed findings without
codebase-wide rules, and suspicious functions with untried tool types.

### Regenerate the report

Rebuild the audit summary from a run directory without re-running
anything:

```bash
libexec/raptor-audit report --out "$OUTPUT_DIR" [--target "$TARGET_PATH"]
```

When the run has no graded findings export (in-session reviews recorded
via `record`), one is derived from the review journal first so dark and
suspicious results reach `/validate` and cross-run dedup. Accepts the
standard report options (`--report-format`, `--report-output`,
`--no-report`).

### AST lookup

Extract one function's AST subtree and call targets — the same
mechanical view the orchestrator reviews from:

```bash
libexec/raptor-audit ast --file <source-file> --function <name>
```

### Review

Query audit state across all four layers:

```text
/review <file> [function]      # unified per-function view
/review findings               # all findings across runs
/review gaps                   # what needs review
/review coverage               # tool coverage
/review stats                  # entry counts, costs, coverage %
```


## Output

The output directory contains the reports below. Use `/review` for a
per-function view and the post-run commands above to investigate unresolved
concerns or incomplete coverage.

| File | Contents |
|------|----------|
| `audit-report.json` | Run summary, coverage, and costs |
| `findings.json` | Findings for review and `/validate` |
| `findings-graded.json` | Graded findings with a per-finding `verification_trace`: claim, scope, evidence markers, recorded tool states, scoped checks, assumptions, and evidence limitations |
| `verification-checks.json` | Retained tool-chain check observations: original claim and source identity, effective outcome, rule, reason, parameters, and checker payload |
| `claim-observations.json` | Unadjudicated claim history, revision conflicts, and links to recorded checker observations |
| `review-journal.jsonl` | Per-function decisions, hypotheses, tools, and costs |
| `gaps.json` | Functions selected for review in this run |
| `.audit-log.jsonl` | Detailed event trail; large logs may have numbered sibling files |
| `suppressions.jsonl` | Recorded suppression and skip decisions |
| `annotations/<source_path>.md` | Human-written review notes |
| `cost-breakdown.json` | Recorded spend by phase |
| `forecast.json` | Estimated cost band |
| `llm-telemetry.jsonl` | Per-call LLM usage and costs |
| `prep-profile.json` | Preparation timings and errors |

In `verification_trace`, unknown tool states are `null`; dispatched tools are
not automatically confirmations. Evidence markers identify recorded provenance,
not complete proofs. Assumptions from a review remain unverified, and missing
check details are reported as unavailable. Journal-derived exports identify
their source and may retain less detail than the live audit.

The trace's `check_results` links to observations in `verification-checks.json`.
Each link says whether the checked claim matches the final claim. Checker
payloads preserve supplied assumptions and diagnostic details; oversized or
unserializable payloads are marked incomplete. These are recorded observations,
not an exhaustive check history or a fresh validation of the source. Checks
outside the recorded tool-chain path and results from older runs can remain
unavailable.

Use `claim-observations.json` to inspect hypotheses considered before verdict
selection, including untested claims and proposed refutations. Its index links
claim revisions to recorded checker observations when an exact match is
available. Incomplete inputs remain unavailable; conflicting revisions remain
quarantined for inspection. This is review history, not additional findings or
proof that a claim is correct.

The graded JSON's `verification_summary` counts findings with and without
matching observations, separates other claims and unlinked records, and
summarizes outcomes by tool. It also exposes partial payloads and unavailable
source identities or checker assumptions. `verification-checks.json` includes
a summary of all retained records. These counts describe recorded observations,
not distinct tool executions or proven defects; they do not measure source
freshness or turn a missing record into evidence of safety.


## Integration

### /understand → /audit

`/audit` requires `context-map.json` from `/understand --map`.  If
missing, it runs the map automatically.  The context map provides
entry points, sinks, and trust boundaries that drive priority ordering.

### /scan → /audit

`/audit` does not need a scan first, but a `/scan` or `/agentic` run in the
same project gives it more to compare its reviews with. It uses the results
for every file that has not changed since. CodeQL starts by itself when it is
installed and has no results yet.

`/audit` prints which scan results it used, and the report repeats that line.

### Hypothesis seeds

Use `--hypothesis-seeds <file>` to provide candidate claims from another
analysis. The flag is repeatable, and a `sibling-hypotheses.json` file in the
output directory is picked up automatically. Seeds direct attention; every
claim still needs review and appropriate verification.

By default, seeds apply to functions with remaining coverage gaps. Add
`--seed-rereview` to request fresh reviews of already-covered functions. Those
reviews consume the normal budget and can displace never-reviewed functions
from a bounded run. Each seed requests at most one fresh review per audit,
including resumed segments. Seeds for unknown functions are reported as misses.

This version cannot audit a compiled program or a Ghidra project. `/audit`
says so before the start and asks no model. Audit the source folder instead.
The descriptions of binary audits on this page apply once this works again.

Binary audits automatically use available sibling-consistency analysis for the
same binary build. If compatible analysis is unavailable or the pass fails,
the report records why it was skipped. Use `--no-auto-siblings` to opt out.


### Token-enforcement map

For supported PHP targets, study can map entry points to known CSRF or nonce
checks. The map distinguishes direct or indirect calls, missing checks, and
unknown coverage. A recorded call does not prove that every path enforces the
check; review the source before relying on it.

```bash
libexec/raptor-audit token-map project --out <run-dir> --target <src>
libexec/raptor-audit token-map drift --prior <run-A> --current <run-B>
libexec/raptor-audit token-map sweep --out <run-dir> [--finding-id F-7]
```

`drift` compares runs. `sweep` produces hypothesis seeds for related entry
points after a token-related finding; the seeds still require review.


### /agentic → /audit

`/agentic --gap-audit` reviews functions left uncovered after scan-result
analysis. Analyzing an individual scanner finding does not count as reviewing
the whole function; earlier claims become context for a fresh audit review.

The post-pass uses the parent's checklist, CodeQL databases, and selected
models. `--gap-audit-share` reserves part of the parent budget for the audit
(default: 0.35). Results appear in the parent report's **Gap Audit Post-Pass**
section.

When the parent runs validation, audit findings join that selection. If a gap
audit is interrupted and resumed separately, follow the deferred validation
and feedback steps printed at completion; see
[Resuming an interrupted run](#resuming-an-interrupted-run).

### /audit → /validate

Findings are written in standard format.  `/validate` runs automatically
as a post-pass (unless `--no-validate`), filtering out false positives
by tracing reachability through the full Stage A--F pipeline.

### /audit → /review

`/review` reads the review journal, coverage store, context map, and
annotations to present a unified per-function view.

### Coverage accumulation

Coverage records persist across runs.  Each run reviews only the
remaining gaps, so successive runs progressively cover the codebase.
Scoped runs (`--scope <dir>`) write to the same project-level output
directory, so they accumulate into one audit trail.  In project mode,
`libexec/raptor-coverage-summary` shows the accumulation as a
`Progress:` trend line (reviewed counts per completed run).

### Target integer ABI

Source-directory integer checks default to the analysis host's C integer
layout. This is an assumption about the target's platform. Override it when
the deployment layout is known:

```bash
libexec/raptor-audit run /path/to/code --integer-abi lp64
```

Use `--integer-abi unknown` to leave layout-dependent checks inconclusive.
Supported binary-file targets derive their standard integer layout from the
binary platform instead of the analysis host. Unsupported or ambiguous binary
platforms remain unknown. Binary headers do not establish arbitrary
compiler-specific settings.

Logs and saved run configuration identify the selected layout and its origin.
Resume retains that selection, including when moved to a different host.

### Verification limits

A solver witness establishes a result only for the model it checked. Source
checks must also bind that model to the relevant declarations, access, guards,
and integer layout. Supplied or inferred arithmetic models alone do not prove
an application bug or refute a source claim.

Source-bound checks support a limited set of builtin integer and local-array
operations. Unsupported types, conversions, mutation, or control flow remain
inconclusive. A function-entry witness does not by itself establish application
reachability or satisfy a caller's contract. Inspect the recorded assumptions
and use independent verification where necessary.
