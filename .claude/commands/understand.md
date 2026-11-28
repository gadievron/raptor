---
description: Map attack surface, trace data flows, hunt vulnerability variants
dispatch: skill
---

# /understand - RAPTOR Code Understanding

You cannot find bugs if you don't have a deep, adversarial code understanding and comprehension for said codebase. This helps map the attack surface, trace data flows, hunt for vulnerability variants and so much more.....

It is a work in progress, remember that. 

## Dispatch routing

This command is mode-routed — there is no single CLI to call blindly:

| Case | Route |
|------|-------|
| `<target>` is a compiled artefact (ELF/Mach-O/PE/JAR/APK/...) with `--map` | `libexec/raptor-understand --map --target <t> --out "$OUTPUT_DIR"` (mechanical, no LLM) |
| `<target>` is a `.gpr` / `re-database.json` / a binary run dir (or a binary whose RE database already exists) with `--study` | `libexec/raptor-binary-study <t> "$OUTPUT_DIR" [--identifier ...] [--concept ...] [--model M \| --prep-only]` (decomp-tree + standard study pipeline) |
| `<target>` is a RAW BINARY with `--study` and NO RE database exists yet | `libexec/raptor-binary-study-oneshot <t> "$OUTPUT_DIR" [same flags]` (one lifecycle: onramp/import → deep study — see Binary `--study` below) |
| `--model` passed with `--hunt` or `--trace` | `libexec/raptor-understand` (multi-model substrate) |
| Everything else — source-tree `--map`, `--trace`, `--hunt`, `--teach`, `--study` | **In-session workflow below** (you are the LLM); `libexec/raptor-understand` rejects source-tree `--map` by design |

## Usage

```
/understand <target> [--map] [--trace <entry>] [--hunt <pattern>] [--teach <subject>]
                     [--study <scope>] [--out <dir>] [--model <name> ...]
```

If no mode flag is given, default to `--map`.

For the native binary `--map`, multi-model `--hunt` / `--trace`, and
`--resume` routes, forward `--report-format markdown|json|xml` (repeatable),
`--report-output <path>`, and `--no-report` to `libexec/raptor-understand`.
Explicit exports summarise the captured result; they do not run analysis again.
Without these options, native output and the on-screen summary remain unchanged.
Display that mechanical summary to the operator, rather than only saying a file
was written. Keep model failures, carried checkpoints and drift warnings visible.

Portable files default to `<out>/portable-reports/`. For source-tree analysis,
the report destination must be outside the analysed tree; choose an external
`--report-output` directory if the run directory is inside it. The receipt keeps
item totals, bounded model/error metadata and recorded costs, with detailed items
in native JSON. Costs already include carried checkpoints; zero or missing cost
does not prove no work was billed. Analysis agreement is not a validation verdict.
These native options do not change the routing of in-session source-tree modes.

### Compiled / black-box targets

If `<target>` is a single ELF, Mach-O, PE, Java class/JAR, APK, .NET, Go or
Rust artefact rather than a source tree, route `--map` through the binary
substrate:

```bash
libexec/raptor-understand --map --target <resolved_target> --out "$OUTPUT_DIR"
```

This writes the same `context-map.json` bridge artefact, plus
`binary-manifest.json`, `binary-evidence.json`, `binary-checklist.json`,
`binary-decompilations.json`, `binary-validation-handoff.json`,
`binary-analysis-report.md` and `graph/binary-graph.sqlite`.

The binary path is evidence-first by design:
- import tables and xrefs are surfaced as candidates, not silently promoted to vulnerabilities
- runtime evidence is only ingested from an explicit `/frida` run via `--runtime-dir`
- fuzz witnesses are only ingested from an explicit `/fuzz` run via `--fuzz-dir`
- SMT is only run against explicit conditions supplied in `--constraint-file`
- no trust boundary or unchecked flow is invented when the binary evidence cannot prove it
- Mach-O slices, app bundle metadata and Objective-C / Swift selectors are structure, not attacker-control claims

### Binary `--study`

For a compiled artefact, `--study` routes through
`libexec/raptor-binary-study`: it materializes the binary's RE
database (`re-database.json` — produced by a prior
`raptor-ghidra import --decompile-all` or attach; the binary `--map`
pipeline writes its own artifact family, not this one) as a
**decomp-tree** (pseudo-source: one C-like
file per call-graph community, a synthesized `types.h`, and a
`decomp-map.json` sidecar resolving every file:line back to
`function@address`), then drives the STANDARD study pipeline over
it. `domain-model.json` comes out schema-identical, so /audit's
vocabulary, IRIS, and every other consumer work unchanged.

**One-shot raw-binary route.** When the input is a RAW BINARY and no
RE database resolves for it yet, do NOT run `raptor-binary-study`
directly (it refuses by design — it never imports the hostile bundle
itself). Dispatch the one-shot orchestrator instead, under the same
single run lifecycle you already started:

```bash
libexec/raptor-binary-study-oneshot <resolved_target> "$OUTPUT_DIR" \
    [--identifier ...] [--concept ...] [--model M] [--max-cost USD]
```

It sequences the EXISTING tools: `raptor-ghidra import <binary>
--decompile-all` (the landed raw-binary onramp — creates the Ghidra
project via analyzeHeadless, or degrades to the r2/objdump fallback
importers when no Ghidra install exists) into
`$OUTPUT_DIR/ghidra-import/`, then `raptor-binary-study` over the
produced database, passing the created `.gpr` for between-pass
incremental decompilation. A cached database (a prior import of the
same binary) is reused without re-importing. Failure modes: an
OCCUPIED import destination is terminal per the landed semantics —
the error names the operator's two options (pass the existing `.gpr`
to `raptor-binary-study` directly, or remove the directory); a
degraded (Ghidra-less) import produces a symbols-only database and
the study warns it sees call structure and types only.

**Map→study bridge.** Pass 1 of every binary study is mechanically
seeded from a prior binary `--map` run (and `binary-hunt-*.json`
artifacts) when one is discoverable — co-located `--out`, project
sibling, or global `out/`, identity-gated by the binary's content
anchor. Seeds enter at the distinct `bridge_seed` tier BELOW
operator identifiers, are jointly budget-capped with SAGE prior
recall, and are listed (with why + the "seed selection is
target-influenced" honesty line) in the study report's Seed
Provenance table. `--no-bridge-seeds` opts out.

Running phase 2:
- default (no flag): the full study loop runs mechanically via the
  configured LLM (or the claude CLI transport when none is
  configured); `--model <name>` overrides the model. Both drive
  prep → LLM study-run → reading-list drain, bounded passes. With
  `--gpr <project.gpr>` the loop decompiles bounded batches of
  functions the reading list asks for between passes.
- `--prep-only`: prep writes `study-list.json`; YOU are phase 2 —
  follow the in-session study workflow below over the decomp-tree,
  citing decomp-tree file:line as evidence, then run
  `libexec/raptor-binary-study <input> "$OUTPUT_DIR" --finalize` to
  apply the confidence ceiling mechanically.

Binary confidence discipline (enforced mechanically at the end of
the `--model` loop, or by `--finalize` after in-session phase 2):
decompilation is derived evidence — EVERY concept/invariant in a
binary study clamps to at most `traced`, carries a
`decompiled-evidence` tag, and never keeps a compiled mechanical
rule (a fabricated external citation cannot lift the ceiling: the
receipt verifier confines evidence to the tree, so no external
citation can verify). The clamped model is re-promoted to the
project-canonical store so /audit sees the ceiling. The audit joins
the vocabulary via normalized function names (r2 `sym.`/`fcn.`
decorations are stripped at the scoring boundary) and decomp-tree
filenames. The tool never imports the hostile bundle itself; it
refuses when no database exists.

For deeper evidence after the static map:

```bash
libexec/raptor-understand --map --target <resolved_target> --out "$OUTPUT_DIR" \
    --runtime-dir <frida-run-dir> --fuzz-dir <fuzz-run-dir> \
    --constraint-file <conditions.json> --compare <older-binary> \
    --slice-arch <arm64|x86_64> --max-decompile 50
```

### Multi-model mode (opt-in)

For `--hunt` and `--trace`, you can pass one or more `--model` flags to
run independent analyses across multiple LLMs and correlate the results.
Each model produces its own findings; the substrate identifies items
where models agree (high confidence) vs. disagree (worth a closer look).

```
/understand <target> --hunt "<pattern>" --model claude-opus-4-7 --model gpt-5
/understand <target> --trace traces.json --model claude-opus-4-7 --model gpt-5
```

**When to dispatch to libexec instead of running in-session:** if the
user passes `--model` AND the mode is `--hunt` or `--trace`, you MUST
run the work via `libexec/raptor-understand` (multi-model substrate)
rather than doing the analysis here. Without `--model`, or for `--map`
/ `--teach` regardless, follow the in-session workflow below.

## Execution

**Mechanical binary map path (when `<resolved_target>` is a single compiled artefact):**

```bash
libexec/raptor-understand --map --target <resolved_target> --out "$OUTPUT_DIR"
```

This path does not use an LLM. It writes a `map-result.json` summary beside
the binary evidence artefacts and keeps source-tree `/understand --map`
unchanged.

**Multi-model path (when `--model` is present with `--hunt` or `--trace`):**

The hunt pattern often quotes target-derived text (sink excerpts, bug shapes
from `--study`, identifiers from the scanned repo) — never retype that onto
the shell line. Write the pattern to `$OUTPUT_DIR/hunt-pattern.txt` with the
Write tool, then pass the file:

```bash
libexec/raptor-understand --hunt-file "$OUTPUT_DIR/hunt-pattern.txt" --target <resolved_target> \
    --out "$OUTPUT_DIR" --model <name> [--model <name> ...]
```

(Inline `--hunt <pattern>` remains only for run-controlled tokens that quote
nothing from the target, e.g. `--hunt EP-001` or `--hunt sink:shell_exec`.)

Optional: add `--rank` to reorder the merged hunt items
most-promising-first (listwise LLM ranking) before
`hunt-result.json` is written. Ordering only — never filters an
item; head-capped (first 200 items) and budget-capped; not
available with `--hunt-tool slopsquat`. On claude-code-only
installs the ranking runs through the session transport — expect
extra minutes on large lists.

For `--trace`, point at a JSON file containing the trace list:
```bash
libexec/raptor-understand --trace <traces.json> --target <resolved_target> \
    --out "$OUTPUT_DIR" --model <name> [--model <name> ...]
```

The shim writes `hunt-result.json` or `trace-result.json` to `$OUTPUT_DIR`
and prints a one-screen summary. After it returns, surface the summary
to the user and point them at the result file.

**Resume (multi-model `--hunt`/`--trace` only):** the shim pins the run's
resolved options (`understand-run-config.json`, plus a traces snapshot for
`--trace`) and checkpoints each model's finished result as produced
(`understand-checkpoints/`). If the run is interrupted (SIGTERM/Ctrl-C exits
130 and marks the lifecycle `interrupted`; a hard kill leaves `running` with a
dead worker, which resume also accepts), re-enter it as the SAME run:

```bash
libexec/raptor-understand --resume "$OUTPUT_DIR"
```

Checkpointed models return their persisted results at no new cost (their
recorded spend carries into the resumed run's continuous accounting); only the
remaining models dispatch, capped by the original budget minus booked spend.
Configuration comes from the pinned config — do not pass `--target`, `--out`,
or `--model`. Gates: a completed run is never resumed (`--reopen` handles the
contradicted case where `completed` was stamped without a `*-result.json`);
target files referenced by checkpoints are re-hashed against the tree NOW, and
any drift refuses the resume unless `--allow-drift` (which carries the results
loudly and stamps `resumed_with_drift` into the payload). A successful resume
completes the run's lifecycle itself — do not run the Step 5 `complete` stub
after `--resume`.

**In-session path (no `--model`, or `--map` / `--teach`):**

**Step 1: Start the run and build inventory:**
```bash
libexec/raptor-run-lifecycle start understand --target <resolved_target>
```
Use the first `OUTPUT_DIR=<path>` line printed by the lifecycle stub for all subsequent steps.

```bash
libexec/raptor-build-checklist <resolved_target> "$OUTPUT_DIR"
```

**Step 1.5: Load threat model context** (if a project threat model exists):

```bash
libexec/raptor-threat-model prompt-block <resolved_target>
```

The target path rides as argv data — never paste it into a `python3 -c` program (the shell expands `$(...)` inside a double-quoted block before python runs). It prints the prompt block, or `No project threat model found.`

When present, use it as operator-owned context during analysis:
- For `--hunt`: use `known_bug_shapes` to seed variant patterns and `focus_areas` to prioritise search locations
- For `--map`: use `in_scope_vuln_classes` and `out_of_scope_vuln_classes` to weight sink classification
- For `--trace`: use `verification_expectations` to guide evidence collection
- Still prove all claims from code — the threat model steers priority, not conclusions

**Step 2: Do the analysis** (map, trace, hunt, teach — see skill files).

**Step 3: Record coverage** (for `--map` — list every item you examined):

Write a JSON file listing every function, global, struct, and macro you examined, then pass it to the coverage tool **with `--map-grade`**:
```json
// $OUTPUT_DIR/map-examined-items.json
[
  {"file": "src/auth.c", "item": "check_pw"},
  {"file": "src/auth.c", "item": "credentials"},
  {"file": "src/db.c", "item": "query"}
]
```
```bash
libexec/raptor-coverage-summary "$OUTPUT_DIR" --mark-file "$OUTPUT_DIR/map-examined-items.json" --map-grade
```

`--map-grade` is mandatory for map-phase recording: it stores the marks on
the `understand` coverage record (examination evidence, scanned depth), so
`/project coverage` shows what was examined WITHOUT granting review credit.
A plain `--mark`/`--mark-file` from the map phase would count every mapped
function as reviewed and exclude it from later audit review plans — mapped
functions must stay in the review gap until an actual review pass covers them.

**Step 4: Generate diagrams** (for `--map` or `--trace`):
```bash
libexec/raptor-render-diagrams "$OUTPUT_DIR"
```

**Step 5: Complete the run.** Skip this step entirely if you skipped Step 1 because `--out` was already resolved by another command's lifecycle (e.g. the `/audit` mapping phase) — that command owns the run and finalises it itself; completing it here stamps the owner's run `completed` while its real work hasn't started. `--command understand` makes the stub refuse mechanically in that case.

Replace `<your-model-id>` with your exact model ID from your system prompt (e.g. `claude-opus-4-7`) — it records which model performed the analysis, which only you (the harness) know (RAPTOR's Python can't read `/model`). If you don't know your model ID, drop the `--model` flag entirely; the run still completes, the model is just left unrecorded.
```bash
libexec/raptor-run-lifecycle complete "$OUTPUT_DIR" --command understand --model <your-model-id>
```

**On failure** (at any point — same ownership rule: skip if you skipped Step 1):
```bash
libexec/raptor-run-lifecycle fail "$OUTPUT_DIR" "error description" --command understand
```

## Modes

| Flag | What it does |
|------|-------------|
| `--map` | Build context: entry points, trust boundaries, sinks |
| `--trace <entry>` | Trace one data flow source → sink with full call chain |
| `--hunt <pattern>` | Find all variants of a pattern across the codebase |
| `--teach <subject>` | Explain a framework, library, or code pattern in depth |
| `--study <scope>` | Extract semantic concepts (ownership, lifetime, contracts) → `domain-model.json` |

Modes combine and run in order: map → trace → hunt → teach. This matches the natural attack progression, so build context first, then trace a specific flow, then hunt for variants. Running `--map --trace EP-001` first maps, then traces the specified entry point.

`--study` runs independently — it is a separate pipeline (study-prep → LLM extraction → synthesis) that produces `domain-model.json`. Its output feeds into `--teach` via SAGE or local file lookup. Do not combine `--study` with other modes in a single invocation. Study is multi-language: C/C++ resolve through the study-prep corpus; Python, Go, Java, JavaScript/TypeScript, Rust, PHP, Kotlin, C#, and Swift identifiers resolve in-process (unresolvable identifiers are returned as unresolved with a reason, never guessed).

## Examples

```
# Understand a codebase before scanning it
/understand ./src --map

# Trace a specific endpoint's data flow
/understand ./src --trace "POST /api/v2/query"

# Find all variants of a finding from validation
/understand ./src --hunt FIND-001

# Learn semantic concepts (ownership, lifetime, contracts)
/understand ./src --study crypto/

# Understand an unfamiliar pattern before tracing
/understand ./src --teach SQLAlchemy

# Full workflow: map, then trace highest-risk flow
/understand ./src --map --trace EP-001

# Hunt for variants, write output for validator to consume
/understand ./src --hunt "cursor.execute with f-string" --out out/my-validation/
```

## Integration with Validation Pipeline

**Shared inventory:** `--map` runs `build_checklist()` first (MAP-0 step) to produce `checklist.json` with SHA-256 checksums. This is the same inventory used by `/validate` Stage 0. Coverage tracking is cumulative across both skills.

Understanding output feeds into Gadi & JC's epic exploitability validation:

- `checklist.json` → shared source inventory with coverage tracking
- `context-map.json` → pre-populates `attack-surface.json` for Stage B
- `flow-trace-*.json` → confirms reachability for Stage C
- `variants.json` → expands `checklist.json` scope for Stage 0

**Automatic bridge:** `/validate` Stage 0 automatically finds and imports `/understand` output. No `--out` alignment needed — the bridge searches co-located files, project siblings, and global `out/` (matching by target path and SHA-256 freshness). Just run both commands:
```
/understand ./src --map
/validate ./src
```

This works with or without a project. With a project, sibling runs are found first. Without a project, the bridge matches by `checklist.json` target path across `out/`.

## Skill Files

Load before executing:
- `.claude/skills/code-understanding/SKILL.md` — gates, config, output format
- `.claude/skills/code-understanding/map.md` — for `--map`
- `.claude/skills/code-understanding/trace.md` — for `--trace`
- `.claude/skills/code-understanding/hunt.md` — for `--hunt`
- `.claude/skills/code-understanding/teach.md` — for `--teach`
- `.claude/skills/code-understanding/study.md` — for `--study`

## Output

All JSON outputs write to `$WORKDIR` (resolved by `raptor-run-lifecycle start`, or `--out <dir>`).

| File | Mode | Contents |
|------|------|----------|
| `context-map.json` | `--map` | Entry points, trust boundaries, sinks |
| `flow-trace-<id>.json` | `--trace` | Step-by-step data flow with attacker control assessment |
| `variants.json` | `--hunt` | All pattern matches, taint status, root-cause groups |
| `diagrams.md` | `--map`, `--trace` | Mermaid diagrams (auto-generated) |
| `domain-model.json` | `--study` | Concepts, invariants, contracts |
| *(none)* | `--teach` | Inline explanation — no file written |

Binary `--map` also writes:

| File | Contents |
|------|----------|
| `binary-manifest.json` | Content hash, format, architecture, import capabilities, runtime markers |
| `binary-evidence.json` | Every mechanical observation with tier, tool and reproducibility |
| `binary-checklist.json` | Address-stable function, class, callback and evidence handoff inventory |
| `binary-decompilations.json` | Persisted pseudocode for the reviewed high-value functions |
| `binary-validation-handoff.json` | What evidence exists and what is still missing before a finding can be promoted |
| `binary-analysis-report.md` | One-screen operator summary and explicit non-claims |
| `graph/binary-graph.sqlite` | Queryable binary graph memory |

---
