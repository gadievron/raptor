---
description: Autonomous crash root-cause analysis for C/C++ bugs
dispatch: skill
---

# /crash-analysis - Autonomous Crash Root-Cause Analysis

Analyzes security bugs from bug tracker reports with full root-cause tracing.

## Usage

```
/crash-analysis <bug-tracker-url> <git-repo-url>
```

## What This Does

0. Starts the run lifecycle: `libexec/raptor-run-lifecycle start crash-analysis` — the printed `OUTPUT_DIR=<path>` is the run directory for every artifact below (project-aware: with an active project the run lands in the project tree and is typed `crash-analysis`). On success finish with `libexec/raptor-run-lifecycle complete "$OUTPUT_DIR"`; on failure `libexec/raptor-run-lifecycle fail "$OUTPUT_DIR" "<error>"`. If `start` fails, STOP and report the error.
1. Dispatches the fetch-only `crash-report-fetcher` agent to retrieve the bug report and write a schema-gated `bug-report.json` into `$OUTPUT_DIR`
2. Validates the artifact (`libexec/raptor-validate-schema bug-report`)
3. Clones the repository into `$OUTPUT_DIR/repo` via the sandboxed helper (`libexec/raptor-clone-repo <url> "$OUTPUT_DIR/repo"`)
4. Downloads report attachments via `libexec/raptor-fetch-attachment`
5. Reads README to determine build process
6. Rebuilds with AddressSanitizer and debug symbols
7. Reproduces the crash
8. Generates execution traces, coverage data, and rr recordings
9. Performs root-cause analysis with validation loop
10. Produces confirmed root-cause hypothesis
11. Records the result mechanically: `libexec/raptor-crash-analysis-outcome "$OUTPUT_DIR"` appends a stamped verified-outcome row derived from the on-disk artifacts (confirmed hypothesis + rr recording), so `libexec/raptor-verified-outcomes` and `/project` views surface the confirmation. Run it even when no hypothesis was confirmed — it records nothing and says so.

## Example

```
/crash-analysis https://trac.ffmpeg.org/ticket/11234 https://github.com/FFmpeg/FFmpeg.git
```

## Output

Results are saved to the lifecycle run directory (`OUTPUT_DIR`, a `crash-analysis-*` dir under the active project or `out/`) including:
- `bug-report.json` - Structured bug-tracker facts (provenance-stamped, schema-gated)
- `repo/` - Sandboxed clone of the target repository
- `attachments/` - Crash inputs downloaded from the report
- `rr-trace/` - Deterministic replay recording (can be shared for debugging)
- `traces/` - Function execution traces (viewable in Perfetto)
- `gcov/` - Code coverage data
- `root-cause-hypothesis-*.md` - Analysis documents
- `root-cause-hypothesis-*-confirmed.md` - Validated analysis
- `verified-outcomes.jsonl` - Stamped outcome row (step 11); `verified` only with a replayable rr recording, `inconclusive` otherwise

## Requirements

The following tools must be installed:
- **rr**: Record-replay debugger (`apt install rr` or build from source)
- **gcc/clang**: With AddressSanitizer support
- **gdb**: For debugging
- **gcov**: For code coverage (bundled with gcc)

## Workflow Details

This command invokes the `crash-analysis-agent` (no network tools) which orchestrates:
1. **crash-report-fetcher**: Fetches the bug tracker page (WebFetch pinned to the operator URL's domain) and writes `bug-report.json`
2. **crash-analyzer**: Performs deep root-cause analysis using rr traces
3. **crash-analysis-checker**: Validates the analysis rigorously
4. **function-trace-generator**: Creates function execution traces
5. **coverage-analyzer**: Generates code coverage data

The analysis follows a hypothesis-validation loop - if the checker rejects a hypothesis, the analyzer is re-invoked with feedback until a valid root cause is confirmed.

## Skills

(in `.claude/skills/crash-analysis/`):
- `rr-debugger` - Deterministic record-replay debugging
- `function-tracing` - Function instrumentation with -finstrument-functions
- `gcov-coverage` - Code coverage collection
- `line-execution-checker` - Fast line execution queries

---
