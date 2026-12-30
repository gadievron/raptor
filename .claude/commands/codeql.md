---
description: CodeQL deep static analysis with dataflow validation
dispatch: python3 raptor.py codeql
---

# /codeql - RAPTOR CodeQL Analysis

**`--help` / `-h`:** If the user passes only `--help` or `-h`, run `python3 raptor.py codeql --help` and present its output. That command is side-effect-free (no run, lifecycle, output directory, or LLM dispatcher) and is the authoritative flag list for the codeql child parser — do NOT start a scan or hand-summarise flags from this doc. One exception: `--analyze` is a raptor.py-level sentinel stripped before the child parser runs, so it does not appear in that help output (the default `--scan-only` does).

Runs CodeQL deep static analysis with dataflow validation. Slower but finds complex vulnerabilities that Semgrep misses (tainted flows, use-after-free, injection chains).

After completion, read `summary.md` from the output directory and show its
mechanically generated quick view in the conversation. Preserve counts, scanner
levels, Unconfirmed labels, and incomplete-tool warnings; do not replace the
result with “a report was written” or infer exploitability from raw SARIF.
Use the printed summary if persistence failed. `--report-format` selects
Markdown, JSON, HTML, or XML (repeatable), `--report-output` selects a destination,
and `--no-report` keeps the summary and evidence while disabling full reports.

With `--analyze`, also read `autonomous_summary.json`. Findings listed under
`not_analysed` have no verdict: show their number and the reason, and never call
them safe or not exploitable. The command exits with status 1 only if none of
the selected findings was analysed; the results of the scan are valid even then.

## Usage

```
python3 raptor.py codeql --repo <path> [options]
```

## Options

| Option | Description |
|--------|-------------|
| `--repo <path>` | Repository path (required) |
| `--languages <list>` | Comma-separated languages (auto-detected if omitted) |
| `--scan-only` | Scan only — produce SARIF, skip LLM analysis (default) |
| `--analyze` | Enable LLM-powered autonomous analysis + exploit generation |
| `--build-command <cmd>` | Custom build command for database creation |
| `--extended` | Use extended security suites (more rules, slower) |
| `--force` | Force database recreation |
| `--max-findings <n>` | Max findings to analyse (with `--analyze`) |
| `--taint-crossfile-mad` | Stage the taint seed packs (plus the project's operator-grade IRIS taint specs) as models-as-data extension packs on the standard python/javascript suites; writes `taint-mad-augmentation.json` naming the augmented sink surfaces. Additive detection only; default off. |
| `--project <name>` | Pin the run to a named project (or `-` for explicitly projectless). Wins over the session binding and the last-activated default; invalid names are a hard error, never a fallback. |

## SMT Dataflow Pre-Check

When `--analyze` is enabled, dataflow findings are routed through an SMT
pre-check before the full LLM analysis (`core/smt_solver/path_feasibility.py`,
driven from `packages/codeql/dataflow_validator.py`):

1. The LLM extracts branch conditions from each path step as structured predicates
   (`"size > 0"`, `"offset + length <= buffer_size"`, etc.)
2. Z3 checks whether those conditions are **jointly satisfiable**
3. The result is **diagnostic only** — the predicates are LLM-extracted, not
   source-bound, so the verdict never suppresses a finding, never skips the full
   LLM call, and never caps a confidence score. Full LLM validation always runs.
4. **unsat** → the encoded conflicts are injected into the analysis prompt as a
   hint (with an explicit note that the diagnostic cannot refute the source path)
   and recorded in `smt_diagnostics.conflicts`
5. **sat** → concrete satisfying values injected into the prompt as
   "Diagnostic model values: …" and recorded in `smt_diagnostics.model`
   (the `prerequisites` field of `DataflowValidation` is filled only from the
   LLM response)
6. **None** → Z3 unavailable or conditions unparseable; full LLM analysis runs
   without the hint

Requires `z3-solver` (`pip install z3-solver`). Degrades gracefully when absent.

**Best coverage:** CWE-190 (integer overflow, **including 32-bit wraparound** —
the extraction LLM emits per-path width/signedness hints so Z3 models the right
C type semantics), CWE-120/122 (buffer size checks), CWE-193 (off-by-one),
CWE-476 (null deref). String-based findings (CWE-89) fall through to LLM analysis.

## Trust escalation on degraded builds (interactive sessions only)

Two run-output hints mark places where a trust decision — not a retry — is what
unblocks better results. After the run completes (never mid-pipeline), offer the
decision as a structured choice (see CLAUDE.md § INTERACTIVE PROMPTS). Run
`libexec/raptor-may-ask` first; only if it prints `interactive` AND the
AskUserQuestion tool is available, ask. Quote the actual hint text from the run
output in the question — with non-printables escaped (the hint may embed
target-derived file names).

**Trigger A — buildless extraction warning** (output contains
"buildless mode: N extractor diagnostic(s) mention unresolved includes; types
and dataflow may be missing. Use --traced-build with the project build settings
and inspect extractor logs for remaining failures", or the no-diagnostics form
"buildless mode: database created without executing the build; TUs needing
build-generated headers may be partially analysed"):

1. **Keep buildless (Recommended)** — accept the results as-is; TUs needing
   build-generated headers stay partially analysed. No repo code is executed.
2. **Re-run with `--traced-build`** — grants for that one run: CodeQL executes the
   repo's build system (attacker-controlled build scripts from the scanned repo) to
   extract with full build context.
3. **Persist `/project trust build`** — grants: every future `/codeql` and `/agentic`
   run on this project does traced-build extraction (per-run `--no-traced-build`
   still overrides), AND repo-declared build-flags evidence (fortify /
   stack-protector) becomes suppression-grade in source-intel's verdict policy on
   the corpus Validator lane (no per-run flag pair; the marker is the only
   control). `build` does NOT imply `config`.

**Trigger B — strict trust checks skipped an LLM-assisted step** (output warns the
target repo has dangerous Claude Code config and says "Pass --trust-repo to
override"):

1. **Keep strict (Recommended)** — the run stands; repo-provided Claude Code /
   CodeQL configuration stays quarantined.
2. **Re-run with `--trust-repo`** — grants for that one run: lifts the cc_trust +
   codeql_trust strict checks, so repo-provided Claude Code config and CodeQL
   packs/configs are honoured.
3. **Persist `/project trust config`** — grants: the `--trust-repo` umbrella
   (cc_trust + codeql_trust) on every future run of this project (per-run
   `--no-trust-repo` still overrides).

**Non-interactive fallback (both triggers):** current behavior — proceed with the
degraded results and surface the hint text plus the flag / trust-marker escape
hatches in the run summary. Never set a trust marker or add a trust flag without an
explicit operator selection.

## Examples

```bash
# Scan only (default) — produces SARIF
/codeql --repo /tmp/vulns

# Full autonomous analysis (includes SMT dataflow pre-check if z3 installed)
/codeql --repo /tmp/vulns --analyze

# Specific language with custom build
/codeql --repo /tmp/vulns --languages cpp --build-command "make"
```

---
