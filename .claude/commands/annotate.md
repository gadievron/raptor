---
description: Add, list, edit, or remove per-function annotations attached to source files
dispatch: libexec/raptor-annotate <subcommand> [args]
---

# /annotate

Per-function prose annotations stored as markdown mirroring the source tree.
Annotations capture audit-style notes on individual functions: a manual
"reviewed clean", a hypothesis-then-validate finding, a CWE label, or any
free-form prose.

Every add/edit stamps the invocation context into the metadata
(`tty=<which std fds were TTYs>`, `provenance=interactive-tty|non-tty`).
The `source` default is context-sensitive: `human` when the invocation is
interactive (any of stdin/stdout/stderr is a TTY), `agent` when none is.
Scripted callers that pass `overwrite=respect-manual` will not silently
clobber `source=human` notes.

**Storage:** `<base>/<source_path>.md` — one annotation file per source
file, with `## function_name` sections, an HTML-comment metadata line, and a
free-form prose body. The base directory defaults to the active project's
`<output_dir>/annotations`.

**Status enum:** `clean` (reviewed, no concern) / `suspicious` (real bug,
not exploitable) / `finding` (exploitable) / `dormant` (unreachable / dead
code) / `error`.

**Reader authority:** readers grant human-grade weight (Reflexion veto,
operator-tier FP primers, durable coverage evidence, IRIS spec promotion)
only to `source=human` notes with an interactive-TTY stamp (or legacy
pre-stamp notes); agent notes are hint-tier.

**Substrate:** `core/annotations/` — atomic write via tempfile + rename,
path-traversal defended (rejects `..` segments and absolute paths),
function-name and metadata-value validation prevents on-disk format
corruption.

## Usage

```
/annotate add <file> <function> [options]
/annotate ls [options]
/annotate show <file> <function> [options]
/annotate edit <file> <function> [options]
/annotate rm <file> <function> [options]
/annotate stale [options]
```

## Subcommands

| Subcommand | What it does |
|---|---|
| `add <file> <function>` | Write or update an annotation |
| `ls` | List annotations (filterable by file/status/source) |
| `show <file> <function>` | Render one annotation |
| `edit <file> <function>` | Open the source file's annotation .md in `$EDITOR` |
| `rm <file> <function>` | Remove an annotation; cleans up empty .md files |
| `stale` | List annotations whose stored source-line hash no longer matches, or whose source file no longer exists |

## Add options

| Option | Purpose |
|---|---|
| `--status VALUE` | `clean` / `suspicious` / `finding` / `dormant` / `error`, plus the role markers `sink` / `entry_point` / `trust_boundary`. IRIS spec promotion consumes `sink` / `entry_point` / `finding`; audit role binding consumes all three role markers |
| `--cwe CWE-XX` | CWE identifier |
| `-m, --body TEXT` | Annotation prose (operator-typed constants only — see note below) |
| `--body-file PATH` | Read body from file (`-` for stdin); required channel when the body quotes repo code or tool output |
| `--lines N-M` | Source line range; computes `metadata.hash` for staleness |
| `--target REPO_ROOT` | Where to find source for hash (default: cwd) |
| `--meta KEY=VALUE` | Extra metadata (repeatable) |
| `--checklist PATH` | Inventory `checklist.json` for auto-discovering function bounds when `--lines` is omitted |
| `--source VALUE` | `human` / `llm` / `agent`. Default: `human` when interactive (any std fd a TTY), else `agent` |
| `--overwrite MODE` | `all` (default) or `respect-manual` |

## ls options

| Option | Purpose |
|---|---|
| `--file PATH` | Show only annotations for one source file |
| `--status VALUE` | Filter by `metadata.status` |
| `--source VALUE` | Filter by `metadata.source` |
| `--cwe CWE-XX` | Filter by `metadata.cwe` (exact match) |
| `--rule-id PATTERN` | Filter by `metadata.rule_id` substring (e.g. `py/`) |
| `--grep TEXT` | Case-insensitive substring search across body + metadata |
| `--since 7d` | Annotation file mtime within window (`Nd`/`Nh`/`Nm`/`Ns`/`Nw`) |

## stale options

| Option | Purpose |
|---|---|
| `--target REPO_ROOT` | Source-tree root for hash recomputation (default: cwd) |

## Common option

`--base PATH` — annotation base directory. Defaults to this session's project's
`<output_dir>/annotations`. Required if no project is active.

## Body text channel

A body that quotes anything from the reviewed repo or from tool output (code
excerpts, error text, identifiers copied out of the target) carries
untrusted-derived bytes: retyped inline on a shell line, the shell expands
`$(...)`/backtick sequences inside it. Such bodies must travel via
`--body-file` — write the text to a file first (agents: the Write tool), then
pass the path (`-` reads stdin). Inline `-m` stays for short operator-typed
constants that quote nothing from the target.

## Examples

```
# Manual clean review
/annotate add src/auth.py check_password \
    --status clean -m "Reviewed: constant-time compare, no taint"

# Manual finding with CWE + staleness hash
/annotate add src/exec.py run_cmd \
    --status finding --cwe CWE-78 \
    --lines 42-58 --target ~/repos/myproj \
    -m "Confirmed shell injection via subprocess(shell=True)"

# Quick listing
/annotate ls
/annotate ls --status finding
/annotate ls --source human

# Inspect one record
/annotate show src/auth.py check_password

# Edit (opens .md in $EDITOR)
/annotate edit src/auth.py check_password

# Remove a record
/annotate rm src/auth.py old_function

# Find stale annotations after source edits
/annotate stale --target ~/repos/myproj
```

## Execution

Run via the Bash tool:

```bash
libexec/raptor-annotate <subcommand> [args]
```

`add` calls executed by the assistant run without a TTY and therefore
default to `source=agent` — leave that default alone. Do **not** pass
`--source human` from `/annotate`: the non-tty stamp would contradict it
and readers demote such notes to hint tier anyway. Human-grade
annotations come from the operator running the CLI interactively.

## Output

Output the result verbatim in a fenced code block. Do not summarise — the
operator wants exact paths, exact metadata values, and exact bodies.

## Base-dir resolution

The CLI resolves the annotation base in this order:

1. Explicit `--base PATH` argument
2. Active project's `<output_dir>/annotations`
3. Exit 2 with a hint to set `--base` or activate a project

So when a project is active (`/project use foo`), `/annotate ls` "just
works" without arguments.

## Conventions

- **`metadata.source=human`** marks a manual entry; it earns elevated
  weight in readers only together with an `interactive-tty` provenance
  stamp (or on legacy pre-stamp notes). Scripted callers pass
  `overwrite=respect-manual` so they skip rather than overwrite a
  human-source record.
- **`metadata.hash`**: a short sha256 prefix of the function's source
  lines, captured at add time when `--lines N-M --target REPO_ROOT` is
  provided. Used by `/annotate stale` to detect annotations whose source
  has drifted.
- **Extra meta keys with readers** (set via `--meta KEY=VALUE`):
  `hypothesis=TEXT` — the claim being recorded; the audit FP-feedback
  primer quotes it as the pattern snippet in preference to the body's
  first line. `rule_id=ID` — the detection rule the note refers to;
  filterable via `/annotate ls --rule-id`, matched by audit checker
  synthesis and SAGE finding enrichment. `lines=N-M` — dash form
  required; the coverage importer falls back to this range when the
  function is absent from the run's inventory checklist (distinct from
  the `--lines N-M` add option, which computes the staleness hash and
  stores `start_line`/`end_line`).
- **Function names**: top-level functions use bare names (`process`);
  class methods use dotted form (`MyClass.process`).
- **Path traversal**: `../etc/passwd` is rejected before any filesystem
  access, regardless of `--base` value.
