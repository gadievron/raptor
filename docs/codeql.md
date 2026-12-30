# CodeQL

[Documentation index](README.md)

Deep static analysis with semantic dataflow queries. CodeQL builds a
database from compiled (or extracted) source, then evaluates queries
that model taint propagation, control-flow predicates, and type
relationships -- finding vulnerabilities that pattern-matching tools
like Semgrep cannot reach.

RAPTOR wraps the CodeQL CLI into a fully autonomous pipeline: language
detection, build orchestration, database creation, query execution,
and -- optionally -- LLM-powered analysis with exploit generation.

**Related documentation:**
[static analysis](static-analysis.md) |
[binary analysis](binary-analysis.md) |
[sandbox](sandbox.md)


For a first analysis, check [prerequisites](#prerequisites), prepare the
CodeQL installation, then follow [Usage](#usage). For a disconnected host,
complete the [airgapped setup](#airgapped-setup) before entering that environment.

**On this page:**

- [Container installation](#container-installation)
- [Usage](#usage)
- [Pipeline](#pipeline)
- [Autonomous Analysis (`--analyze`)](#autonomous-analysis---analyze)
- [Custom Queries](#custom-queries)
- [Supported Languages](#supported-languages)
- [Prerequisites](#prerequisites)

## Container installation

`/codeql` needs RAPTOR's full sandbox, which a stock Docker container does not
allow; there it stops with exit code 3 before it analyses anything. Start the
container with the three `--security-opt` options under "Mount namespace
unavailable" in [the sandbox guide](sandbox.md), as an ordinary user, on a host
that allows unprivileged user namespaces. `/scan` runs without them, unless you have
a models config.

The devcontainer image ships a first-use installer. The first CodeQL analysis
downloads the pinned platform-specific CodeQL bundle directly from GitHub into
the operator's cache. The bundle includes the CLI and compatible standard query
and library packs, with precompiled standard queries. The installer
verifies the pinned archive size and SHA-256, and reuses that installation on
later runs. Linux x86-64 and ARM64 are supported. Installation completes before
RAPTOR enters the analysis sandbox; an interrupted or invalid download fails
the command without publishing a partial installation.

RAPTOR's additional query packs may still download dependencies when first
used. Preparing those dependencies for an airgapped deployment is separate
from installing the bundle.

To install ahead of time (including before an offline session), run:

```sh
codeql --raptor-install
```

`codeql --raptor-status` reports installation status without downloading.
Version probes also avoid downloads; run `codeql --raptor-install` first if
you want to check the version before running an analysis.
Set `RAPTOR_CODEQL_AUTO_INSTALL=0` to require explicit installation. Existing
installations selected with `CODEQL_CLI` or `--codeql-cli` remain supported.
`--codeql-cli` takes an installed CodeQL, not another copy of the installer.
The default cache is `~/.cache/raptor/codeql`; set `XDG_CACHE_HOME` to an
absolute path to relocate it, or persist that cache across container rebuilds.

The installer displays the terms link for the exact CodeQL release it downloads.
Operators remain responsible for the license covering their use. The installer
preserves the distribution's licenses and notices. The weekly SCA self-bump
updates the release tag and both architecture-specific archive hashes and sizes
in `.devcontainer/github-release-pins.json` together. This uses SCA's generic
GitHub release pin manifest support. The terms link follows the pinned release.

### Airgapped setup

On a connected Linux machine, prepare the languages and query modes you need:

```sh
python3 engine/codeql/tools/offline.py prepare \
  --languages python java --modes standard iris curated \
  --out /path/to/codeql-offline
```

This downloads the pinned platform bundle, resolves dependencies in an isolated
cache, and compiles and checks the selected queries with network connections
denied. Compiling takes minutes, and longer on a slow or busy computer; a line
every minute shows that it goes on. The kit contains the compiled queries, so
that the import and the first scan do not compile them again. The source
checkout stays unchanged. Retain the printed manifest SHA-256
separately, then transfer the complete output directory to the airgapped machine.
Use the same architecture, pinned CodeQL release, and RAPTOR query sources there.

`standard` covers the bundled standard suite, `iris` the shipped LocalFlowSource
companion packs, and `curated` the shipped hand-written query packs. Custom or
ad-hoc packs are not included automatically.

```sh
python3 engine/codeql/tools/offline.py import /media/codeql-offline \
  --sha256 <manifest-sha256-from-prepare>
# Apply the export commands printed by import before running RAPTOR.
```

Import verifies the manifest, every transferred file, the official bundle's
pinned hash, and the matching local query sources. It installs cached pack
versions and the prepared dependency locks, then checks the selected queries
without network access. Conflicting cached versions and changed local locks
are refused. Keep the manifest hash from the connected preparation step rather
than accepting a replacement hash supplied with an untrusted transfer.
Import prints `CODEQL_CLI`, `PATH`, and `RAPTOR_CODEQL_OFFLINE` export commands
for the target machine; apply them so RAPTOR and its tool probes use the
imported CLI even outside a container.

To diagnose missing dependencies or recheck the selected setup later (this
compiles only what is not yet compiled):

```sh
python3 engine/codeql/tools/offline.py check \
  --languages python java --modes standard iris curated
```

`RAPTOR_CODEQL_OFFLINE=1` prevents automatic CLI downloads and pack-install or
pack-download retries during analysis. Missing packs remain analysis failures.
Failed database creation or enabled IRIS/curated passes also fail the offline
CodeQL workflow, even when another language or the standard suite succeeds.
Both import and check require a working network-denying RAPTOR sandbox for
their query checks. Target build dependencies and LLM services need separate
offline provisioning.
For a fully airgapped workflow, configure local-only model providers and enforce
host or container egress denial as well. The CodeQL flag controls CLI and pack
acquisition; it is not a framework-wide no-egress mode.

To install only an already downloaded official bundle:

```sh
codeql --raptor-install-from /media/codeql-bundle-linux64.tar.gz
```

That verifies the same pinned hash and performs no download. It installs the
standard packs; use the preparation workflow for RAPTOR's additional packs.

## Usage

```
/codeql --repo <path> [options]
```

Dispatches to `python3 raptor.py codeql`. Default mode is `--scan-only`
(SARIF output, no LLM calls). Pass `--analyze` to enable the full
autonomous analysis pipeline.

### CLI Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--repo <path>` | required | Repository path to analyse |
| `--languages <list>` | auto-detect | Comma-separated languages (aliases accepted: `c`, `js`, `ts`, `c#`, `kt`, `py`) |
| `--build-command <cmd>` | auto-detect | Custom build command (requires exactly one `--languages` entry; implies a traced build for that language) |
| `--traced-build` | off | Opt into traced-build C/C++ extraction (executes the repo's build system — asserts trust in the repo). Default is buildless |
| `--no-traced-build` | off | Force buildless extraction for this run, overriding both `--traced-build` and the project's `build` trust marker |
| `--out <dir>` | auto | Output directory |
| `--force` | off | Make the CodeQL database again even if a saved one fits |
| `--extended` | off | Use `security-extended` suites instead of `security-and-quality` |
| `--min-files <n>` | 3 | Minimum source files to consider a language present |
| `--codeql-cli <path>` | auto | Path to the `codeql` binary |
| `--scan-only` | **default** | Produce SARIF only, skip LLM analysis |
| `--analyze` | off | Enable autonomous LLM analysis, dataflow validation, and exploit generation |
| `--allow-unreachable` | off | Disable the reachability prefilter's hard-suppress; full LLM analysis runs on dead-code findings |
| `--target-kind <kind>` | auto | `library` / `hybrid` / `application` / `auto` -- controls entry-point reachability semantics |
| `--max-findings <n>` | 20 | Maximum findings to analyse (with `--analyze`) |
| `--no-visualizations` | off | Disable HTML/Mermaid/ASCII/DOT dataflow visualisations |
| `--trust-repo` | off | Trust the target repo's config files and skip safety checks |
| `--no-trust-repo` | off | Keep the strict trust checks for this run, overriding both `--trust-repo` and the project's `config` trust marker |
| `--phase-timeout <sec>` | config | Wall-clock timeout for the database creation phase (0 = no time limit; the sandbox's `cpu_seconds` limit still applies) |
| `--binary <path>` | none | Explicit debug binary for reachability oracle (repeatable) |
| `--binary-auto` | off | Auto-detect locally-built debug binaries |
| `--binary-edges` | off | Extract direct call edges and vtable resolution via r2 |
| `--no-binary-oracle` | off | Disable binary-oracle filtering entirely |
| `--sanitizer-cut <mode>` | off | Sanitiser-cut value-bound suppression mode (`off` / `on` / `strict` / `shadow`) |
| `--sanitizer-cut-parity-log <path>` | auto | Parity-log path for `--sanitizer-cut shadow` (default: `<run_dir>/sanitizer_cut_parity.jsonl`) |
| `--no-iris-tier1` | off | Skip IRIS Tier 1 in-repo LocalFlowSource pack analysis |
| `--no-curated-queries` | off | Skip the curated in-repo query pass (`engine/codeql/queries/<lang>/`) |
| `--no-learned-models` | off | Skip the learned-models measurement pass (IRIS taint specs emitted as a models-as-data pack; baseline vs augmented diff) |
| `--threat-models <csv>` | `local` | Threat models enabled on the standard suite (`--threat-model=<name>` per entry) |
| `--no-threat-models` | off | Pass no `--threat-model` flag (stock remote-only source models) |
| `--sandbox <profile>` | full | [Sandbox](sandbox.md) profile (`full` / `strict` / `target_run` / `debug` / `rr` / `frida` / `chromium` / `network-only` / `none`) |
| `--no-sandbox` | off | Alias for `--sandbox none` (consent-gated — see [Sandbox](sandbox.md#disabling-the-sandbox)) |
| `--sandbox-floor <tier>` | none | Per-run containment floor, overriding the project's `sandbox-floor` setting (see [Sandbox](sandbox.md)) |
| `--sandbox-readable-path <path>` | none | Extend the sandbox read allowlist (repeatable) |
| `--sandbox-tool-path <dir>` | none | Extend the sandbox tool-path allowlist (repeatable) |
| `--audit` | off | Engage [sandbox](sandbox.md) audit mode |
| `--audit-verbose` | off | Log every traced syscall (requires `--audit`) |
| `--audit-budget <n>` | 10000 | Override audit-record cap |
| `--project <name>` | session | Pin this run to the named project (`-` = explicitly projectless; invalid values are a hard error) |
| `--taint-crossfile-mad` | off | Stage taint seed packs (plus operator-grade IRIS taint specs) as models-as-data extension packs on the standard python/javascript suites |
| `--report-format <fmt>` | markdown | Report format (`markdown` / `json` / `html` / `xml`); repeat for multiple outputs |
| `--report-output <path>` | auto | Report file (one format) or directory |
| `--no-report` | off | Disable full report files; keep the operator summary and evidence |


## Pipeline

The scan pipeline runs in five phases. All five execute in `--scan-only`
mode (the default). When `--analyze` is passed, a second stage adds
LLM-powered analysis on top of the SARIF output.

### Phase 1 -- Language Detection

The detector walks the repository, classifying files by extension,
build manifests, and structural indicators (e.g. `src/main/java/`),
and scores each language's confidence. Low-confidence languages are
filtered out; if nothing survives, progressively looser retries handle
single-file fixtures and minimal repros (the loosest tier logs a
WARNING). `--min-files` and `--languages` override the detection.

Operator-friendly aliases are normalised at the entry point:
`c`/`c++`/`cxx`/`cc` become `cpp`, `js` becomes `javascript`,
`ts` becomes `typescript`, `cs`/`c#` become `csharp`, `kt` becomes
`kotlin`, `py` becomes `python`.

### Phase 2 -- Build Detection

For each detected language the detector identifies the build system
and generates the appropriate command:

| Language | Build systems (priority order) |
|----------|-------------------------------|
| Java | Maven, Gradle, Ant |
| Python | Poetry, pip, setuptools |
| JavaScript | npm, yarn, pnpm |
| TypeScript | npm, yarn |
| Go | gomod (`go build ./...`) |
| C/C++ | cmake, autotools, meson, make |
| C# | dotnet, msbuild |
| Ruby | bundler, rake |

**Fallback chain:** auto-detect the build system, validate that the
tool is installed, try synthesising a minimal per-file build (C++ and
Java only), then fall back to no-build mode (interpreted languages or
when nothing else works).

[SAGE](sage.md) build-recall context is threaded into the detection
when available, providing hints from previous successful builds of the
same repository.

### Phase 3 -- Database Creation

**Buildless C/C++, Java, and C# (default).** These databases are
created with `--build-mode=none`: the extractor parses source without
invoking any build system, so no repo-controlled code executes during
`database create`. This is the untrusted-repo posture — a build
system is repo code, and there is no mechanical signal that running
it is safe. For Java it is also the only mode that works by
construction: `database create` runs with the sandbox network
blocked, so an autobuild that needs to fetch dependencies always
fails, while buildless extraction proceeds with unresolved
dependencies at reduced type fidelity. Version floors: CLI >= 2.16
for C/C++, >= 2.16.4 for Java, >= 2.17.1 for C#. With an older CLI,
C/C++ is skipped with a clear message, and Java and C# run the
project's own build in the sandbox, disclosed by a loud banner and in
the run report. An unknown version does not count as an older one: the
version check may take 60 seconds and is repeated once, because a busy
machine can be slow to start Java. If there is still no answer, RAPTOR
uses the build-free mode, and the project's build is not started. If the
version is unknown but the CLI itself refuses `--build-mode=none`, it
counts as an older one, and the rule for an older CLI above applies. When
a language has no results, the console, the report and the run record
name the language and the reason, and the run counts as partial. When an
operator's explicit traced build (`--traced-build` /
`--build-command`) fails for a buildless-capable language, one
buildless retry runs. One sentence says how the build ended, that RAPTOR goes on
without it and that findings may be missing; the output of the build is in the
log file that it names. If the build could not write into the project folder, a
second sentence says so. This is a warning, not an error, because the scan has a
result. The end of the run and the report say it again. The database result
carries a provenance note. Languages with no buildless mode
(Go, Swift, Kotlin) run the extractor's autobuild, disclosed with a
loud untrusted-traced-build banner and a run-metadata record.

The trade-off is accuracy: buildless extraction does not run the steps
that generate headers (`config.h`, yacc/protobuf output). Missing headers
can leave translation units partially analysed and lose dataflow through
those regions. Macro configurations are inferred rather than recorded
from real compiler invocations. After every buildless creation the
run log carries one line summarising the damage — a WARNING with the
count of unresolved-include extractor diagnostics when any exist, an
INFO notice otherwise. This notice covers unresolved includes; it does
not establish that all source constructs were extracted successfully.

**Traced build (opt-in).** `--traced-build` (or an explicit
`--build-command`) captures actual compiler invocations by executing the
repo's build under the sandbox. Compiler extensions can still exceed the
extractor's support, even when the native build succeeds. This is an explicit
operator assertion of trust in the target — appropriate for first-party code
and well-known upstreams you would build anyway. It is deliberately
independent of `--trust-repo`, which gates the CodeQL pack-config
surface (custom extractors / build hooks declared in
`codeql-pack.yml`): that check is an anomaly alarm — legitimate
projects essentially never carry custom extractors, and the alarm
matters most on repos you otherwise trust, where a poisoned analysis
would be believed. A traced-build run that hits unsafe pack config
therefore still refuses and prints the findings; escalate with
`--trust-repo` only after auditing them. Build detection (Phase 2)
still runs for traced builds and for the non-C/C++ languages whose
extractors need it. For targets you audit repeatedly, the assertion
can be persisted per project — `raptor project trust build` makes
every subsequent `/codeql` and `/agentic` run on that project behave
as if `--traced-build` was passed (per-run `--no-traced-build`
overrides; the `config` marker for `--trust-repo` stays independent).

Repository builds, including autobuilds, require `mount-ns` containment on
Linux or `seatbelt` on macOS. Build trust authorizes execution; it does not
waive the [sandbox containment floor](sandbox.md#containment-floor).
The source tree and database cache must be separate directory trees.
Traced builds may write to the selected source tree and database output.
They use a credential-free sandbox HOME, with the CodeQL common cache
under the database output. Operator credentials, home configuration and
host dependency caches are not exposed. Network access remains blocked, so dependencies must already
be available in the source tree or selected toolchain. Buildless extraction
keeps its existing policy.

Databases are cached, validated for integrity, and expire after 7 days.
A cached database is used again only if every file in the source folder
has the same content. RAPTOR reads all files for this, also files that
Git ignores or does not track and the files of submodules. Git's own data
in `.git` does not count. If the folder given with `--out` lies inside the
project, reports in it do not count either, but source files in it do.
For 20,000 files (240 MB) the comparison takes about 3 seconds of
processor time. The CodeQL version and, for a traced build, the build
command must also be the same.

A traced build usually leaves files such as object files in the project.
Its database is also used again for the project with those files, as long
as the build changed none of the files that were there before.

If a saved database does not fit, RAPTOR says why in one line and builds a
new one. It also builds a new one for every scan if it cannot read
everything, for example because a link points to a folder outside the
project, or if the project has more than 20 GB or 2 million files. If the
source changes while a database is built, that database is used for this
scan only. A resumed audit and `/validate` check databases from an earlier
run in the same way. Files outside the project, such as system headers,
are not compared; after changing those, use `--force`.

CodeQL writes into a database while it analyses it. Each run therefore works on
its own copy, in a private folder in the database cache, and the saved database
is never changed. Several scans of one project can run at the same time. The
copy is removed when the command ends. If the command was killed, the next run
removes it. If the disk has no space for a copy, the scan takes the saved
database itself, says so in one line, and the next scan builds a new one.
`codeql_report.json` names both: `database_path` is the copy and
`saved_database_path` the saved database.

A database that you name yourself with `--codeql-db` is used where it is,
without a copy. Do not let two scans share one such database at the same time:
the second may remove or change results that the first still reads.

A traced build that runs over the output of an earlier one compiles only what
is out of date, and CodeQL sees only that. The same happens to two traced builds
of one project at the same time. RAPTOR looks for C and C++ object files that
the build left as they were and whose source CodeQL has not read, and compares
the files with those of the last complete build. If files seem to be missing, the
result is incomplete and names their number, and the database is not saved. The
same goes if RAPTOR cannot check this, because a folder of the project cannot be
read after the build; the result then says so. Clean the project first, for
example with `make clean`, for complete results.

There are limits. RAPTOR does not follow links to folders outside the project,
such as `bazel-out`, and says so in one line. An object file with a name that fits no source file is taken
as part of the project. If a build only makes such files, or keeps its object
files outside the project, only the list of the last complete build helps, so the
first scan of a project that is already built can miss files without notice. In
that case the message can also stay after cleaning, if you took files out of the
build but kept them in the project: run `/codeql` once with `--force` then. If
several sources fit an old object file and one of them was not read, the result
counts as incomplete. Old object files that cleaning does not remove, for example
in a second build folder, can cause this: delete them. An object file of a source
outside the project can also be taken for one of a source inside with a similar
name.

Multi-language targets build databases in parallel. Pass `--force` to
bypass the cache and recreate from scratch.

#### Checking C/C++ extraction coverage

A successful native build and a successful `codeql database create` command
can still leave translation units partially extracted. This matters for kernel
code and other projects that use compiler extensions. Findings from recovered
code remain useful; no findings from an incompletely extracted function do not
establish that it is clean.

Inspect the database's `log/extractor` directory for frontend errors. Where
available, `diagnostic/extractors/cpp/summary.jsonl` reports
`extractor-failures` and `extractor-successes` under `attributes`. These count
extractor invocations, not functions or detected bugs. An absent summary is not
proof of complete extraction.

RAPTOR reports these invocation counts for newly created and cached C/C++
databases, including traced builds. Failed invocations produce a coverage
warning without discarding recovered findings. Missing or unreadable summaries
are reported as unavailable. A summary with no reported failures still does
not guarantee that every function or language construct was analysed.

The workflow report includes `databases_created.cpp.extraction_summary`.
`available: true` accompanies `failures` and `successes` counts;
`available: false` means no usable invocation summary was available. Other
languages and failed database creation use `null`. Database `success` continues
to describe creation or cache reuse, independently of extraction completeness.

For Linux x86 kernels, GCC's `__seg_gs` and `__seg_fs` qualifiers are a
[known extractor limitation](https://github.com/github/codeql/issues/16908).
A traced build supplies compiler settings and generated headers, but does not
repair unsupported language constructs. A Clang build may encounter different
limitations; verify extraction with the actual kernel configuration and tools
before relying on it. Removing qualifiers or replacing compiler constructs can
change the analysis semantics, so RAPTOR does not apply those source changes
automatically.

### Phase 4 -- Query Execution

Each database is analysed against an upstream CodeQL suite:

| Suite | Flag | Coverage |
|-------|------|----------|
| `security-and-quality` | default | Broad: security rules plus code-quality queries |
| `security-extended` | `--extended` | Deeper: experimental and preview security rules |

Both suites are defined for Java, Python, JavaScript, TypeScript, Go,
C/C++, C#, Ruby, Swift, Kotlin, and Rust -- 11 languages total.
TypeScript reuses the JavaScript suite; Kotlin reuses the Java suite.

If a required query pack is not installed locally, the runner
automatically downloads it via `codeql pack download` with up to
three attempts and exponential backoff (1s, 2s).

RAPTOR takes the release of the pack that was published for your CodeQL
version, because an older CLI may be unable to read the newest packs. If
the registry does not answer that question, it takes the newest release.
To get newer queries, update the CodeQL CLI and then run
`codeql pack download codeql/<language>-queries`; an update of the CLI
alone does not replace a pack that is already downloaded.

If CodeQL fails on a downloaded pack that is newer than the installed
CLI, for example after a return to an older CLI, RAPTOR repeats the scan
with an older release of the pack and says so.

**IRIS LocalFlowSource pass:** After the standard suite, RAPTOR runs
bundled query packs that extend source coverage to CLI arguments,
environment variables, stdin, file reads, and database inputs. IRIS
packs exist for Python, Java, JavaScript, and Go; C++ is excluded
because the upstream stdlib already covers local flow sources. Disable
with `--no-iris-tier1`.

Per-language SARIF files are written to the output directory. IRIS
findings produce a separate `codeql_<lang>_iris.sarif` file.

**Threat models on the standard suite:** The standard-suite pass runs
with `--threat-model=local` by default (CLI ≥ 2.15.3; older CLIs never
see the flag). This enables the environment / commandargs / stdin /
file / database source kinds on stock queries for languages whose
packs support threat models — the same source classes the IRIS packs
model by hand. The flag is a documented no-op for packs without
threat-model support. Override the set per run with
`--threat-models <csv>` (e.g. `local,!environment` — entries are
processed in order, `!` disables) or disable with `--no-threat-models`.
When both the IRIS pass and threat models ran, a per-(language, CWE)
standard-vs-IRIS finding-count comparison is recorded as
`threat_model_overlap` in `codeql_report.json`.

**Learned-models measurement pass:** IRIS taint specs learned for the
target are emitted as a CodeQL models-as-data extension pack and the
suite is re-run with it, recording a baseline-vs-augmented finding
diff -- data for whether learned specs widen real coverage. Disable
with `--no-learned-models`.

The learned specs are signed. If the project has any, the run loads their key
before its first sandboxed command. A key that cannot be loaded or protected
then is named in a warning; the run goes on, no spec counts as confirmed by a
tool, and the stored ones are left as they are. A run that analyses its findings
loads the keys of the response cache and of the model scorecard at the same
time.

### Phase 5 -- Reporting

The agent writes `codeql_report.json` containing language detection
results, database creation status, per-language finding counts, SARIF
file paths, timing, and any errors. A failed analysis writes it too, for
example when no database could be created, and so does a run whose full
report cannot be serialised. A run stopped because the sandbox could not
engage (exit status 3) writes none.

Its `execution_status` is `ok`, `partial` or `error`. A scan is `partial`
when it has no results for one of its languages, or when an enabled IRIS or
curated query pass failed. `missing_coverage` says what is missing;
`lost_languages` and `failed_passes` list it. The summary says
`Outcome: partial`, and `.raptor-run.json` records the status. As with
`/scan`, a partial scan completes and exits with status 0, so check
`execution_status` in automation. The other findings are kept.

The summary also names source files that CodeQL has not read, and
`files-not-scanned.txt` in the output folder lists them all. This does not make
the run partial: CodeQL reads only the languages that it supports, a language
with very few files is left out unless `--languages` names it, and in C and C++
CodeQL reads only what the build uses.


## Autonomous Analysis (`--analyze`)

When `--analyze` is passed, each SARIF finding continues into a
second, LLM-powered phase.

Findings from all language and query-pass SARIF files are ranked together
before applying `--max-findings`. Selection uses the shared signal policy
and inherits missing severity levels from each finding's own rule metadata,
including explicitly referenced extension rules. Repeated paths and symlink
aliases of the same SARIF file contribute candidates once.
Repeated reports across query passes are deduplicated before the cap when
rule/component metadata, source context, and finding evidence match. The
strongest-ranked original report is retained. Different messages, locations,
fingerprints, or dataflow paths remain separate; incomplete metadata disables
deduplication. Raw SARIF files are preserved.
Indexed rule references retain their own severity, including when rule IDs
repeat. Conflicting references do not supply rule metadata or enable
deduplication. Distinct sub-rule IDs remain separate candidates.
Equal-signal ties use stable content identities rather than file order.
The limit counts attempted findings, including calls that raise an error;
exceptions do not draw additional findings into the selected set. A limit
of `0` selects nothing and skips initialization of the autonomous analysis
components. `autonomous_summary.json` records candidate, selected, deferred,
attempted, and failed-call counts under `analysis_selection`, plus `duplicates`
and `unique`. A finding without a completed analysis counts as failed, not as
analysed. Here `candidates` counts reports from distinct readable SARIF
paths, `unique = candidates - duplicates`, and `deferred = unique - selected`.
Duplicate counts are computed even when the analysis limit is zero.

A finding whose analysis fails is shown as `Not analysed` with the reason. It
has no verdict and may still be exploitable. The cause can be a missing model,
a `models.json` that cannot be used, an error from the model service or a sandbox
that cannot start. The same applies to a result file of the scan that cannot be
read. A reason that all these findings share is shown once.
`autonomous_summary.json` lists these findings under `not_analysed` and sums
them up in `missing_analysis`; `.raptor-run.json` then records the run as
`partial`. As in `/agentic`, such a run exits with status 0. If none of the
selected findings could be analysed, the status is 1; if the sandbox cannot
start, it is 3.
The results of the scan and of the other findings are kept. If the model
answers but does not say whether a finding is exploitable, the finding is
shown as `No verdict` and counted under `undecided`.

Selection scans one SARIF document at a time and retains at most
`--max-findings` candidate payloads, using the same ranking and duplicate
identities. Analysis receives the selected result and all owning-run metadata;
the in-memory run's `results` array contains only selected reports. Exact
duplicate counting still requires one compact identity per distinct deduplicable
report, and the loader still reads one complete document at a time. Large
individual files and retained rule/source metadata therefore still use memory.

### Reachability Prefilter

Before spending LLM tokens, the analyser consults a source-level
call graph to determine whether the function containing the finding's
sink is reachable from any entry point.

The classifier runs a 12-stage precedence chain:

1. **Module aborts** -- file's top-level execution aborts before the
   sink's function binds.
2. **Lexical dead** -- sink defined inside an always-false guard.
3. **Frida runtime trace** -- function observed at runtime (SOUND
   promote).
4. **Frida call edge** -- runtime-observed call edge into the function
   (promote).
5. **Binary oracle absent** -- no symbol or inlined instance observed
   in the selected binary (recorded evidence; see below).
6. **Build excluded** -- file excluded from build (heuristic).
7. **Framework callable** -- function carries a framework-dispatch
   decorator (`@app.route`, `@shared_task`, etc.).
8. **Registered via call** -- function passed as argument to a
   framework registration call.
9. **Interstitial vacuous** -- file-scope interstitial spans stop here
   (their synthetic names never enter a call graph, so the graph
   stages below would only manufacture vacuous dead verdicts).
10. **Binary call edge** -- direct call edge from binary analysis
    (affirmative promote; beats heuristic source-graph dead claims).
11. **Entry reachability** -- graph walk from known entry points.
12. **One-hop caller** -- at least one direct caller exists.

The reachability chokepoint enforces policy: only witnesses that earn
suppression (module-aborts, lexical-dead, and the value-bound
sanitizer-cut) can authorise hard suppression. Binary-oracle-absent is
an UNCERTAIN, heuristic verdict -- it is recorded as evidence on the
finding but never causes suppression on its own (source/build
correspondence and extraction completeness are not established).
Other heuristic verdicts (not-called, no-path-from-entry) are likewise
recorded but never cause suppression. Suppressed findings are logged
to `suppressions.jsonl`. See [binary analysis](binary-analysis.md)
for the binary oracle integration.

Per-finding analysis/exploit/visualization artifacts are named
`{rule}_{file-basename}_{digest8}_{line}_*` — the sanitised source
basename plus a short full-path digest keep names unique per location
(two same-rule findings at the same line of different files used to
clobber each other). External tooling that globbed the old
`{rule}_{line}_*` stems must re-glob.

Pass `--allow-unreachable` to disable hard suppression entirely (for
CTF targets, vendor snippets, or intentional dead-code audits).

### Dataflow Validation

The validator parses SARIF `codeFlows` to reconstruct the taint path
from source to sink, then identifies potential sanitisers along the
path. Evidence collection is CWE-dispatched: injection-class findings
receive sanitiser evidence; memory-corruption findings receive
source-intel structural evidence.

### SMT Path Feasibility

Requires `z3-solver` (`uv pip install z3-solver`); degrades gracefully
when absent.

After the LLM extracts branch conditions from each dataflow step as
structured predicates (`"size > 0"`, `"offset + length <=
buffer_size"`, etc.), Z3 checks whether those conditions are jointly
satisfiable. The result is **diagnostic only** -- the predicates are
LLM-extracted, not source-bound, so the SMT verdict never suppresses a
finding, never skips the LLM call, and never caps a confidence score.
Full LLM validation always runs; the SMT outcome is injected into the
analysis prompt as a hint ("SMT diagnostic over LLM-extracted
predicates and assumed types (not a source reachability or sanitizer
proof): ...") and recorded on the result as `smt_diagnostics`:

- **unsat** -- the extracted conditions are jointly contradictory. The
  conflicting predicates are appended to the prompt hint ("Encoded
  conflicts: ...") and recorded in `smt_diagnostics.conflicts`; the
  hint explicitly tells the analyst the diagnostic cannot refute the
  source path.
- **sat** -- concrete satisfying values returned. Appended to the
  prompt hint as "Diagnostic model values: ..." and recorded in
  `smt_diagnostics.model` (the `prerequisites` field of
  `DataflowValidation` is filled only from the LLM response).
- **None** -- Z3 unavailable or conditions unparseable. Full LLM
  analysis runs without the SMT hint.

Bitvector width is inferred per-CWE: CWE-190 family uses 32-bit
unsigned (modelling C integer wraparound); others default to 64-bit.
The extraction LLM can override width and signedness via per-path
hints.

**Best CWE coverage:** CWE-190 (integer overflow including 32-bit
wraparound), CWE-120/122 (buffer size checks), CWE-193 (off-by-one),
CWE-476 (null deref). String-based findings (e.g. CWE-89 SQL
injection) fall through to LLM analysis.

### LLM Analysis

Two-tier architecture:

1. **Fast FP prefilter** -- a cheap model is asked whether the finding
   is a confident false positive. The framing is deliberately
   asymmetric: only confident-FP verdicts short-circuit; anything else
   falls through to full analysis. A scorecard policy gate decides
   whether to honour the cheap model's verdict based on its historical
   agreement with the full analyser.

2. **Full analysis** -- the finding, source context, dataflow path,
   and any SMT-derived input values are sent to the primary analysis
   model, which returns a structured assessment: true-positive
   determination, exploitability score, severity, reasoning, attack
   scenario, prerequisites, impact, CVSS estimate, and mitigation.

All untrusted content is wrapped in untrusted-content envelopes before
prompt construction.

### Exploit Generation

When a finding is assessed as exploitable, the analyser generates a
proof-of-concept exploit and runs it through an iterative
compile-test-fix loop (sandboxed, network blocked; up to 3 refinement
iterations). A source scan checks for exfiltration patterns before the
exploit is written to disk.

### Visualisation

When `--no-visualizations` is not set, four output formats are
generated per dataflow path:

| Format | Extension | Description |
|--------|-----------|-------------|
| HTML | `.html` | Self-contained interactive visualisation with colour-coded nodes (source, step, sanitiser, sink) |
| Mermaid | `.mmd` | `graph TD` diagram suitable for Markdown rendering |
| ASCII | `.txt` | Box-drawing terminal visualisation |
| DOT | `.dot` | Graphviz format for custom rendering |


## Custom Queries

RAPTOR ships hand-written C++ and Java queries under
`engine/codeql/queries/` (format string, integer truncation, iterator
invalidation, use-after-move; insecure deserialisation, Spring SSRF,
XXE, log injection), complementing the upstream suites with patterns
their standard packs do not cover. Run
`ls engine/codeql/queries/*/` for the current list. They run
automatically after the standard suite for every language that has a
curated pack, writing `codeql_<lang>_curated.sarif` alongside the
suite SARIF. Opt out per run with `--no-curated-queries`. Import
resolution prefers packs already on disk (no network needed); a
failure degrades to a warning without affecting the standard-suite
results.

Custom query packs that depend only on an unpinned CodeQL language library
can use the libraries shipped alongside the selected installation, including
their shared dependencies. This works without network access. Packs with a
lockfile or explicit dependency versions keep those requirements; offline
runs need the matching versions
installed in advance. Resolving libraries does not repair incomplete source
extraction: check extraction warnings before treating an empty result as
coverage of the target.


## Supported Languages

CodeQL suite coverage across both suite tiers:

| Language | `security-and-quality` | `security-extended` | Notes |
|----------|:---------------------:|:-------------------:|-------|
| Java | yes | yes | |
| Python | yes | yes | |
| JavaScript | yes | yes | |
| TypeScript | yes | yes | Reuses JavaScript suite |
| Go | yes | yes | |
| C/C++ | yes | yes | |
| C# | yes | yes | |
| Ruby | yes | yes | |
| Swift | yes | yes | |
| Kotlin | yes | yes | Reuses Java suite |
| Rust | yes | yes | |

Language auto-detection covers all 11 languages. Rust is additionally
extractor-probed (`codeql resolve languages`), so CLIs without the
Rust extractor get a clear skip.


## Prerequisites

- **CodeQL CLI** -- must be on `PATH` or specified via `--codeql-cli`.
  Query packs are auto-downloaded on first use.
- **Build toolchain** -- only for traced builds (`--traced-build` /
  `--build-command`) and for the autobuild languages (Go, Swift,
  Kotlin). C/C++, Java, and C# default to buildless extraction, and
  interpreted languages (Python, JavaScript, TypeScript, Ruby) use
  no-build extraction -- neither needs a compiler.
- **z3-solver** (optional) -- `uv pip install z3-solver` to enable SMT
  path feasibility checks. Without it, the SMT stage is silently
  skipped and all findings proceed to full LLM analysis.
- **Configured LLM provider** (for `--analyze`) -- uses RAPTOR’s shared
  provider configuration, including supported API providers, Ollama, or
  Claude Code. See [LLM providers](llm.md). Not needed for `--scan-only`.

All subprocess invocations run inside the RAPTOR [sandbox](sandbox.md)
by default. Pass `--no-sandbox` to disable (consent-gated: an
interactive terminal or a minted nonce — see
[Sandbox](sandbox.md#disabling-the-sandbox)).

Query evaluation scopes filesystem access to the database, result directory,
selected query and model packs, and CodeQL's installation and runtime files.
The database, results, and dedicated `~/.codeql` package and compilation cache
remain writable; other files in your home directory are not granted access.
Local pack installation also permits writes to that pack's directory. Query
execution blocks network access; dependency downloads retain their separate
proxy policy. Java temporary files use the sandbox's private scratch directory.
Explicit sandbox opt-outs retain their documented behavior.

### Curated Java deserialization filters

The curated ObjectInputStream query suppresses a read only when it can verify
that a restrictive filter was installed on the same stream before every path
to that read. It recognizes constant `ObjectInputFilter.Config.createFilter`
patterns containing exact class names (optionally negated), separated by
semicolons and ending in `!*`. Single-assignment local stream and filter
aliases are supported.

An arbitrary filter call is not proof of a restrictive policy. Late or
conditional installation, allow-all/undecided lambdas, denylist-only patterns,
and resource-only limits remain reportable. Custom filter implementations,
wildcard allow patterns, module-qualified patterns, and process-wide filter
configuration are not currently verified; a finding means the query could not
establish a restrictive filter, not that such a policy cannot exist. Even an
exact class allowlist needs review for dangerous allowed classes. See the
[Java filter pattern documentation](https://docs.oracle.com/en/java/javase/21/core/setting-custom-filter-using-pattern.html).

Native named-case regressions run in the nightly workflow's separate
`Java query regressions` job, alongside log injection and XXE. To run just that job
without the slow/integration batch:

```sh
gh workflow run nightly.yml --ref main -f suite=java
```

The `java` choice runs log injection, deserialization and XXE coverage.
The `focused-codeql-java-regression-results` artifact includes all three suites'
expected/actual rows and production-query compilation output.

The available choices are `full`, `crashes`, `semgrep`, `java` and `cpp`.
Use separate focused dispatches to run more than one tool family without the
full batch.

### Curated Java DocumentBuilder hardening

The curated XXE query checks the factory state when the particular
`DocumentBuilder` is created. Hardening must apply to the same factory and
succeed on every path to that creation. Later factory changes do not repair
an existing builder. The query follows local factory/builder aliases and
reports configurations weakened before creation, including conditional
changes and changes through aliases.

Recognized protections are a true `disallow-doctype-decl` feature, an empty
`XMLConstants.ACCESS_EXTERNAL_DTD` attribute, or all three of
`external-general-entities`, `external-parameter-entities`, and
`load-external-dtd` set to false. Disabling just the two entity features can
still allow external DTD loading. The three-feature protection also requires
validation mode to remain disabled, since validation can force DTD loading.
These settings must not be overwritten
on a path from hardening to builder creation. See the
[JAXP factory API](https://docs.oracle.com/en/java/javase/17/docs/api/java.xml/javax/xml/parsers/DocumentBuilderFactory.html)
and [OWASP XML guidance](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html).

The check is local to a callable. Custom factories, helper-based hardening,
custom entity resolvers, and ambiguous receiver assignments are not proved
safe. Interprocedural factory mutations and combinations of different
protections across alternative branches are not modeled. A report identifies
missing verified protection for external resource
resolution; it does not prove attacker control of the input or exhaustively
cover XML denial of service, schema loading, or XInclude. The focused
`suite=java` CI dispatch also runs the native XXE regression suite.

The native XXE suite executes the shared production logic. CI separately
type-checks its reporting wrapper with `codeql query compile --check-only`
to avoid a duplicate optimizer run; `xxe-production-check.log` is included
in the Java job's artifacts.

### Curated C/C++ narrowing casts

The integer-truncation query compares the range immediately before each
explicit narrowing cast with that destination type's bounds, including
signedness and typedefs. A guard that fits `int` does not establish safety
for `signed char`. Earlier bounded values do not suppress a later cast after
arithmetic or reassignment. Boolean conversions are excluded. Memory-risk annotations follow the converted
cast result into allocations and buffer lengths.

This remains a wide-function-return to explicit-cast query, rather than a
complete integer-conversion analysis. Range analysis can be conservative;
unknown bounds remain reportable. Its floating-point bounds need strict
interior checks at very wide integer endpoints, so valid 128-to-64-bit
endpoint checks can remain reportable instead of rounded bounds hiding a
truncation. Same-width signedness changes and implicit casts remain outside
this rule's scope.

A separate allocation-size query checks implicit narrowing in assignments,
initializers and other integral conversions. It reports when the narrowed
value influences an allocation size within the same function, including
arithmetic such as bitmap rounding and shifting. A proved bound on the value
before conversion suppresses the alert; checking the already narrowed value
does not prove that no truncation occurred. Unrelated allocations and allocation
flags do not count as size uses.

This query covers common C allocation functions, kernel allocation functions
and C++ array allocations. It does not follow size values across function
boundaries, and same-width signedness changes remain outside its scope.
An alert identifies a possible undersized allocation; confirming an overflow
also requires checking the later accesses and their bounds.

The native C/C++ tests use self-contained fixed-target declarations for the
standalone test extractor. CI also compiles the same case bodies with real
system headers. The separate C/C++ job runs on the full nightly and can be
selected without the Java or slow/integration jobs:

```sh
gh workflow run nightly.yml --ref main -f suite=cpp
```

Results, expected/actual rows and the production-wrapper type-check log are
uploaded as `focused-codeql-cpp-regression-results`. The query logic is
shared with the native tests; CI type-checks the thin reporting wrapper.

### Curated C/C++ use after move

The move query starts tracking a local non-POD class object when its `std::move` result
is consumed by a move constructor, move assignment, or a standard container
`push_back`, `push_front`, or `insert` rvalue overload. Discarding the cast,
binding a reference, passing to an observing reference parameter, copying
from const, scalar casts, and POD copies do not establish consumption.

Moved state follows local control-flow paths until an assignment or a
recognized standard-library reset completes. A conditional reset does not
clear the state on the other branch; resets on both branches can. Assignment
receivers and destructors are excluded, along with recognized standard reset
operations and selected observations such as `size`, `empty`, and bool tests.

This is a medium-precision warning about possible dependence on a consumed
value. It does not prove every use is undefined or that memory was freed:
standard-library moved-from objects are normally valid but unspecified.
Custom operations, aliases between variables, rvalue-reference helpers,
exceptional paths and type-specific preconditions are not fully modeled;
guarded or otherwise legitimate uses can remain reportable. Explicit reset
ends move-state tracking; a separate null/bounds bug can still exist afterward.
See the [C++ move specification](https://eel.is/c++draft/forward) and
[moved-from library requirements](https://eel.is/c++draft/lib.types.movedfrom).

The `suite=cpp` focused job runs narrowing, use-after-move, iterator
and format-string regressions. The
`focused-codeql-cpp-regression-results` artifact includes all four suites'
expected/actual rows and reporting-wrapper type-check output. The
standalone move fixtures use small standard-library stand-ins; the same
case bodies also compile against real system headers in CI.

### Curated C/C++ iterator invalidation

The iterator query tracks named forward iterators and cached ends from
`begin`/`cbegin`/`end`/`cend`, copied bindings, and compiler-generated range-for
iterators. It requires a modeled mutation followed by a reachable iterator
use without replacement. Iterator destruction and assignment receivers are
excluded. Canonical `it = values.erase(it)` repairs that iterator; capturing
the returned iterator in another variable does not repair the old one.

The invalidation profile distinguishes sequence containers, node containers
and unordered containers. List/set/map insertions preserve existing
iterators. Current-element erasure, clear/assign, sequence mutations and
possible unordered rehashes have different effects. Return/break paths that
never use the invalidated iterator are not reported. Both explicit loops and
range-for loops are covered, as are named iterators used outside loops.

This is a medium-precision local analysis. Capacity and load-factor proofs,
exact sequence erase positions, complex erased-element aliases, reference/field
container aliases, reverse iterators, helper mutations and container ownership
transfers are incomplete. Potential vector reallocation, sequence erasure, or
unordered rehash can remain reportable even when application invariants prevent it. The query does not
prove that every modeled mutation invalidates an iterator on every execution.

Use `gh workflow run nightly.yml --ref main -f suite=cpp` for the generic
`cpp-query-regressions` job.
Results for all four suites use `focused-codeql-cpp-regression-results`.

### Curated C/C++ format-string flow

The format-string query tracks untrusted string contents into the format
argument of the modeled printf-family and kernel logging calls. Sources use
CodeQL's existing local/remote input models, including environment variables,
command-line arguments and read/receive buffers. Copies and interprocedural
flows use the standard taint engine.

Passing input as data, such as `printf("%s", value)`, is safe for this query.
Formatting that input into a buffer does not sanitize the buffer for a later
`printf(buffer)`. Constant replacement of a format pointer removes the flow.
Unrelated member functions and application namespaces named `printf` are not
sinks merely because they share that name.

The native suite exercises the shared production configuration with named
positive and negative controls; CI also compiles the same case bodies against
system headers and checks the path-reporting wrapper. Run it with
`gh workflow run nightly.yml --ref main -f suite=cpp` and inspect
`focused-codeql-cpp-regression-results`.

The sink family remains explicit. Custom formatting wrappers, function-pointer
calls and additional library APIs need a visible modeled sink or a flow to one;
this change does not claim complete coverage of them. A clean result also does
not prove that all input sources in the target are modeled.
