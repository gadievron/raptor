# Command Reference

[Documentation index](README.md)

RAPTOR exposes its capabilities through slash commands in the Claude Code
session.  Run `/commands` at any time for the live list.  Commands dispatch to
either a Python entry point (`raptor.py`), a shell script under `libexec/`, or
a multi-step skill.  The [Python CLI](python-cli.md) documents the `raptor.py`
modes directly; this page covers the slash-command surface.

All path arguments respect the default target resolution order:
this session's project target (session binding first, then the
last-activated default), then `$RAPTOR_CALLER_DIR`, then prompt.
Analysis commands accept `--project <name>` to pin a single run
(`--project -` = explicitly projectless).
Flag tables are curated; the dispatch target's own `--help` is the
authoritative, complete flag list for every command.  Output directories are managed by the [run
lifecycle](architecture.md) unless noted otherwise.

---

Choose the task category below, then follow its feature guide for setup,
examples, and output interpretation. Slash-command examples run inside a
RAPTOR session; terminal entry points are listed in the [Python CLI](python-cli.md).

**Related documentation:**
[Python CLI](python-cli.md) |
[Autonomous Workflow](agentic.md) |
[Configuration](configuration.md)

**On this page:**

- [Security Testing](#security-testing)
- [Systematic Review](#systematic-review)
- [Exploitability & Validation](#exploitability--validation)
- [Code Understanding & Forensics](#code-understanding--forensics)
- [Software Composition Analysis](#software-composition-analysis)
- [Binary Analysis](#binary-analysis)
- [Dynamic Instrumentation](#dynamic-instrumentation)
- [Project Management](#project-management)
- [Utilities](#utilities)
- [Python CLI (raptor.py)](#python-cli-raptorpy)

## Security Testing

### /scan

Static analysis scan using Semgrep (and optionally CodeQL and Coccinelle).

```
/scan [<target_path>]
```

| Flag | Description |
|------|-------------|
| `--repo <path>` | Target repository path |
| `--policy-version <ver>` | Semgrep policy version to use |
| `--policy-groups <groups>` | Semgrep policy groups to enable |
| `--codeql` / `--no-codeql` | Enable or disable CodeQL analysis |
| `--no-cocci` | Disable Coccinelle (spatch) analysis |
| `--languages <langs>` | Restrict to specific languages |
| `--build-command <cmd>` | Build command for compiled languages (CodeQL) |
| `--traced-build` / `--no-traced-build` | Opt into (or force off) traced-build C/C++ CodeQL extraction |
| `--compiler-scan` / `--no-compiler-scan` | Enable/disable the compiler-analyzer channel (gcc `-fanalyzer` / clang `--analyze`) |
| `--compiler-scan-max-tus <n>` | Cap on translation units for `--compiler-scan` (default 2000) |
| `--expanded-semgrep` | Re-run rules over preprocessor-expanded views of macro-heavy C/C++ TUs |
| `--keep` | Keep intermediate scan artefacts |
| `--sequential` | Fully serial run: packs one at a time and stages in order (no Semgrep/CodeQL overlap) |
| `--out <dir>` | Output directory override |
| `--exclude-dir <glob>` | Exclude directories matching glob (repeatable) |
| `--extra-config <path>` | Additional Semgrep config file (repeatable) |
| `--no-graduated-rules` | Leave out the Semgrep rules that the project has gained from confirmed findings |
| `--graduated-rules-dir <dir>` | Take those rules from this folder instead of the active project. A folder inside the scanned repository is refused |
| `--no-config-resolved` | Leave out the check for weak Java algorithms that are named in a `.properties` file |
| `--no-source-wrappers` | Leave out the extra rules for Java helper methods that return data from a web request |
| `--show-suppressed` | Include suppressed findings in output |
| `--sandbox <profile>` | Select a [sandbox](sandbox.md) profile |
| `--no-sandbox` | Disable sandbox isolation ([from your own terminal](sandbox.md#disabling-the-sandbox)) |
| `--no-sandbox-for-exploits` | With `--no-sandbox`: run exploits and fuzzing without the sandbox too |
| `--audit` | Enable sandbox audit mode (log would-be-blocked syscalls) |
| `--audit-verbose` | Verbose audit output (strace-style) |
| `--audit-budget <n>` | Maximum audit event budget |

See [architecture](architecture.md) for scanner configuration and rule-set
details.

---

### /agentic

Full autonomous security workflow: scan, deduplicate, prepare context, analyse
findings with LLM, then optionally validate, generate exploits, and emit
patches.

```
/agentic [<target_path>]
```

**Core flags**

| Flag | Description |
|------|-------------|
| `--repo <path>` | Target repository path |
| `--sarif <file>` | Ingest existing SARIF file (repeatable) |
| `--also-scan` | Run a fresh scan even when `--sarif` is provided |
| `--sarif-out <file>` | Write merged SARIF output to file |
| `--reanalyze <dir>` | Re-analyse a previous run directory |
| `--out <dir>` | Output directory override |
| `--sequential` | Analyse one finding after another with the first `--model`. `--exploit-model` writes the PoCs and patches; `--consensus`, `--judge`, `--aggregate` and further `--model` options are not used |
| `--verbose` | Verbose output |
| `--log-level <level>` | Logging level |

**Finding selection**

| Flag | Description |
|------|-------------|
| `--max-findings <n>` | Maximum findings to analyse (provider-aware default: a local primary analyses all findings, a cloud primary defaults to 10; `0` = no cap) |
| `--prefer <glob>` | Prioritise findings matching glob (repeatable) |
| `--exclude-dir <glob>` | Exclude directories matching glob (repeatable) |
| `--policy-groups <groups>` | Semgrep policy groups |
| `--vuln-type <type>` | Restrict to a specific vulnerability class |
| `--skip-dedup` | Skip the deduplication pass |
| `--max-parallel <n>` | Maximum parallel analysis workers |
| `--phase-timeout <secs>` | Per-phase timeout in seconds (default 1800) |

**Scanner selection**

| Flag | Description |
|------|-------------|
| `--codeql` | Enable CodeQL alongside Semgrep |
| `--codeql-only` | Run CodeQL only (skip Semgrep) |
| `--no-codeql` | Disable CodeQL |
| `--languages <langs>` | Restrict to specific languages |
| `--build-command <cmd>` | Build command for compiled languages |
| `--extended` | Enable extended CodeQL query suites |
| `--codeql-cli <path>` | Path to CodeQL CLI binary |
| `--traced-build` / `--no-traced-build` | Opt into (or force off) traced-build C/C++ CodeQL extraction |
| `--compiler-scan` / `--no-compiler-scan` | Enable/disable the compiler-analyzer scan channel (gcc `-fanalyzer` / clang `--analyze`) |
| `--compiler-scan-max-tus <n>` | Cap on translation units for `--compiler-scan` (default 2000) |
| `--expanded-semgrep` | Re-run rules over preprocessor-expanded views of macro-heavy C/C++ TUs |
| `--openant` | Run the [OpenAnt](#openant) LLM semantic scan in addition to Semgrep/CodeQL |
| `--openant-only` | Replace Semgrep/CodeQL entirely: only the OpenAnt semantic scan runs (combining with `--codeql`/`--codeql-only` is refused at parse time) |
| `--openant-core <path>` | Path to the `openant-core` directory (default `$OPENANT_CORE`). The flag surface is consent-gated: a core that is not a clean checkout of the pinned commit (wrong commit, modified/untracked files at the pin, unverifiable provenance) refuses at startup |
| `--openant-core-unpinned` | Consent to run a `--openant-core` checkout that is not a clean pinned checkout this run (the project `config` trust marker grants the same, standing). A core inside the scanned project is always refused |
| `--openant-model <name>` | OpenAnt LLM model: `sonnet` (default) or `opus` |
| `--openant-level <depth>` | OpenAnt analysis depth: `all`, `reachable` (default), `codeql`, `exploitable` |
| `--openant-gateway-budget <usd>` | Per-run raise of the OpenAnt dispatcher-gateway spend cap on gateway-minted runs (default $25; any positive finite USD, no uncapped spelling; the anti-runaway request cap scales with it). No effect on direct-credential runs (noted loudly) |
| `--openant-timeout-seconds <n>` | Wall-clock deadline for the OpenAnt child in seconds (default 1800; positive integer, no ceiling). On gateway-minted runs the token TTL follows it (timeout + 600s slack) |
| `--openant-expose-api-key-to-child` | Consent to inject the raw Anthropic API key into the network-enabled OpenAnt child's env (direct mode). Default posture routes the child through the credential-isolating dispatcher gateway whenever a dispatcher route exists; a direct-credential run with no dispatcher route refuses without this flag. Argv-only (no env twin); `/openant` spelling: `--expose-api-key-to-child` |

**Output control**

| Flag | Description |
|------|-------------|
| `--no-exploits` | Skip exploit generation |
| `--no-patches` | Skip patch generation |
| `--no-journal` | Skip journal updates |
| `--no-visualizations` | Skip diagram generation |

**Binary oracle** (see [binary analysis](binary-analysis.md))

| Flag | Description |
|------|-------------|
| `--binary <path>` | Compiled program of the project; reports protections and missing functions (repeatable) |
| `--binary-auto` | Auto-detect locally-built binaries |
| `--binary-edges` | Tell the model the program's calls to each finding's function (via r2) |
| `--no-binary-oracle` | Do not compare the source with a compiled program |
| `--target-kind {auto,library,hybrid,application}` | Target kind for binary oracle |
| `--allow-unreachable` | Do not suppress unreachable findings |
| `--check-mitigations` | Run binary mitigation checks |

**Sanitiser cut**

| Flag | Description |
|------|-------------|
| `--sanitizer-cut {off\|on\|strict\|shadow}` | Sanitiser-cut mode |
| `--sanitizer-cut-parity-log <path>` | Write parity log to path |

**Dataflow validation**

| Flag | Description |
|------|-------------|
| `--no-validate-dataflow` | Skip dataflow validation |
| `--deep-validate` / `--no-deep-validate` | Enable or disable deep validation |
| `--deep-validate-budget <fraction>` | Fraction of budget allocated to deep validation |

**Multi-model** (see [scorecard](#scorecard))

| Flag | Description |
|------|-------------|
| `--model <model>` | LLM model for analysis (repeatable -- each independently analyses every finding) |
| `--consensus <model>` | Consensus review model |
| `--judge <model>` | Judge model for final adjudication |
| `--aggregate <model>` | Aggregation/synthesis model |

**Pipeline extensions**

| Flag | Description |
|------|-------------|
| `--understand` | Pre-map the codebase with [/understand](#understand) before scanning |
| `--threat-model` | Generate a [threat model](#threat-model) before analysis |
| `--threat-model-only` | Generate threat model and stop |
| `--threat-model-refresh` | Force-refresh an existing threat model |
| `--threat-model-use-stale` | Accept a stale threat model without refresh |
| `--validate` | Run the full [validation pipeline](#validate) on exploitable findings |
| `--rank` | Reorder findings most-promising-first (listwise LLM ranking) before analysis, so `--max-findings` / `--max-cost-usd` cut the least promising tail; needs an external analysis model, ordering only |
| `--gap-audit` | Run the [/audit](#audit) orchestrator over the coverage residual after analysis (not `--audit`, which is the sandbox audit mode) |
| `--gap-audit-budget <n>` | Max functions the gap-audit post-pass reviews (default: all gaps) |
| `--gap-audit-strategy <name>` | Restrict the gap-audit post-pass to one strategy |
| `--gap-audit-scope <dir>` | Restrict the gap-audit post-pass to a subdirectory (repeatable) |
| `--gap-audit-share <fraction>` | Slice of `--max-cost-usd` reserved up front for the gap audit (default 0.35) |
| `--gap-audit-no-adversarial` | Suppress the 2+-model adversarial auto-enable in the gap audit |
| `--fuzz` | Run [fuzzing](#fuzz) on applicable targets |
| `--fuzz-duration <secs>` | Fuzz duration in seconds |
| `--fuzz-corpus <path>` | Fuzz seed corpus directory |
| `--fuzz-dict <path>` | Fuzz dictionary file |
| `--fuzz-plan-only` | Generate fuzz plan without executing |
| `--sca` | Run [SCA](#sca) alongside static analysis |
| `--skip-sca-review` | Skip SCA LLM review |
| `--skip-sca-triage` | Skip SCA triage |
| `--accept-weakened-defenses` | Accept findings in weakened-defence categories |
| `--trust-repo` | Trust the repository (skip untrusted-repo sanitisation) |
| `--no-trust-repo` | Keep strict trust checks, overriding `--trust-repo` and the project's `config` trust marker |
| `--max-cost-usd <usd>` | LLM budget cap for the run (default $10) |
| `--max-seconds <n>` | Start no more model calls for the analysis of findings after this many seconds. Useful with local models, whose calls cost nothing and so never reach `--max-cost-usd`. Off by default. This limit and the next two need a configured model. They do not apply to the gap audit |
| `--max-calls <n>` | Limit the number of model calls for the analysis of findings. Off by default |
| `--max-tokens <n>` | Limit the tokens of these calls together, input and output. Off by default |
| `--context-expansion` | With `--sequential`: ask again about an uncertain finding, once, with more of the surrounding code. Each repeat is an extra model call |
| `--context-toolloop` | With `--sequential`: let the model request more code for an uncertain finding, within fixed limits. Replaces `--context-expansion` when both are given |
| `--no-graduated-rules` | Leave out the Semgrep rules that the project has gained from confirmed findings |

**Sandbox** (see [sandbox](sandbox.md))

| Flag | Description |
|------|-------------|
| `--sandbox <mode>` | Sandbox mode: `chromium`, `debug`, `frida`, `full`, `network-only`, `none`, `rr`, `strict`, `target_run` |
| `--no-sandbox` | Disable sandbox entirely ([from your own terminal](sandbox.md#disabling-the-sandbox)) |
| `--no-sandbox-for-exploits` | With `--no-sandbox`: run exploits and fuzzing without the sandbox too |

**Audit layer** (sandbox syscall audit)

| Flag | Description |
|------|-------------|
| `--audit` | Enable sandbox audit mode (log would-be-blocked syscalls) |
| `--audit-verbose` | Verbose audit output (strace-style: every traced syscall) |
| `--audit-budget <n>` | Maximum audit event budget |

---

### /codeql

Deep static analysis with CodeQL dataflow validation.

```
/codeql [<target_path>]
```

| Flag | Description |
|------|-------------|
| `--repo <path>` | Target repository path |
| `--languages <langs>` | Languages to analyse |
| `--build-command <cmd>` | Build command for compiled languages |
| `--out <dir>` | Output directory override |
| `--force` | Force database rebuild even if one exists |
| `--extended` | Enable extended query suites |
| `--min-files <n>` | Minimum source files required to proceed |
| `--codeql-cli <path>` | Path to CodeQL CLI binary |
| `--scan-only` | Run scan only, skip LLM analysis (default) |
| `--analyze` | Run LLM analysis on findings |
| `--allow-unreachable` | Do not suppress unreachable findings |
| `--target-kind {auto,library,hybrid,application}` | Target kind for binary oracle |
| `--binary <path>` | Compiled program of the project (repeatable) |
| `--binary-auto` | Auto-detect locally-built binaries |
| `--binary-edges` | Tell the model the program's calls to each finding's function (via r2) |
| `--no-binary-oracle` | Do not compare the source with a compiled program |
| `--sanitizer-cut {off\|on\|strict\|shadow}` | Sanitiser-cut mode |
| `--sanitizer-cut-parity-log <path>` | Write parity log to path |
| `--max-findings <n>` | Maximum findings to process |
| `--no-visualizations` | Skip diagram generation |
| `--trust-repo` | Trust the repository |
| `--phase-timeout <secs>` | Per-phase timeout in seconds |
| `--sandbox` / `--no-sandbox` | Enable or disable [sandbox](sandbox.md) ([switching it off](sandbox.md#disabling-the-sandbox)) |
| `--no-sandbox-for-exploits` | With `--no-sandbox`: run exploits and fuzzing without the sandbox too |
| `--audit` | Enable audit layer |
| `--audit-verbose` | Verbose audit output |
| `--audit-budget <n>` | Audit budget |

See [CodeQL dataflow validation](codeql.md) for details
on dataflow validation and SMT path feasibility.

---

### /fuzz

Coverage-guided fuzzing with automatic harness generation.

```
/fuzz [<target_path>]
```

**Target and corpus**

| Flag | Description |
|------|-------------|
| `--binary <path>` | Binary to fuzz |
| `--corpus <path>` | Seed corpus directory |
| `--seed-profile <profile>` | Seed profile for corpus generation |
| `--export-seed-corpus <dir>` | Export generated seed corpus to directory |
| `--prepare-corpus <project_dir>` | Prepare corpus from project directory |
| `--seed-out <path>` | Seed output directory |
| `--seed-max-size <bytes>` | Maximum seed file size |
| `--seed-include-lockfiles` | Include lockfiles in seed corpus |
| `--dict <path>` | Fuzzer dictionary file (when omitted, an audit-generated `fuzz.dict` is auto-discovered from the run's own or newest sibling run directory) |
| `--input-mode {stdin,file}` | How to feed input to the target |
| `--afl-mode {auto,qemu,frida}` | Binary-only tracer for uninstrumented targets (auto probes the AFL++ install: QEMU, then FRIDA; env-build rootfs campaigns always use QEMU) |

**Env build-on-demand** (source-tree targets; see the
[fuzzing guide](fuzzing.md#env-build-on-demand-source-trees))

| Flag | Description |
|------|-------------|
| `--env-build` / `--no-env-build` | Authorise / refuse building the source tree AFL-instrumented in the pinned AFL++ image for this run (default: the project `build` trust marker decides) |
| `--env-asan` | Build with AddressSanitizer -- memory bugs that never crash a plain build surface as crashes (campaign runs with `-m none`) |
| `--env-cmplog` | Also build a compare-logging twin and attach it to the main instance -- input-to-state guidance for magic-number/checksum gates |
| `--env-target <rel>` | Which built binary to fuzz when the build produces several |
| `--keep-env-rootfs` | Keep the exported image rootfs (several GB) after the campaign |

**Execution**

| Flag | Description |
|------|-------------|
| `--duration <secs>` | Fuzz duration in seconds (default 3600) |
| `--parallel <n>` | Number of parallel fuzzing jobs |
| `--max-crashes <n>` | Stop after N unique crashes (default 10) |
| `--rank-crashes` | LLM re-rank of collected crashes before the `--max-crashes` analysis cap (ordering only; needs an external analysis model; collects 3× the cap to rank over) |
| `--timeout <ms>` | Per-execution timeout in milliseconds (default 1000) |
| `--out <dir>` | Output directory override |
| `--check-sanitizers` | Verify sanitiser availability |
| `--recompile-guide` | Emit recompilation guidance for instrumentation |
| `--use-showmap` | Use afl-showmap for coverage |
| `--memory-file <path>` | Memory file for persistent state |
| `--goal <text>` | High-level fuzzing goal description |

**Orchestration**

| Flag | Description |
|------|-------------|
| `--autonomous` | Fully autonomous fuzzing mode |
| `--orchestrator` / `--legacy` | Use orchestrator or legacy mode |
| `--plan-only` | Generate fuzz plan without executing |

**Exploit verification**

| Flag | Description |
|------|-------------|
| `--no-verify-exploits` | Skip exploit verification |
| `--no-judge-intent` | Skip intent judgement |
| `--no-record-witnesses` | Skip witness recording, for crashes and exploits |
| `--execute-exploits` | Execute generated exploits |
| `--execute-timeout <secs>` | Execution timeout for exploits |
| `--execute-sanitizers <list>` | Run exploits with sanitisers (e.g. `address`) |

**Sandbox and audit**

| Flag | Description |
|------|-------------|
| `--sandbox` / `--no-sandbox` | Enable or disable [sandbox](sandbox.md) ([switching it off](sandbox.md#disabling-the-sandbox)) |
| `--no-sandbox-for-exploits` | With `--no-sandbox`: run exploits and fuzzing without the sandbox too |
| `--audit` | Enable audit layer |
| `--audit-verbose` | Verbose audit output |
| `--audit-budget <n>` | Audit budget |

See [fuzzing quickstart](fuzzing.md) for getting started.

---

### /web

Web application security scanner (alpha).

```
/web --url <url>
```

| Flag | Description |
|------|-------------|
| `--url <url>` | Target URL (required) |
| `--out <dir>` | Output directory override |
| `--max-depth <n>` | Maximum crawl depth (default 3) |
| `--max-pages <n>` | Maximum pages to crawl (default 100) |
| `--ca-file <file>` | Also accept certificates issued by your own authorities, from a PEM file |
| `--insecure` | Accept invalid TLS certificates |
| `--reveal-secrets` | Include discovered secrets in output |

A completed scan exits with 0, also if it found something. If the target could
not be reached, or no page of it could be read ("Target Not Scanned"), the
exit code is 1 and the run is recorded as failed. Findings of the checks that
need no page stay in the report.

**ffuf integration**

| Flag | Description |
|------|-------------|
| `--ffuf-wordlist <path>` | Wordlist for content discovery (repeatable; extras take `path:KEYWORD`) |
| `--ffuf-path <path>` | URL path/template containing FUZZ |
| `--ffuf-bin <path>` | Path to ffuf binary |
| `--ffuf-threads <n>` | ffuf thread count |
| `--ffuf-rate <n>` | ffuf request rate limit |
| `--ffuf-timeout <secs>` | ffuf per-request timeout |
| `--ffuf-report-limit <n>` | Maximum ffuf results to report |
| `--ffuf-max-runtime <secs>` | Maximum ffuf runtime (`-maxtime`) |
| `--ffuf-maxtime-job <secs>` | Per-job runtime cap (`-maxtime-job`) |
| `--ffuf-no-auto-calibration` | Disable ffuf auto-calibration |
| `--ffuf-match-status <codes>` | HTTP status codes to match |
| `--ffuf-filter-status <codes>` | HTTP status codes to filter |
| `--ffuf-filter-size <n>` | Response size to filter (`-fs`) |
| `--ffuf-filter-words <n>` | Response word count to filter (`-fw`) |
| `--ffuf-filter-lines <n>` | Response line count to filter (`-fl`) |
| `--ffuf-match-regex <re>` | Response content match regex (`-mr`) |
| `--ffuf-filter-regex <re>` | Response content filter regex (`-fr`) |
| `--ffuf-match-time <spec>` | Response time matcher, e.g. `'>500'` ms (`-mt`) |
| `--ffuf-filter-time <spec>` | Response time filter, e.g. `'<100'` ms (`-ft`) |
| `--ffuf-extensions <exts>` | File extensions, e.g. `.php,.bak` (`-e`) |
| `--ffuf-recursion` | Recursive directory discovery (template must end with FUZZ) |
| `--ffuf-recursion-depth <n>` | Recursion depth (default 2) |
| `--ffuf-recursion-strategy <s>` | `default` or `greedy` |
| `--ffuf-method <verb>` | HTTP method (`-X`) |
| `--ffuf-data <body>` | Request body, may carry FUZZ (`-d`) |
| `--ffuf-mode <mode>` | Multi-wordlist mode: `clusterbomb` or `pitchfork` |
| `--ffuf-vhost` | Virtual-host discovery (fuzzes `Host: FUZZ.<target>`) |
| `--ffuf-vhost-host-template <t>` | Custom vhost Host template (must end with `.<target-host>`) |
| `--ffuf-request <file>` | Raw HTTP request file to fuzz (`-request`); Host must name the target |
| `--ffuf-api-sweep <wordlist>` | Payload sweep over documented OpenAPI JSON body fields; hits re-verified first-party |
| `--ffuf-calibration-strategy <s>` | Auto-calibration strategy `basic`/`advanced` (`-acs`) |
| `--ffuf-per-host-calibration` | Calibrate filters per host (`-ach`) |
| `--ffuf-encoder <spec>` | Keyword encoder chain, e.g. `'FUZZ:urlencode'` (`-enc`, repeatable) |
| `--ffuf-stop-on-403` | Stop when >95% of responses are 403 (`-sf`) |
| `--ffuf-stop-on-spurious-errors` | Stop on spurious errors (`-se`) |
| `--ffuf-stop-on-all-errors` | Stop on all error cases (`-sa`) |
| `--ffuf-header <header>` | Custom HTTP header (repeatable) |
| `--ffuf-cookie <cookie>` | Cookie to include in requests (repeatable) |
| `--allow-unsandboxed-chromium` | Explicitly waive Chromium’s inner sandbox (requires `--browser`); RAPTOR’s outer confinement remains mandatory. Recorded in logs and scan results. |
| `--browser` | Headless-browser phases: rendered crawl (post-JS DOM), execution-proof XSS, fragment DOM-XSS probes |
| `--origin-verify-file <file>` | Read the target's `X-Origin-Verify` value from an owner-only file |
| `--required-host <host>` | Admit an additional exact DNS host to the active login transport proxy; repeatable |
| `--oob-listen <[host:]port>` | In-process out-of-band callback listener; injects blind-SSRF canaries (0 = ephemeral port) |
| `--oob-callback-host <host[:port]>` | Externally reachable callback address when it differs from the bind (NAT/container) |
| `--oob-grace <seconds>` | Wait for out-of-band callbacks after fuzzing (default 10) |

Recursion and clusterbomb apply a default `-rate 50` unless `--ffuf-rate`
is set. See `.claude/commands/web.md` for recipes.

ffuf and nuclei can only reach `https` targets on port 443. For any other target
they are not started, and the closing summary says "Not covered" with the reason.

Neither of them checks the certificate of the target. For an `https` target
RAPTOR therefore gives them neither its login nor `X-Origin-Verify`, and they see
what a visitor without an account sees. The closing summary and the report name
such phases as "Logged out", and matches of nuclei as coming over a connection
without a certificate check. `--insecure` hands both over, but switches the check
off for the whole scan. Headers and cookies that you name with `--ffuf-header`,
`--ffuf-cookie` or `--ffuf-request` are always sent, and the scan says so when it
starts. nuclei never gets the login.
The browser checks certificates like the rest of the scan.

**Applications on your own computer or network**

The target in `--url` may be on this computer or an internal network, for
example `http://localhost:3000` or `https://10.1.2.3`. That includes the shared
addresses 100.64.0.0/10, which Tailscale and similar networks use. Start such a
scan in a terminal of your own:

```
bin/raptor web --url http://localhost:3000
```

RAPTOR looks up the name once, says at the start which address it uses, and
stays with it for the whole scan. It connects directly, not through a proxy.
Only the host and port in `--url` may be internal. Every other internal address
stays blocked, also after a redirect or a link. Another port on the same
computer is another service: RAPTOR names it, and you can scan it with its own
`--url`. A name that leads to both an internal address and one of the internet
is refused. The metadata services of cloud providers are never scanned.

An agent cannot start a scan of an internal target. `/web` in an agent session,
and a command typed there, refuse before anything is sent, and show the
command for your own terminal, written for bash and zsh. Without a terminal, for
example in a scheduled job, an internal target is refused as well, unless the
job allows it.

**Certificates of your own authority**

If the certificate of the target comes from an authority of your own, name the
certificate of that authority instead of using `--insecure`:

```
bin/raptor web --url https://staging.corp:8443 --ca-file corp-ca.pem
```

The file may hold several certificates, but no private key. They count in
addition to the usual authorities and for this run only. RAPTOR reads the file
once, at the start. Host names and dates are still checked. `--insecure` and
`--browser` cannot be combined with it, and ffuf and nuclei are left out,
because they do not check certificates. The check for request smuggling opens
connections without a certificate check, as always, and sends no login data.

In an agent session `--ca-file` is refused, with the command for your own
terminal. A scheduled job may use it. A process that an agent with a free shell
detaches from its session looks like such a job and could then name an authority
as well, so the permissions that you give the agent for its commands matter here
too.

**Internal targets in scheduled and CI jobs**

Name the exact target in the environment of the job. In a workflow:

```yaml
- run: bin/raptor web --url https://staging.corp:8443 --out results
  env:
    RAPTOR_WEB_INTERNAL_TARGETS: staging.corp:8443
```

In a crontab:

```
RAPTOR_WEB_INTERNAL_TARGETS=10.0.0.5:8080
0 3 * * * /opt/raptor/bin/raptor web --url http://10.0.0.5:8080
```

Several targets are separated by commas. A wrong entry stops the scan at the
start. The setting opens only what `--url` names as well, and everything else
stays as described above. A login host on an internal network is not opened by
`RAPTOR_WEB_REQUIRED_HOSTS`; it can only be a target of its own.

In an agent session the setting counts only if the session was started with it,
so allow only targets that the agent may scan too. On macOS, and inside Codex's
own sandbox, RAPTOR cannot see how the session was started and ignores it. A
process that an agent with a free shell detaches from its session looks like a
job, and RAPTOR does not recognise it. The permissions that you give the agent
for its commands are the protection against that.

ffuf and nuclei are left out for an internal target, and `--browser` is refused.

---

### /analyze

Analyse existing SARIF findings with LLM without re-scanning.

```
/analyze [<target_path>]
```

| Flag | Description |
|------|-------------|
| `--repo <path>` | Target repository path |
| `--sarif <file> [...]` | SARIF file(s) to analyse |
| `--findings <file>` | Pre-filtered findings file |
| `--out <dir>` | Output directory override |
| `--max-findings <n>` | Maximum findings to analyse |
| `--prefer <glob>` | Prioritise findings matching glob (repeatable) |
| `--exclude-dir <glob>` | Exclude directories matching glob (repeatable) |
| `--checklist <file>` | Inventory `checklist.json` for function metadata lookup |
| `--no-journal` | Skip journal updates |
| `--no-checker-synthesis` | Skip checker synthesis |
| `--no-verify-exploits` | Skip exploit verification |
| `--no-judge-intent` | Skip intent judgement |
| `--no-record-witnesses` | Skip witness recording |
| `--no-verified-exemplars` | Skip verified exemplar generation |
| `--prep-only` | Prepare context only, do not analyse |
| `--max-parallel <n>` | Maximum parallel analysis workers |
| `--max-cost-usd <usd>` | LLM budget cap (default $10) |
| `--max-seconds <n>` / `--max-calls <n>` / `--max-tokens <n>` | Limit the time, the number or the tokens of the model calls. Off by default |
| `--model <model>` | LLM model (repeatable) |
| `--consensus <model>` | Consensus model |
| `--judge <model>` | Judge model |
| `--aggregate <model>` | Aggregation model |
| `--deep-validate` / `--no-deep-validate` | Enable or disable deep validation |

A finding without a verdict is never counted as safe. The end of the output,
`missing_coverage` and `next_steps` in the report say how many findings were not
analysed, why (for example the key, a limit, the connection, a SARIF file or a
source file that cannot be read) and what to do. `execution_status` in the
report and the exit code follow from it:

| Result | `execution_status` | Exit code |
|--------|--------------------|-----------|
| Every finding was analysed, or there were none | `ok` | 0 |
| Some findings were analysed, others were not | `partial` | 0 |
| No finding was analysed | `failed` | 1 |
| The findings are prepared for the Claude Code session that started the command | `prepared` | 0 |
| The sandbox cannot start | | 3 |

The report is `autonomous_analysis_report.json`, or `orchestrated_report.json`
if a model is named with `--model`, `--consensus`, `--judge` or `--aggregate`.
`--prep-only` exits with 0 and sets no status.

Findings that `--exclude-dir` leaves out are your choice: a note and `left_out`
in the report say how many, and the result stays `ok`. If the option leaves out
every finding, the result is `failed` with exit code 1, and the text names the
values that did it. Findings beyond `--max-findings` make the result `partial`.

### /openant

OpenAnt LLM-powered source-code vulnerability scan: AST analysis plus
per-function LLM reasoning.  Unlike the pattern scanners, it reads each
function in context, catching business-logic flaws and subtle injection
patterns.  Requires the `openant-core` library: set `OPENANT_CORE` or
pass `--openant-core` (auto-detection probes
`<RAPTOR parent>/libs/openant-core`).  A missing checkout is a
not-configured skip, not a failure: the command warns, writes an empty
report, and the run completes; a scan that runs and hard-fails exits
non-zero and the run is marked failed.

```
/openant --repo <path>
```

| Flag | Description |
|------|-------------|
| `--repo <path>` | Repository to scan (defaults to `$RAPTOR_CALLER_DIR`) |
| `--model <name>` | OpenAnt LLM model: `sonnet` (default) or `opus` |
| `--level <depth>` | Analysis depth: `all`, `reachable` (default), `codeql`, `exploitable` |
| `--language <lang>` | Override language detection: `auto` (default), `python`, `javascript`, `go`, `c`, `ruby`, `php`; out-of-set values fall back to `auto` |
| `--no-enhance` | Skip the OpenAnt enhance phase |
| `--verify` | Enable the OpenAnt stage-2 verification pass |
| `--workers <n>` | Parallel analysis workers (default 4) |
| `--max-findings <n>` | Maximum findings to include in the report (default 50) |
| `--gateway-budget <usd>` | Per-run raise of the dispatcher-gateway spend cap on gateway-minted runs (default $25; any positive finite USD, no uncapped spelling — dispatcher child tokens carry a finite budget by contract; the anti-runaway request cap scales with it, never below 10k). Argv-only; no effect on direct-credential runs (noted loudly) |
| `--timeout-seconds <n>` | Wall-clock deadline for the OpenAnt child in seconds (default 1800; positive integer, no ceiling). The child is hard-killed at it in every credential posture; on gateway-minted runs the token TTL follows it (timeout + 600s slack) |
| `--expose-api-key-to-child` | Consent to inject the raw Anthropic API key into the network-enabled OpenAnt child's env (direct mode). Default posture routes the child through the credential-isolating dispatcher gateway whenever a dispatcher route exists; a direct-credential run with no dispatcher route refuses without this flag. Argv-only (no env twin); `/agentic` spelling: `--openant-expose-api-key-to-child` |
| `--openant-core <path>` | Path to the `openant-core` directory (default `$OPENANT_CORE`). The flag surface is consent-gated: a core that is not a clean checkout of the pinned commit refuses at startup unless `--openant-core-unpinned` or the project `config` trust marker consents |
| `--resume <run-dir>` | Complete a truncated prior run: a new run directory is seeded from the prior run's scan state (the prior directory is never mutated), completed units restore from checkpoints at zero LLM cost, errored units retry, and the outputs rebuild over the union. The prior run dir is trusted as this installation's own output — its checkpoint contents shape verdicts (adopted without content authentication; the drift gates verify target/pin/core identity only), so resume only run dirs you trust; seeding refuses non-regular entries (symlinks/FIFOs) outright. The prior run's scan-shape config (model, level, enhance, verify, language) is adopted with a loud warning on conflicts; detected target/core drift refuses (exit 2, `outcome=resume_refused`) — for git targets the drift gate covers the HEAD commit only; uncommitted worktree changes are not detected and no dirtiness probe runs (git dirtiness queries can execute repo-configured filter commands): commit local edits and scan fresh, or an edited unit silently adopts its stale prior verdict; a complete prior run refuses with "nothing to resume"; a prior run still in flight (status `running`, recorded worker alive) refuses. An interrupted run (SIGINT/SIGTERM) records `outcome=interrupted` and resumes like any truncated run. The report records `resume.resumed_from` and prior/this-run/combined cost |
| `--forecast` | Run only the free phases (parse + unit census), print a pre-spend cost forecast range, and exit with $0 LLM spend. The report carries `outcome=forecast_only` and no findings artifact is written — a forecast can never read as a scan. Combines with `--resume` to price completing a truncated run. Gateway-minted real runs print the same forecast line before minting (informational, never blocking) |
| `--out <dir>` | Output directory override |

Output files: `openant_findings.json` (findings in Raptor schema),
`openant-report.md` (human-readable report), `raptor_openant_report.json`
(machine-readable run summary), and `openant_scan/pipeline_output.json`
(raw OpenAnt output).  OpenAnt also runs inside [/agentic](#agentic) via
`--openant`, or as the sole scanner via `--openant-only`.

The scanner's own report deduplicates caller/callee findings (a
same-CWE callee with a single caller collapses into the caller's
finding), dropping the callee's per-unit verdict from its output.
RAPTOR recovers those verdicts from the scan artifacts and appends them
to `openant_findings.json` as hint-tier candidates: each record carries
`metadata.provenance_tier = "recovered_checkpoint_verdict"` and
`level: note` (below a normal scanner finding), names the surviving
finding it was collapsed into, and is counted separately in every
report surface ("N findings + M recovered checkpoint verdicts") —
never blended into the scanner's own findings count (in `/agentic`
scan metrics, `total_findings` counts scanner findings only; recovered
verdicts ride their own key, and `artifact_findings_total` carries the
row count of `openant_findings.json` as written — the sum of the two —
for consumers reconciling against the artifact file).  Recovery is
best-effort and bounded:
missing or drifted artifacts degrade to zero recovered records with a
warning, never a failed run, and record volume is hard-capped per run
(500) with the truncation stated loudly — the artifacts are written by
the sandboxed scan child over an untrusted repository, so an unbounded
candidate population is treated as hostile, not as signal.

---

## Systematic Review

### /audit

Hypothesis-driven, tool-grounded security review of coverage gaps.  The LLM
forms hypotheses about assumption violations; deterministic tools (Semgrep,
Coccinelle, CodeQL, SMT, Joern) validate.  The LLM never directly classifies
code as vulnerable -- tool output is the verdict.

```
/audit <target_path> [flags]
```

| Flag | Description |
|------|-------------|
| `--strategy <name>` | Filter to one strategy: general, input_handling, concurrency, memory, auth, crypto, aliasing, integer |
| `--budget <N>` | Maximum functions to review (default: all gaps) |
| `--scope <dir>` | Restrict to a subdirectory (repeatable; successive scoped runs accumulate) |
| `--pin <file:function>` | Guarantee a review slot ahead of the `--budget` cut (repeatable) |
| `--out <dir>` | Output directory |
| `--codeql-db <path>` | CodeQL database for query dispatch and pre-sweep (repeatable — one per language; dispatch routes by file language). Used in place, so do not share one between two runs at the same time |
| `--max-cost <USD>` | Stop after spending this many dollars on LLM calls |
| `--deepen-reserve <fraction>` | Slice of `--max-cost` held back for the deepen phase so announced re-reviews can execute (default 0.15; 0 disables) |
| `--max-time <seconds>` | Wall-clock time limit |
| `--review-passes <N>` | Independent review passes per function for self-consistency |
| `--max-workers <N>` | Concurrent review workers (1-32; values above the cap are clamped). Overrides the transport-derived default — the operator owns the rate-limit consequences (the adaptive throttle still backs off on 429s). Also accepted by `resume` for a single segment |
| `--subsystem-depth <N>` | Directory grouping depth for subsystem-ordered review (default: 0) |
| `--max-propagation-depth <N>` | Override adaptive constraint propagation depth (default: auto-calibrated) |
| `--include-kinds <list>` | Item kinds beyond functions/methods (default: `top_level`, `macro`, `global`, plus layout/alias/contract `class` items — already on).  A positive list overrides the defaults, `-kind` opts one out, `none` restricts to functions/methods |
| `--batch-sloc-threshold <N>` | Batch small functions per file into combined reviews (default 15; 0 disables) |
| `--no-verdict-reuse` | Disable cross-run verdict reuse for unchanged functions |
| `--schedule {cost,priority}` | Parallel review ordering |
| `--prior-journal <run-dir>` | Run dir whose review journal feeds prior finding-grade claims into review context (repeatable) |
| `--prior-claims <N>` | Max prior finding-grade claims injected per function (default 3; 0 disables) |
| `--dynamic` / `--no-dynamic` | Enable/disable dynamic validation for confirmed findings |
| `--binary <path>` / `--binary-auto` / `--no-binary-oracle` | Binary-oracle reachability enrichment |
| `--model <name>` | Model ID (repeatable for multi-model consensus) |
| `--adversarial` | Adversarial reviewer that challenges positive verdicts |
| `--rank-gaps` | LLM re-rank of the gap-queue head within priority tiers before pins/budget (ordering only; spend on the run ledger) |
| `--no-validate` | Skip the /validate post-pass |

See [audit](audit.md) for the full pipeline, gates, strategies, and tool
menu.

---

## Exploitability & Validation

### /validate

Multi-stage pipeline to validate that findings are real, reachable, and
exploitable.  Stages run in order: 0 (inventory) through A--F (LLM stages) to
1 (mechanical output).

```
/validate <target_path> [--findings <file>]
```

| Flag | Description |
|------|-------------|
| `--vuln-type <type>` | Restrict to a specific vulnerability class |
| `--findings <file>` | Findings file to validate |
| `--include-dark` | Import audit dark-grade rows into stage-A candidacy (default: routed to the witness backlog `witness-backlog.json`, counted, not validated) |
| `--binary <path>` | Debug binary for feasibility analysis |
| `--skip-feasibility` | Skip binary feasibility stage |
| `--rank` | Stage 0: LLM re-rank of the bridge's priority targets most-promising-first before persistence (ordering only; head- and budget-capped) |
| `--out <dir>` | Output directory (shared with [/understand](#understand) for pipeline handoff) |

See [validation pipeline](validation.md) for stage
descriptions, gates, and methodology.

---

### /exploit (beta)

Generate exploit proof-of-concepts for confirmed vulnerabilities.  Dispatches
through the agentic pipeline with `--no-patches`.

```
/exploit [<target_path>]
```

Accepts the same flags as [/agentic](#agentic) minus `--no-exploits`.
Proof-of-concept generation is LLM-driven (beta) and gated by the
mandatory exploit-feasibility analysis below.

See [exploit feasibility](binary-analysis.md) for constraint analysis and
the mandatory `exploitation_paths` check.

---

### /patch (beta)

Generate patches for confirmed vulnerabilities.  Dispatches through the
agentic pipeline with `--no-exploits`.

```
/patch [<target_path>]
```

Accepts the same flags as [/agentic](#agentic) minus `--no-patches`.

Candidate patches can be verified dynamically with
`libexec/raptor-frida-patch-verify` (same PoC input against the
unpatched and patched builds under a frida sink watch) — see the
Patch Verification section of the [Frida guide](frida.md).

---

## Code Understanding & Forensics

### /understand

Deep, adversarial code comprehension for security research.  Five modes.

```
/understand <target> --map
/understand <target> --trace <entry>
/understand <target> --hunt <pattern>
/understand <target> --teach <subject>
/understand <target> --study <scope>
```

**Mode flags**

| Flag | Description |
|------|-------------|
| `--map` | Build context map: entry points, trust boundaries, sinks |
| `--trace <entry>` | Follow one data-flow path source to sink |
| `--hunt <pattern>` | Find all variants of a vulnerability pattern |
| `--teach <subject>` | Explain a framework, library, or pattern |
| `--study <scope>` | Extract semantic concepts (ownership, lifetime, contracts) |

`--study` runs as its own pipeline and must not be combined with other
modes; the `libexec/raptor-understand` substrate (binary `--map`,
multi-model `--hunt`/`--trace`) accepts exactly one of its three
modes per invocation.  Study is multi-language: C/C++ resolve through
the study-prep corpus; Python, Go, Java, JavaScript/TypeScript,
Rust, PHP, Kotlin, C#, and Swift identifiers resolve in-process.  Compiled artefacts route through
`libexec/raptor-binary-study`: the binary's RE database (from a prior
`/ghidra import --decompile-all` or attach) is materialized as a
decomp-tree — pseudo-source plus a `decomp-map.json` sidecar resolving
every file:line back to `function@address` — and the standard study
pipeline runs over it.  The resulting `domain-model.json` is
schema-identical, with every concept clamped to at most `traced`
confidence and tagged `decompiled-evidence` (decompilation is derived
evidence).

**Common flags**

| Flag | Description |
|------|-------------|
| `--out <dir>` | Output directory |
| `--model <name>` | LLM model (repeatable) |
| `--rank` | Multi-model `--hunt`: reorder the merged items most-promising-first before `hunt-result.json` is written (ordering only; head- and budget-capped) |
| `--resume <run-dir>` | Re-enter an interrupted multi-model `--hunt`/`--trace` run as the same run: checkpointed models return their persisted results at no new cost, only the remainder dispatches. Configuration comes from the run's pinned `understand-run-config.json` (never fresh flags); `--allow-drift` carries checkpoints whose referenced files changed since (listed loudly, stamped into the payload); `--reopen` recovers a run wrongly stamped `completed` without a `*-result.json` |
| `--target <path>` | Target path |
| `--runtime-dir <dir>` | Runtime data directory |
| `--fuzz-dir <dir>` | Fuzz data directory |
| `--constraint-file <path>` | Constraint conditions JSON |
| `--compare <binary>` | Compare against an older binary |
| `--slice-arch <arch>` | Architecture slice for fat binaries |
| `--max-decompile <n>` | Maximum functions to decompile |

**Outputs:**
- `--map` produces `context-map.json`
- `--trace` produces `flow-trace-<id>.json`
- `--hunt` produces `variants.json`
- `--teach` is inline (no file output)
- `--study` produces `domain-model.json`

Pipeline integration: [/validate](#validate) Stage 0 automatically imports
`/understand` output via the bridge.  See [architecture](architecture.md) for
details.  `/understand` output also feeds the SQLite graph memory layer
(project-scoped when a project is active, run-local otherwise); see
[understand-graph](understand-graph.md) for what goes in and the
`raptor-graph-query` operator CLI.

---

### /crash-analysis

Autonomous root-cause analysis for C/C++ crashes.  Skill-dispatched
multi-agent orchestration using rr recordings, function traces, and gcov
coverage data.

```
/crash-analysis <bug-tracker-url> <git-repo-url>
```

No flags.  The orchestrator spawns specialised agents (crash-analyzer,
function-trace-generator, coverage-analyzer) and a checker agent
for validation.

Requirements: rr, gcc/clang (with ASAN), gdb, gcov.

See [crash analysis](crash-analysis.md) for the full guide.

---

### /oss-forensics

Evidence-backed forensic investigation for public GitHub repositories.
Skill-dispatched multi-agent orchestration.

```
/oss-forensics <prompt> [--max-followups 3] [--max-retries 3]
```

| Flag | Description |
|------|-------------|
| `--max-followups <n>` | Maximum follow-up investigation rounds (default 3) |
| `--max-retries <n>` | Maximum hypothesis revision rounds (default 3) |

Agents query GH Archive (BigQuery), live GitHub API, Wayback Machine, and
local git history.  Requires `GOOGLE_APPLICATION_CREDENTIALS` for BigQuery
(read-only `BigQuery User` role; queries run through the typed
`libexec/raptor-bq-query` wrapper — single read-only statement,
bytes-billed cap, egress-pinned sandbox).

Output: `.out/oss-forensics-<timestamp>/forensic-report.md`

Note: unlike other commands, `/oss-forensics` writes under a hidden
`.out/` directory, not the usual `out/` — it will not show up in `ls out/`.

---

## Software Composition Analysis

### /sca

Find vulnerable dependencies, gate CI, fix and pin.  Alias: `/raptor-sca`.

```
/sca <path>
/sca fix <path>
/sca check <ecosystem> <name> <version>
/sca upgrade <ecosystem> <name> <from> <to>
/sca diff <old.json> <new.json>
/sca verify <path> --proposed <dir>
/sca health
/sca purl <ecosystem> <name> <version>
/sca render <findings.json>
/sca clean-cache --max-age <days>
/sca clean-cache --max-size-mb <MiB> --stress-max-size-mb <MiB> --dry-run
/sca dt-push <sbom> --url <url>    # reads $DT_API_KEY (export it in the shell profile / CI secret env, not inline on the command line)
/sca suppress <list|check> <path>
/sca bump <path> ...
/sca fingerprint <path-or-image-ref> [--save|--check]
/sca triage <path>
/sca fix-diff <path> ...
/sca sbom <inspect|notices|stats|diff|why|collect|plan|verify-plan> ...
```

**Scan flags** (default subcommand)

| Flag | Description |
|------|-------------|
| `--skip-review` | Skip LLM review of findings |
| `--skip-triage` | Skip LLM triage |
| `--fail-on-severity {info,low,medium,high,critical}` | Fail if any finding meets or exceeds severity |
| `--fail-on-kev` | Fail if any finding is in the Known Exploited Vulnerabilities catalogue |
| `--offline` | Offline mode (use cached data only) |

**Fix flags**

| Flag | Description |
|------|-------------|
| `--apply` | Apply fixes directly |
| `--cve-only` | Fix only CVE-tracked vulnerabilities |
| `--harden` | Apply hardening measures |
| `--allow-major` | Allow major version bumps |
| `--no-llm` | Skip LLM-assisted fix generation |

**Upgrade flags**

| Flag | Description |
|------|-------------|
| `--candidate <version>` | Candidate version to evaluate (repeatable) |

See [SCA](sca.md) for the full SCA guide.

---

## Binary Analysis

### /binary

Black-box binary investigation: decompilation, mapping, runtime tracing,
harness generation, and fuzzing.

```
/binary investigate <binary>
/binary map <binary>
/binary runtime <binary>
/binary trace-parser <run-dir>
/binary harness <run-dir>
/binary corpus <dir>
/binary hunt <run-dir>
/binary siblings <run-dir>
/binary fuzz <binary>
/binary joern <run-dir>
/binary graph <run-dir>
/binary report <run-dir>
/binary handoff <run-dir>
/binary diagram <run-dir>
/binary help
```

**Map flags**

| Flag | Description |
|------|-------------|
| `--quick` | Quick mode (fewer decompilation passes) |
| `--slice-arch {arm64\|x86_64}` | Architecture slice for fat binaries |
| `--constraint-file <path>` | Constraint conditions JSON |
| `--compare <binary>` | Compare against an older binary |
| `--runtime-dir <dir>` | Runtime trace data directory |
| `--fuzz-dir <dir>` | Fuzz data directory |
| `--max-decompile <n>` | Maximum functions to decompile |

**Investigate flags**

| Flag | Description |
|------|-------------|
| `--runtime` | Include runtime analysis |
| `--fuzz` | Include fuzz testing |
| `--active` | Active probing mode |

**Harness flags**

| Flag | Description |
|------|-------------|
| `--ingress <point>` | Ingress point for harness |
| `--llm-rank` | LLM re-rank of the ingress candidates before the default selection cascade (ordering only; explicit `--ingress` wins) |
| `--abi {buffer-size\|cstring}` | ABI convention for input |
| `--device <dev>` | Device target |
| `--ioctl-code <code>` | IOCTL code for device harnesses |

**Graph flags**

| Flag | Description |
|------|-------------|
| `--edges` | Include edges in graph |
| `--kind <type>` | Graph kind |
| `--evidence` | Include evidence annotations |
| `--tier <tier>` | Filter by confidence tier |
| `--json` | Output as JSON |

See [binary analysis](binary-analysis.md) for the full binary
investigation guide.

### /ghidra

Ghidra RE bridge: import, query, and diff Ghidra `.gpr` projects, and
export RAPTOR findings back into them.

```
/ghidra attach <project.gpr> [--enrich] [--decompile-all]
/ghidra detach [<project.gpr>]
/ghidra status
/ghidra import <project.gpr | binary> [--out <dir>] [--enrich] [--decompile-all]
/ghidra diff <old.gpr> <new.gpr> [--matched] [--program <name>] [--decompile-all] [--out <dir>] [--label-old <v1>] [--label-new <v2>] [--json]
/ghidra decompile <project.gpr> <function_name_or_addr> [--import-dir <dir>] [--timeout <s>]
/ghidra list <project.gpr>
/ghidra export <out-dir> [--to <project.gpr>] [--target <path>]
```

`attach` binds a `.gpr` to the active [/project](#project) (also
managed via `/project ghidra add|remove|list|clear`) and caches its
functions, xrefs, types, and comments as `re-database.json`; analysis
runs then inject the cached context into review prompts
automatically. `import` is the one-shot equivalent. `diff` compares
two versions and reports added/removed/changed functions; with
`--matched`, functions are matched across versions by a tier cascade
(exact name, decompilation hash, string/import anchors, call graph,
similarity) so stripped or renamed binaries diff correctly — pairs
land in `binary-match.json`. The patch-diff workflow (find what a
security fix changed) is: import both versions, `diff --matched`,
then audit the changed functions first.

The sandboxed `analyzeHeadless` subprocess is the default engine;
raw binaries degrade to r2, then objdump (reduced fidelity). Findings
export writes RAPTOR results back into the Ghidra project as
bookmarks/comments.

---

## Dynamic Instrumentation

### /frida

Dynamic instrumentation via Frida.  Skill-dispatched.

```
/frida --target <pid|name|bundle-id|binary>
```

| Flag | Description |
|------|-------------|
| `--target <target>` | Process ID, name, bundle ID, or binary path |
| `--template <name>` | Use a bundled template |
| `--script <path>` | Use a custom Frida script |
| `--sink-watch <file>` | Watch a finding-specific sink list (sinks JSON or a validation run's `attack-paths.json`) |
| `--host <host[:port]>` | Remote Frida server |
| `--usb` | Connect via USB |
| `--duration <secs>` | Instrumentation duration |
| `--stdin <file>` | Feed a file to the spawned target on stdin (PoC delivery; spawn mode) |
| `--spawn` | Spawn the target (rather than attach) |
| `--unsafe-attach` | Attach without the sandbox; refused inside an agent session |
| `--follow-children` | Trace fork()/exec() children too (child gating) |
| `--list-templates` | List available bundled templates |

**Bundled templates:** `api-trace`, `ssl-unpin`, `binary-flow-trace`,
`bb-coverage`, `seed-harvest`, `exec-and-load`, `sink-watch`,
`jni-trace`, `call-edges`, `heap-trace`, `memory-scan` (authoritative
list: `--list-templates`; combine with `--template a+b`; `--module
<name>` scopes `memory-scan` to one loaded module).

See the [Frida guide](frida.md) for installation and platform-specific
setup.

---

## Project Management

### /project

A project groups runs in one output directory. In a shell, use
`raptor project` in place of `/project`. To get started in the current folder,
run `raptor project create my-project --target .`. Quote paths containing spaces.
If the target is missing or unreadable, check its saved path with
`raptor project status my-project`.

Use up to 64 ASCII letters, digits, hyphens, underscores and dots. Start project
names with a letter or digit. Spaces, consecutive dots and a final dot are
invalid. Run `raptor project list` to check names.

```
/project create <name> --target <path> [-d <description>] [--output-dir <dir>] [--binary <path>]... [--require-target-type <kind>] [--wait]
/project list
/project status [<name>]
/project use [<name>|none]
/project sessions
/project none
/project delete <name> [--purge] [--yes] [--force]
/project rename <old> <new> [--force]
/project notes <name> [<text> | --file <path> | --edit]
/project add <name> <dir> [--target <path>] [--output-dir <dir>]
/project adopt <name> <run-or-directory>... [--target <path>]
/project remove <name> <run> --to <path> [--force]
/project report [<name>] [--baseline <path>] [--report-format <format>]... [--report-output <path>] [--no-report]
/project diff <name> <run1> <run2>
/project merge [<name>] [--type <type>] [--yes]
/project findings [<name>] [--detailed]
/project coverage [<name>] [--detailed] [--fail-under <pct>]
/project correlate [<name>] [--json]
/project provenance [<name>]
/project show <run> [<name>]
/project threat-model [<action>] [<name>] [--field <field>] [--value <text>] [--from-context-map <path>] [--context-map <path>] [--json]
/project graph <status|stats|clear|rebuild> [<name>]
/project ledger <build|status|show> [<artifact>] [<name>] [--max-archive-children <n>] [--max-archive-bytes <n>] [--max-archive-depth <n>] [--no-expand]
/project annotations [<name>] [--status <status>] [--source <source>] [--file <path>] [--cwe <id>] [--rule-id <id>] [--grep <text>] [--since <duration>]
/project annotations-diff <run-a> <run-b> [--name <name>]
/project clean [<name>] [--keep <n>] [--dedup] [--dry-run] [--yes] [--wait]
/project export <name> <path> [--force]
/project import <path> [--force] [--sha256 <hash>]
/project binary add <path> [<name>] [--wait]
/project binary list [<name>] [--wait]
/project binary remove <path> [<name>] [--wait]
/project binary clear [<name>] [--wait]
/project ghidra <add|remove> <path.gpr> [<name>] [--wait]
/project ghidra <list|clear> [<name>] [--wait]
/project trust [<marker>] [<name>] [--wait]
/project untrust <marker> [<name>] [--wait]
/project set [<key> <value>] [<name>] [--wait]
/project unset <key> [<name>] [--wait]
/project get <key> [<name>]
/project help [<subcommand>]
```

Use `--edit` for notes only in an interactive terminal. For `--file`, supply a
regular UTF-8 file up to 1 MiB. Symbolic links are refused.

Both `report` and `threat-model report` accept `--report-format` and
`--report-output`. Use `--no-report` alone to omit report files. Run
`raptor project help report` for format and output options.

Run `/project use` without a name to check this session’s project and the
shared default for new sessions. In `/project list`, `*` marks the active
project and `>` marks the shared default if it differs.

In a session, `/project none` (or `/project use none`) clears the selection
for this session only. In a bare shell with no session, `raptor project none`
clears the shared default.

**Subcommand summary**

| Subcommand | Description |
|------------|-------------|
| `create` | Create a new project with a target path and optional `-d` description |
| `list` | List all projects |
| `status` | Show project status and run history |
| `use` | Bind this session to a project and update the last-activated default |
| `sessions` | Show live sessions and their project bindings |
| `none` | Clear this session's project or, outside a session, the shared default |
| `delete` | Remove the project from the registry and keep its output by default. `--purge` asks for confirmation before deleting an existing output directory. |
| `rename` | Rename a project (a name-derived default output dir moves with it; custom dirs never move; existing/claimed destination refused; `--force` past live runs keeps the old path, warning) |
| `notes` | View or set project notes (inline text or `--file`) |
| `add` | Add a run directory to the project |
| `adopt` | Retro-create a project around existing run(s) (create-if-missing + add; target inferred from the run) |
| `remove` | Remove a run, moving it to `--to <path>` |
| `report` | Generate a merged report across all runs |
| `diff` | Diff two runs within a project |
| `merge` | Merge findings across runs (`--type` selects merge strategy) |
| `findings` | Show merged findings (`--detailed` for per-finding breakdown) |
| `coverage` | Show tool coverage summary (`--detailed` for per-file table, `--fail-under <pct>` for CI gating) |
| `correlate` | Cross-run finding correlation |
| `provenance` | Provenance rollup across all runs (SHAs, engines, models, reproducibility) |
| `show` | Show one run's provenance detail |
| `threat-model` | Manage the project threat-model artefact (init/show/export/sync/lint/diff/report/add/remove) |
| `graph` | Manage the persistent /understand graph store (status/stats/clear/rebuild) |
| `ledger` | Engagement artifact ledger — enumerate the project target into per-artifact rows with coverage denominators (build/status/show) |
| `annotations` | Show annotations across runs |
| `annotations-diff` | Diff annotations between two runs |
| `clean` | Delete old runs (`--keep <n>` retains the N most recent, `--dry-run` previews) |
| `export` | Export project to a portable archive (`--force` overwrites) |
| `import` | Restore a project from a ZIP file. Use `--sha256 <hash>` to check the file before restoring. See the warning below before using `--force`. |
| `ghidra` | Add, remove, list or clear attached Ghidra projects |
| `binary add` | Persist a debug binary path for the active project |
| `binary list` | List persisted binaries |
| `binary remove` | Remove a persisted binary |
| `binary clear` | Clear all persisted binaries |
| `trust` | List trust assertions (markers + persisted binaries count), or set a marker (`config`/`build`/`dynamic`) |
| `untrust` | Remove a trust marker |
| `set` | List settings, or set a registry key (`description`, `notes`, `threat-model`, `target-kind`, `build-command[.<lang>]`, `sandbox-floor`, `journal-checkpoint`, `target-provenance`, `user-agent`, `ua-tag`) |
| `unset` | Remove a setting |
| `get` | Print one setting's bare value (exit 1 when unset — script-friendly) |

For scripts, `raptor project` exits with 0 on success, including an empty
list or a project created with a warning about an unavailable target.
A failed operation exits with 1, for example when the named project or
notes file is missing. An unknown command or a missing required argument
exits with 2.

> **Risk of data loss.** RAPTOR refuses to delete a project with active runs, with or
> without `--purge`. `--yes` skips only the purge confirmation. `--force` overrides
> only the active run check and can leave runs without a project or delete their
> files during a purge. Wait for runs to finish and back up any output you need
> before purging.

`/project merge` replaces the source runs after the merged result is ready.
If RAPTOR cannot finish building that result, it keeps the source runs.

Stop active runs before moving them. For `/project remove`, choose a destination
that does not already contain a run with the same name. If a move, rename or
import reports retained files, inspect the reported paths before deleting either
copy.

Project archives can contain up to 10,000 files and 10 GiB of uncompressed data.
If an export fails, an existing archive at the destination is left intact.

**Risk of data loss.** Back up the existing project and destination folder
before using `/project import <path> --force`. This can replace the registration
of a project with the same name and the entire destination folder, including
files absent from the ZIP. This applies even to an unregistered folder.

Even with `--force`, RAPTOR refuses to restore if it detects an active run
for the project or in the destination folder. Wait for the run to finish
before trying again. RAPTOR also refuses to restore if the destination
overlaps another project's output folder.

If RAPTOR reports `previous output`, it has left the old output in a different
folder. Keep that folder and any `output recovery backup` or
`registration recovery backup` until you have checked the restored project
and copied out any files you still need.

Persisted binaries are auto-loaded by `/agentic`, `/codeql`, and `/audit`
runs.  See [architecture](architecture.md) for run lifecycle and output
directory conventions.

**Trust markers.** `trust` / `untrust` persist operator trust
assertions on the project (schema v4), stored as marker → timestamp in
the project JSON under `~/.raptor/projects/` — never inside the
scanned repo, and never set automatically. Most marker consumers pair
with a per-run flag the marker merely defaults on; the exceptions —
consumers where the marker is the only control — are called out below:

| Marker | Equivalent per-run flag | Effect |
|--------|------------------------|--------|
| `config` | `--trust-repo` | Lifts the Claude Code config check (`cc_trust`) and the CodeQL pack-config check (`codeql_trust`); also arms the audit pipeline's trust-gated refutation witnesses and grants standing consent for a non-pinned `--openant-core` (the flag-surface gate) |
| `build` | `--traced-build` | Traced-build C/C++ CodeQL extraction (executes the repo's build system); also makes build-flags evidence suppression-grade in source-intel's verdict policy (corpus Validator lane; no flag pair, one-target rule — see below) |
| `dynamic` | `--dynamic` (audit) | Dynamic validation: Frida observation / target execution defaults on |

Markers are consumed where `/agentic` and `/codeql` load the project's
persisted binaries, where the audit pipeline builds
`dynamic_validation` and `repo_trusted` (the `config` marker arms
audit's trust-gated refutation witnesses; that consumption has no
per-run flag pair — the marker is the only control, see
[audit.md](audit.md)), and where source-intel's verdict policy decides
build-flags suppression — the corpus-runner Validator lane
(`core/dataflow/scripts/corpus-run --validator
packages.source_intel.adapter:SourceIntelValidator`), the one place
source-intel renders verdicts: fortify-source / stack-protector
evidence parsed from the repo's declared build config (`.config` /
Makefile / `compile_commands.json` text) can mark write-class findings
Not Exploitable only under the `build` marker, and only when the
analysed root matches the marker's project target (the one-target rule
— a project's marker never relaxes vetting for a different tree;
fail-closed on unknown roots). On `/agentic`/`/analyze` the same
build-flags facts are injected as hint-tier evidence only — the marker
changes no verdict there. Like the audit `config` consumption, this
has no per-run flag pair — the marker is the only control; when the
evidence matches without it on the verdict lane, suppression is
withheld and a warning line names the remedy (`/project trust build`).
Per-run flags always win, in both directions:
explicit negative flag (`--no-trust-repo`, `--no-traced-build`,
`--no-dynamic`) > explicit positive flag > project marker > default
(off). Whenever a marker affects a run, one banner line prints at
start: `[*] project trust: build, dynamic (per-run flags override)` —
except the corpus-runner build-flags consumer, which is silent on
grant and warns only when suppression is withheld.
`build` deliberately does NOT imply `config` — a traced run that hits
unsafe CodeQL pack config still refuses (see
[docs/codeql.md](codeql.md)).

**Settings.** `set` / `unset` / `get` manage a small, registry-
validated key/value surface — unknown keys are rejected with the valid
list (not an open KV store), and identity fields (name, target,
output_dir, created) are not settable. `description` and `notes` map
to the existing project fields; `threat-model` points at an existing
threat-model JSON (updates `threat_model_path`); `target-kind` is one
of `library|hybrid|application|auto`, loaded at `/agentic` and
`/codeql` run start when no per-run `--target-kind` is passed
(precedence: `RAPTOR_TARGET_KIND` env > per-run flag > this setting >
auto detection; applies only when the run targets the project's
target); `build-command` stores per-
language commands (`build-command.<lang>`; the bare key writes the
`default` slot); `sandbox-floor` is the standing untrusted
containment-floor consent, one of
`mount-ns` (Full), `mountless-ns` (Shared file view), `ns-only` (No file rules)
or `landlock` (File rules only) (`none` is refused —
untrusted work never runs bare by consent; a per-run
`--sandbox-floor` always overrides, see [sandbox](sandbox.md); a lower level
can only be set [outside an agent session](sandbox.md#inside-an-agent-session)). `get <key>` prints the bare value and exits 1 when
unset, for scripting.

---

## Utilities

### /describe

Generate a concise description of a target repository or directory.

```
/describe [--target <path>] [--json]
```

| Flag | Description |
|------|-------------|
| `--target <path>` | Target path to describe |
| `--json` | Output as JSON |

---

### /diagram

Generate Mermaid visual maps from `/understand` and `/validate` JSON outputs.

```
/diagram <out-dir> [--target <name>]
```

| Flag | Description |
|------|-------------|
| `--target <name>` | Filter to a specific target |
| `--stdout` | Print diagrams to stdout instead of writing `diagrams.md` |
| `--force` | Overwrite existing `diagrams.md` |

**Rendered artefacts:**
- `context-map.json` and `attack-surface.json` become flowchart LR diagrams
  (entry points, trust boundaries, sinks)
- `flow-trace-*.json` become per-trace flowchart TD diagrams (call chain hops,
  tainted variables, branches)
- `attack-tree.json` becomes a styled flowchart (confirmed/disproven/exploring
  nodes)
- `attack-paths.json` become per-path flowchart TD diagrams (proximity scores,
  blocker annotations)

Diagrams are auto-generated at the end of `/validate` and `/understand --map`
/ `--trace`.

---

### /annotate

Attach free-form prose to individual functions.  Annotations are stored as
Markdown files mirroring the source tree, with `## function_name` sections.

```
/annotate add <file> <function> [--status <status>] [-m <body>]
/annotate ls [--file <path>] [--status <status>]
/annotate show <file> <function>
/annotate edit <file> <function>
/annotate rm <file> <function>
/annotate stale [--target <repo_root>]
```

**Common flags**

| Flag | Description |
|------|-------------|
| `--base <path>` | Base directory for annotation storage |

**Add flags**

| Flag | Description |
|------|-------------|
| `--status {clean,suspicious,finding,dormant,error,sink,entry_point,trust_boundary}` | Annotation status (`sink`/`entry_point`/`trust_boundary` are role markers consumed by IRIS spec promotion and role binding) |
| `--cwe <CWE-XX>` | Associated CWE identifier |
| `-m` / `--body <text>` | Annotation body text |
| `--body-file <path>` | Read annotation body from file |
| `--lines <N-M>` | Source line range |
| `--target <repo_root>` | Repository root for hash computation |
| `--meta <KEY=VALUE>` | Metadata key-value pair (repeatable) |
| `--checklist <path>` | Inventory `checklist.json` for auto-discovering function bounds when `--lines` is omitted |
| `--source <value>` | Attribution source (`human`, `llm`, or `agent`; defaults to `human` for interactive invocations — any std fd a TTY — and `agent` otherwise) |
| `--overwrite {all,respect-manual}` | Overwrite policy (`respect-manual` skips rather than overwrite `source=human` records) |

**Ls flags**

| Flag | Description |
|------|-------------|
| `--file <path>` | Filter by source file |
| `--status <value>` | Filter by status |
| `--source <value>` | Filter by source attribution |
| `--cwe <CWE-XX>` | Filter by CWE |
| `--rule-id <pattern>` | Filter by rule ID pattern |
| `--grep <text>` | Full-text search in annotation bodies |
| `--since <interval>` | Filter by age (`Nd`, `Nh`, `Nm`, `Ns`, `Nw`) |

**Stale flags**

| Flag | Description |
|------|-------------|
| `--target <repo_root>` | Repository root for re-hashing |

Status values: `clean` (reviewed, no concern), `suspicious` (real bug, not
exploitable), `finding` (exploitable), `dormant` (unreachable / dead code),
`error`.

Annotations are human-only for new writes: no pipeline writes them, and
operators add them via `/annotate add`.  Every add/edit stamps the
invocation context (which std fds were TTYs, plus corroborating context:
session-leader shape, environment markers, and a parent-chain summary —
a pty wrapper makes `isatty` true by design, so the fd stamp alone is
not sufficient); only `source=human` notes with a corroborated
interactive-TTY stamp (or legacy pre-stamp notes) earn human-grade
weight in readers.  Adds made under `script -c` or from inside an agent
session record demoting corroboration; re-run from a plain interactive
shell to earn human grade.  LLM review outcomes are recorded in the
review journal instead.

**Imported archives and human-grade notes.**  `/project import` demotes
every annotation restored from an archive to `provenance=imported`
(hint tier) — archives are unsigned, so a stamp inside one carries no
operator authority.  Archives imported before the import-demotion
hardening were restored byte-for-byte: a note forged with a human-grade
stamp (`source=human` plus an interactive-TTY provenance) in such an
import still reads as human-grade today, and those older imports carry
no marker that would identify them after the fact.  `raptor doctor`
prints an advisory listing projects with human-grade annotations it
cannot attribute to a local or imported origin.  If you have ever
imported archives from sources you don't fully trust, review those
notes (`/annotate ls`, `/annotate show <file> <function>`), then
re-stamp the ones you recognise by re-saving them interactively
(`/annotate edit`) and remove the rest (`/annotate rm`).

---

### /scorecard

Inspect per-model reliability across decision classes.  Answers
natural-language questions about model competence.

```
/scorecard [list]
/scorecard summary
/scorecard recommend <decision_class>
/scorecard chain-closure [--cwe <CWE-XX>]
/scorecard compare <model-a> <model-b>
/scorecard samples <decision_class>
/scorecard mark <decision_class> --model <model> ...
/scorecard tool-evidence <decision_class> --model <model> ...
/scorecard pin <decision_class> --model <model> --as <mode>
/scorecard unpin <decision_class> --model <model>
/scorecard reset [<decision_class>] [--model <model>]
/scorecard adopt [--file <json>]
```

`adopt` re-blesses an unverified sidecar — genuine pre-MAC history or a
quarantined `<sidecar>.<timestamp>.unverified` file — by stamping it with
this install's integrity token. The machinery never re-stamps unverified
content on its own; adoption is the operator asserting trust in the bytes,
so inspect the JSON before running it.

**List flags** (default subcommand)

| Flag | Description |
|------|-------------|
| `--by-savings` | Sort by cost savings |
| `--by-miss-rate` | Sort by miss rate |
| `--by-cost` | Sort by cost |
| `--untrusted` | Show untrusted-only decisions |
| `--learning` | Show learning-phase decisions |
| `--prefix <prefix>` | Filter decision classes by prefix |
| `--event-type <type>` | Filter by event type |
| `--since <interval>` | Filter by recency (`Nd`, `Nh`) |
| `--freshness <days>` | Weight recent behaviour more heavily (half-life in days) |

**Pin flags**

| Flag | Description |
|------|-------------|
| `--model <model>` | Model to pin |
| `--as {short-circuit,fall-through,auto}` | Pin mode |

**Unpin flags**

| Flag | Description |
|------|-------------|
| `--model <model>` | Model to unpin |

**Reset flags**

| Flag | Description |
|------|-------------|
| `--model <model>` | Reset specific model |
| `--older-than-days <n>` | Reset data older than N days |
| `--all` | Reset all data |

---

### /threat-model

Generate, maintain, and export threat models for a target.

```
/threat-model show
/threat-model init
/threat-model export
/threat-model sync
/threat-model lint
/threat-model diff --context-map <path>
/threat-model report [--context-map <path>]
/threat-model add --field <field> --value <text>
/threat-model remove --field <field> --value <text>
/threat-model build
/threat-model refresh
/threat-model use-stale
/threat-model help
```

| Subcommand | Description |
|------------|-------------|
| `show` | Display the current threat model |
| `init` | Initialise a new threat model |
| `export` | Export threat model to a portable format |
| `sync` | Synchronise threat model with current codebase state |
| `lint` | Validate threat model for consistency |
| `diff` | Diff threat model against a context map |
| `report` | Generate a threat model report |
| `add` | Add a value to a threat model field |
| `remove` | Remove a value from a threat model field |
| `build` | Build threat model from scratch |
| `refresh` | Force-refresh the threat model |
| `use-stale` | Accept the existing model without refresh |

See [threat model](threat-model.md) for methodology and field definitions.

---

### /cve-diff

Discover, acquire, and diff the fix commit for a CVE.  See the
[CVE patch discovery guide](cve-diff.md).

```
/cve-diff run <CVE-ID> [--output-dir <dir>]
/cve-diff localize --candidates <json> --edges <json> --advisory-file <txt> --out <json>
/cve-diff health
```

`localize` covers the case `run` cannot: no published fix commit, but
a patch in hand — it ranks the changed functions against the advisory
and clusters them on the call graph into a review queue (most
suspicious first; ordering, not a verdict).

| Flag | Description |
|------|-------------|
| `--output-dir <dir>` | Directory for diff output |
| `--budget-multiplier <n>` | Budget multiplier for search depth |
| `--with-root-cause` | Include root-cause analysis in output |

---

### /cve-env

Build + verify a Docker environment running an application at its
pre-patch (vulnerable) version.  See the
[CVE environment builder guide](cve-env.md).

```
/cve-env build <CVE-ID> [--product P] [--version V]
/cve-env build --describe <TEXT_OR_FILE> [--product P] [--version V]
/cve-env up <CVE-ID|DESC-ID> [--from DIR] [--no-verify] [--allow-egress]
/cve-env ps
/cve-env down <down_token>
/cve-env doctor [--strict]
```

| Flag | Description |
|------|-------------|
| `--product <P>` / `--version <V>` | Hints when the CVE record is ambiguous (with `--describe`: operator assertions that put version checks in the verify plan) |
| `--describe <text\|file>` | Build from an operator description instead of a CVE -- results are labelled `operator_described` under a `DESC-<hash>` id |
| `--prefill auto\|off` / `--prefill-from <dir>` | Seed the agent with a prior `/cve-diff` discovery (repo, fix commit, pre-patch commit); the RAPTOR dispatch defaults to `auto`, `bin/cve-env` to off |
| `--max-turns <N>` / `--max-cost-usd <F>` | Agent budgets (soft cost cap has a bounded productive-progress extension) |
| `--audit-root <dir>` | Where the audit JSONL + outcome sidecar land |
| `--silent` | Suppress the human summary (JSON on stdout is the result) |
| `--auto-cleanup-containers` | Post-build `docker rm -f` of this run's labeled containers |

`up` re-provisions a recorded spec as a running, re-verified test
target (network-isolated by default; `--allow-egress` opts out) and
prints the endpoint plus a `down_token`; `ps` lists live provisions;
`down <token>` removes exactly that provision.

---

### /sage

SAGE persistent memory -- operator CLI for the consensus-validated
knowledge layer.

```
/sage status
/sage recall <query>
/sage list [--domain <name>]
/sage remember <text>
/sage forget <id>
/sage domains
/sage timeline
/sage backlog
/sage task <text>
/sage link <src> <dst>
/sage corroborate <id>
/sage get <id>
```

| Subcommand | What it does |
|------------|--------------|
| `status` | Memory store overview (count, domains, health) |
| `recall <query>` | Semantic recall against stored memories (requires embeddings) |
| `list` | List memories, optionally filtered by `--domain` |
| `remember <text>` | Store a new memory |
| `forget <id>` | Deprecate a memory |
| `domains` | Per-domain breakdown |
| `timeline` | Time-bucketed activity view |
| `backlog` | Open tasks |
| `task <text>` | Create or update a task |
| `link <src> <dst>` | Link two memories |
| `corroborate <id>` | Independently back a memory |
| `get <id>` | Show a single memory in full |

Requires the SAGE Docker sidecar.  Run `libexec/raptor-sage-setup` to
install it.  See the [SAGE guide](sage.md) for setup, the HMAC
row-authentication key, and upgrade paths.

---

### /review

Unified operator CLI for reviewing audit state across all four layers:
mechanical coverage, review journal, context-map structural roles, and
operator annotations.

```
/review <file> [function]           # unified per-function view
/review findings                    # all findings across runs
/review gaps                        # what needs review, and why
/review coverage [file]             # mechanical tool coverage
/review note <file> <fn> -m "..."   # add operator note
/review edit <file> <fn>            # edit note in $EDITOR
/review stale                       # source-drifted operator notes
/review notes                       # list all operator notes
/review history <file> <fn>         # all reviews over time
/review stats                       # entry counts, costs, coverage %
/review compact                     # compact project journal index
/review digest [run-dir]             # ranked end-of-run summary
/review live                         # follow a running audit journal
/review diff [run1 run2]              # compare verdicts across runs
/review edges                        # edge obligations and blind spots
/review tools                        # per-function tool/gate engagement
/review verdict <id> tp|retest        # record an operator verdict
```

| Subcommand | What it does |
|------------|--------------|
| `<file> [function]` | Unified per-function view (verdict, role, notes, tools) |
| `findings` | All findings across runs |
| `gaps` | What needs review, and why |
| `coverage [file]` | Mechanical tool coverage |
| `note <file> <fn> -m "..."` | Add operator note |
| `edit <file> <fn>` | Edit operator note in `$EDITOR` |
| `notes` | List all operator notes |
| `history <file> <fn>` | All reviews over time for a function |
| `stale` | Source-drifted operator notes |
| `stats` | Entry counts, costs, coverage % |
| `compact` | Compact project journal index |
| `tools` | Per-function tool/gate engagement — what could not run and why |

For standing false-positive suppression, run
`raptor review verdict <id> fp --ceremony` at your own terminal. The command
shows the finding and requires typed confirmation. `retest` revokes that
suppression. Use annotations for an operator assertion without a standing
suppression.

Options: `--out DIR` (explicit output directory), `--project DIR`
(explicit project directory), `--raw` (JSON output). `stale` also
accepts `--source annotation|journal|both` and `--target <repo>`.

---

### /ask

Send a free-form prompt to any configured LLM model and print the response.  Developer tool for cross-model diagnosis, debugging model reasoning, and comparing verdicts across providers.

```
/ask --model gemini-2.5-pro "Why did you classify this function as suspicious?"
/ask --model claude-opus-4-7 --file context.txt "Summarise this"
/ask --model gemini-2.5-pro --system "You are a code auditor" < prompt.txt
/ask --show-primary
```

| Flag | Default | Description |
|------|---------|-------------|
| `--model NAME` | configured default model | Model to query (e.g. `gemini-2.5-pro`, `claude-opus-4-7`) |
| `--system TEXT` | *(none)* | System prompt |
| `--file PATH` | *(none)* | Prepend file contents as context (repeatable) |
| `--max-tokens N` | `4096` | Maximum output tokens |
| `--temperature F` | model default | Sampling temperature |
| `--json-schema PATH` | *(none)* | Path to a JSON schema file for structured output |
| `--system-file PATH` | *(none)* | Load system prompt from a file |
| `--raw` | off | With `--json-schema`: print the structured output as compact JSON; without it, no effect (free-form text prints as-is) |
| `--debug` | off | Show model metadata, cost, and provider logging |
| `--show-primary` | off | Print the default primary model (`provider/model`) a run without `--model` resolves, then exit without sending a prompt |

By default only the model's response text is printed — no logging, no scorecard line, no metadata.  Pass `--debug` to see the full diagnostic output.

`--show-primary` exercises the same default-primary resolution path a
pipeline run uses (an explicit `--model` probe resolves through the
override path instead, so it can succeed while a run routes elsewhere).
Use it to verify the transport before launching a run.  It ignores
prompt-shaping flags, rejects `--model`, and keeps configuration
warnings (empty or unparseable `models.json`, unknown `role` values)
visible on stderr while stdout stays a single machine-parseable line.
Resolution behaves exactly like a run's — a keyed Anthropic entry has
its model alias resolved against the live model inventory — but no
prompt is ever sent.

When no positional prompt is given and stdin is a pipe, stdin is the prompt.
Multiple `--file` flags concatenate in order, followed by the prompt text.

Natural-language routing: when the user says "ask gemini...", "ask claude...", "ask gpt..." or similar, Claude routes through this tool automatically.

**Implementation:** `libexec/raptor-llm-ask`

---

### /tune

Inspect resolved resource limits and hardware information, or select a profile:

```text
/tune
/tune max
/tune balanced
/tune default
```

Profiles rewrite `tuning.json`. `max` selects the `solo` LLM account posture;
`balanced` and `default` select `shared`. Review [configuration](configuration.md)
before changing limits on a shared machine.

---

### /version

Print the running RAPTOR framework version.

```
/version
```

No flags.  Version is derived at render time via `git describe`.

---

## Python CLI (raptor.py)

The `raptor.py` entry point supports 12 modes directly: `scan`, `sca`,
`binary`, `fuzz`, `web`, `agentic`, `codeql`, `analyze`, `doctor`, `describe`,
`frida`, and `openant`.  Most slash commands dispatch to either `raptor.py`
or a `libexec/` script.

See [Python CLI](python-cli.md) for the full `raptor.py` reference including
all mode-specific arguments and environment variables.
