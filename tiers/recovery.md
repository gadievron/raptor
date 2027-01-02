# Failure Recovery Guidance
# Auto-loads: When Python encounters errors (keywords: "error", "failed", "timeout")
# Token cost: ~200 tokens
# Purpose: Help user recover when Python execution fails

## WSL containment refusal

If untrusted execution refuses on WSL because the requested floor requires
Landlock, load `core/sandbox/instructions/wsl-recovery.md` before responding.
That file owns the run-boundary consent offer and non-interactive fallback.

## Common Failures and Solutions

### Semgrep Issues

**Timeout:**
- Reduce policy groups: `--policy-groups secrets`
- Scan subdirectories separately
- Exclude large files if needed

**No findings (but expected):**
- Check: Git tracking (Semgrep scans git-tracked files only)
- Check: Policy groups selected (try `--policy-groups all`)
- Check: Target language supported

**Parse errors:**
- Check: SARIF files in `out/` directory
- Validate: SARIF format with `python3 -m json.tool <file>`

---

### CodeQL Issues

**Database creation fails:**
- Check: Language support (`codeql resolve languages`)
- Provide: Build command `--build-command "make build"`
- Alternative: Use Semgrep-only (`--no-codeql`)

**Timeout:**
- Note: `--extended` runs MORE rules and is slower — dropping it (the default suite) is the timeout-friendly direction
- Alternative: Skip CodeQL, use Semgrep only

**Not installed:**
- Note: CodeQL is optional
- Alternative: Semgrep-only mode works fine

---

### LLM Issues

**Rate limit:**
- Python handles: retries with backoff and reduced concurrency
- Provider failover: configure a `role: fallback` model in
  `models.json` (see docs/llm.md) — there is no built-in
  provider chain without one
- If all fail: Analyze SARIF files manually

**Placeholder exploits (TODO comments):**
- Preferred: `/exploit <target>` — dispatches
  `python3 raptor.py agentic --repo <target> --no-patches`
  with sandbox + budget tracking; working PoCs land in the
  run's `autonomous/exploits/` directory. Add `--sarif <file>`
  to reuse findings from a previous `/scan` instead of
  re-scanning.
- Manual fallback: load `tiers/personas/exploit_developer.md`
  explicitly only if `/exploit` is unavailable / disabled.
  Command: "Load tiers/personas/exploit_developer.md and fix
  finding #X".

**Template patches (recommendations not code):**
- Preferred: `/patch <target>` — dispatches
  `python3 raptor.py agentic --repo <target> --no-exploits`;
  patches land in the run's `autonomous/patches/` directory.
  For exploit PoC patches, run `/exploit` first to confirm the
  finding is exploitable.
- Manual fallback: load `tiers/personas/patch_engineer.md`
  (or `tiers/personas/exploit_developer.md` for exploit PoC
  patches) only if `/patch` is unavailable.
  Command: "Load tiers/personas/patch_engineer.md and create
  working patch".

**Model not found (Ollama):**
- Check: `ollama list` for available models
- Install: `ollama pull <model>`
- Alternative: Use a configured cloud model (see docs/llm.md)

---

### AFL++ Issues

**Not found:**
- Install: `brew install afl++` (macOS) or `apt install afl++` (Linux)
- Alternative: Skip fuzzing, use static analysis

**macOS shared-memory restrictions:**
- RAPTOR probes `afl-fuzz --help` for shmget errors before fuzzing; on failure the run stops with `RuntimeError: AFL shared memory not configured on macOS` (no automatic fallback)
- Remediate: run `afl-system-config` as root/sudo, then reboot
- Alternative: use pre-compiled binaries without AFL instrumentation, or a Linux VM / Docker for full AFL++ support

**No crashes after 1+ hour:**
- Improve: Corpus quality (format-specific seeds)
- Increase: Duration `--duration 7200` (2 hours)
- Alternative: Static analysis on input parsers

**Crash not reproducible:**
- Check: ASLR disabled (`sysctl -a | grep randomize`)
- Run: Multiple times (10+ attempts)
- Try: Exact environment (same OS, libraries)

**GDB analysis fails:**
- Use: ASan build (`clang -fsanitize=address`)
- Alternative: Manual crash analysis with crash analyst persona

---

### Interrupted runs (resume)

An externally-killed run leaves coherent artifacts — do not restart
from zero when a resume surface exists:

**/understand (multi-model `--hunt`/`--trace`):**
- Each model's finished result is checkpointed as produced
  (`understand-checkpoints/` in the run dir); the run's options are
  pinned in `understand-run-config.json`
- Re-enter: `libexec/raptor-understand --resume <run-dir>` —
  checkpointed models carry over at no new cost, only the remainder
  dispatches; cost accounting stays continuous across segments
- Drift refusal ("target tree drifted since this run's checkpoints"):
  re-run fresh, or pass `--allow-drift` to carry the older-tree
  results loudly
- Status `completed` but no `*-result.json`: a step that did not own
  the run stamped it — pass `--reopen`

**/audit:**
- Re-enter: `libexec/raptor-audit resume <run-dir>` (journal verdicts
  re-import at $0; see docs/audit.md for the gates)

A SIGTERM/Ctrl-C exit marks the run `interrupted`; a hard kill
(SIGKILL/OOM) leaves it `running` with a dead worker — both resume.
A run still in flight (live worker) refuses to resume.

---

### Sandbox containment-floor refusal (`SandboxFloorError`)

A run that stops with "sandbox containment floor violated" or "the
fresh-procfs contract cannot be met" refused to execute
attacker-derived/untrusted code below the required containment tier.
The refusal text names the required floor, the achievable tier, and
the exact remedies. This is a run-boundary decision point (nothing
executed).

In an interactive session, offer the remedies as a structured choice
(see CLAUDE.md § INTERACTIVE PROMPTS; gate with
`libexec/raptor-may-ask` first — only if it prints `interactive` AND
the AskUserQuestion tool is available). Quote the actual refusal text
for the host condition and the exact tier labels from the error;
never invent values:

1. **Fix the environment (Recommended)** — apply the named host
   remedy from the refusal (e.g. install the uidmap package, relax
   the AppArmor userns sysctl, upgrade to a Landlock kernel) and
   re-run at full containment.
2. **Lower the floor for this run** — the user re-runs with the exact
   flag the refusal names (e.g. `--sandbox-floor landlock`). State
   exactly what is being accepted (the refusal says: e.g. host process
   table visible to attacker-derived code; /proc read grant withdrawn).
3. **Persist for this project** — `/project set sandbox-floor
   <tier>`; the same grant, standing for every subsequent run on the
   project (per-run `--sandbox-floor` still overrides).

Options 2 and 3 choose less protection, so only the user can carry them
out. RAPTOR refuses them inside an agent session. Show the complete
command and ask the user to run it in their own terminal, outside the
session. Claude Code's `!` prefix does not help: such a command still
runs inside the session.

**Non-interactive fallback: refuse** — report the refusal text
(which already names all the remedies) and stop. Never select a
floor on the operator's behalf, and never re-run with a lowered
floor. Note: `--sandbox-floor none`
is not a consentable untrusted floor — if the operator truly wants
no sandbox, that is the authoritative `--sandbox none` /
`--no-sandbox` surface.

---

### Diagnosing a stuck, slow, or opaque run

`libexec/raptor-run-status <run-dir>` (or `--project [name]` for every
run of a project) is the read-only live view of a run's state:
status, heartbeat age (mtime freshness — a stale heartbeat on a
`running` run means it stopped making progress), booked spend vs the
run's cap, LLM call / failed-attempt / timeout counts, breaker trips,
and the newest call class as a phase hint. It never modifies run
state — safe to point at an in-flight run.

Use it BEFORE restarting or killing anything:
- Heartbeat fresh + spend advancing → the run is working; leave it.
- Heartbeat stale + breaker trips or climbing failed attempts → check
  provider health (docs/llm.md), then the run's `llm-telemetry.jsonl`.
- Terminal `failed` status → the error line quotes the recorded
  failure; `raptor-review digest <run-dir>` summarises what the run
  produced anyway.

---

## Always Offer Alternatives

When Python fails, always present user with:
1. Suggested fix (adjust parameters, install tool)
2. Alternative approach (different tool, different mode)
3. Manual fallback (use persona for manual analysis)
4. Skip option (continue without this component)

**Never leave user stuck - always provide 3-4 options.**
