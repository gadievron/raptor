"""Claude Code subprocess dispatch internals.

Handles invoking `claude -p` sub-agents, building prompts and schemas
for CC analysis, and writing debug files.

Used by orchestrator.py via invoke_cc_simple as a dispatch_fn callable.
Transport concerns (command building, envelope parsing) are delegated to
``core.llm.cc_adapter``.
"""

import copy
import logging
import re
import subprocess
from pathlib import Path
from typing import Any

from core.llm.cc_adapter import (
    CCDispatchConfig,
    build_cc_command,
    cc_subprocess_env,
    parse_cc_freeform,
    parse_cc_structured,
    system_prompt_file_for,
)
from core.llm.cost import sanitize_cost, sanitize_iterations
from core.security.log_sanitisation import (
    escape_nonprintable,
    sanitise_for_terminal,
)
from core.security.redaction import redact_secrets
from packages.llm_analysis.dispatch import DispatchResult
from packages.llm_analysis.prompts.schemas import FINDING_RESULT_SCHEMA

logger = logging.getLogger(__name__)

CC_TIMEOUT = 300  # 5 minutes per finding
CC_BUDGET_PER_FINDING = "1.00"  # string — passed as CLI arg to --max-budget-usd


def invoke_cc_simple(prompt, schema, repo_path, claude_bin, out_dir,
                     timeout=CC_TIMEOUT, system_prompt=None):
    """CC invocation with pre-built prompt. Returns DispatchResult.

    Used as a dispatch_fn callable by dispatch_task().

    ``out_dir`` is a parent-side location only (failure debug
    artifacts via ``write_debug``); it is never bound into the child's
    sandbox — the child gets an anonymous scratch workspace as its
    write grant so run/project markers in the run dir's path cannot
    leak to a prompt-injected child via mountinfo or ``$HOME`` paths.

    ``system_prompt`` routes through CCDispatchConfig.system_prompt
    (the ``--system-prompt-file`` channel) — never fold it into ``prompt``:
    concatenation sends operator instructions on the same channel as
    finding-derived user content, dropping the role separation CC's
    prompt-injection defences key off (see CCDispatchConfig).
    """
    # Per-invocation debug-file discriminator. The dispatch_fn calling
    # convention carries no finding id down to this layer, and a
    # constant name means parallel CC failures truncate-write the SAME
    # debug file (last-writer-wins) while every failed finding's
    # ``cc_debug_file`` points at it — an operator debugging finding A
    # then reads finding B's output. A short random token keeps each
    # failure's artifact (and the pointer stored on its result) unique.
    import uuid
    _debug_tag = uuid.uuid4().hex[:8]
    # Administrative transport kill switch — this lane is a billed
    # `claude -p` spawn per finding that does not pass
    # run_cc_streaming, so it honours the switch itself. Same graceful
    # error shape as the other per-finding failures: the dispatch loop
    # continues, nothing spawns, nothing spends.
    from core.llm.cc_adapter import cc_transport_disabled
    if cc_transport_disabled():
        return DispatchResult(result={
            "error": "claude CLI transport disabled "
                     "(RAPTOR_CC_TRANSPORT_DISABLED is set): "
                     "refusing live dispatch",
        })

    # Use the caller's schema. Pre-fix this was
    # `build_schema() if schema else None`, which IGNORED the
    # caller's argument and substituted FINDING_RESULT_SCHEMA
    # for every CC invocation. AnalysisTask happens to use a
    # subset of FINDING_RESULT_SCHEMA so analysis broadly worked,
    # but ConsensusTask, ExploitTask, PatchTask, JudgeTask,
    # GroupAnalysisTask, AggregationTask all pass DIFFERENT
    # schemas with different required-field sets. CC would be
    # asked (via `--json-schema`) to satisfy FINDING_RESULT_SCHEMA
    # while the caller's schema demanded different shapes. Then
    # `validate_structured_response(parsed, effective_schema)`
    # below would validate the response against the wrong schema
    # too — so the quality-score check passed for whatever shape
    # FINDING_RESULT_SCHEMA happened to require, irrespective of
    # what the caller actually wanted.
    effective_schema = schema  # None means freeform — preserved.
    if effective_schema is not None:
        # The task schemas are descriptive dicts ({"field": "type —
        # description"}). Native provider lanes convert them to real
        # JSON Schema before use; the `claude -p --json-schema` flag
        # needs the same conversion or the CLI receives a document a
        # JSON-Schema validator treats as annotation-only (type/enum/
        # required all unenforced) or rejects outright. Reuse the one
        # canonical converter so both lanes constrain identically; it
        # passes already-normalised schemas through unchanged.
        from core.llm.providers import _normalize_schema
        effective_schema = _normalize_schema(effective_schema)
    config = CCDispatchConfig(
        claude_bin=claude_bin,
        # Read-only tool allowlist — least privilege for a per-finding
        # reviewer, and belt-and-braces for the coverage chokepoint:
        # the run dir (autonomous/) is a trusted review-record home
        # (core/coverage/record.py, _REVIEW_RECORD_SUBDIRS) and is no
        # longer bound into this sandbox at all (the child's write
        # grant is an anonymous scratch workspace below), so a child
        # cannot mint coverage records there by either channel. Pinned
        # by core/coverage/tests/test_record_subdir_policy.py.
        tools="Read,Grep,Glob",
        add_dirs=(str(repo_path),),
        budget_usd=CC_BUDGET_PER_FINDING,
        timeout_s=timeout,
        json_schema=effective_schema,
        system_prompt=system_prompt,
    )

    try:
        from core.llm.cc_proxy_hosts import (
            proxy_hosts_for_cc_dispatch,
            readable_paths_for_cc_dispatch,
        )
        from core.sandbox import run_untrusted_networked
        # Sandboxed Claude Code dispatch with restrict_reads=True so the
        # sub-agent can't read host secrets ($HOME, /proc/<host_pid>/) on
        # Landlock-only hosts (Ubuntu 24.04+ default with
        # ``apparmor_restrict_unprivileged_userns=1`` blocks mount-ns).
        # See core/security/THREAT_MODEL.md (I2-(a)) for the threat model.
        # readable_paths and proxy_hosts both flow through
        # cc_proxy_hosts which prefers a calibrated SandboxProfile
        # for the resolved Claude Code binary + provider env when
        # available, falling back to the documented install layout
        # / hardcoded provider-aware list otherwise. Operator can
        # also override proxy_hosts via
        # ~/.config/raptor/cc-dispatch-proxy-hosts.json. Non-essential
        # traffic (mcp-proxy, datadog, growthbook) is denied by the
        # proxy — Claude Code degrades gracefully. Deliberately NOT
        # setting CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC /
        # ENABLE_CLAUDEAI_MCP_SERVERS env vars: undocumented Claude
        # Code internals; the egress proxy allowlist is OUR policy.
        # env: safe baseline + CLAUDE_CODE_*/ANTHROPIC_*/AWS_* overlay —
        # a Bedrock/Vertex-backed CLI child needs its backend env to
        # authenticate (bare get_safe_env leaves it credential-less and
        # it hangs to timeout). The sandbox's proxy_env_overrides still
        # win for HTTPS_PROXY, so egress stays on the chokepoint.
        #
        # System prompt via 0600 tempfile + --system-prompt-file — never
        # in the child's world-readable /proc/<pid>/cmdline (see
        # build_cc_command's hygiene contract). Spawn AND wait stay
        # inside the CM; the file path joins readable_paths because the
        # child runs restrict_reads=True and TMPDIR is outside the
        # sandbox's read allowlist (the mount-ns backend bind-mounts
        # file entries at their original paths, Landlock adds a
        # per-file read rule).
        # Anonymous workspace: the child's OS-level write grant is a
        # fresh throwaway scratch dir, never the run's out_dir. The
        # run dir name carries run/project markers and the mountinfo
        # root field re-leaks any bind source path to the child, so
        # binding out_dir let a prompt-injected child attribute the
        # analysis run. The workspace itself is minted outside the
        # branded raptor-<euid> temp family under a neutral `.ws-`
        # name, so the same channel cannot even fingerprint the
        # framework. Nothing is staged into or harvested from the
        # workspace — the prompt rides stdin and the result rides
        # stdout; out_dir stays a parent-side location (write_debug,
        # and events_output= below: the egress audit stream must
        # outlive the workspace, and the sandbox persists it
        # parent-side so the run dir path never reaches the child).
        from core.run.workdir import anonymous_workspace
        with system_prompt_file_for(config) as _sys_prompt_path, \
                anonymous_workspace() as _workspace:
            cmd = build_cc_command(
                config, system_prompt_file=_sys_prompt_path,
            )
            readable_paths = readable_paths_for_cc_dispatch(claude_bin)
            if _sys_prompt_path is not None:
                readable_paths = [*readable_paths, str(_sys_prompt_path)]
            proc = run_untrusted_networked(
                cmd, input=prompt, capture_output=True, text=True,
                timeout=timeout, target=str(repo_path),
                output=str(_workspace),
                # mint_aws_credentials: sandboxed child — Landlock denies
                # ~/.aws, egress denies IMDS; on IAM-role Bedrock hosts its
                # own AWS chain is dead. The parent attaches frozen session
                # credentials at its trust boundary.
                env=cc_subprocess_env(mint_aws_credentials=True),
                readable_paths=readable_paths,
                proxy_hosts=proxy_hosts_for_cc_dispatch(claude_bin),
                # Durable home for proxy-events.jsonl + its count
                # sidecar — with output= pointing at the throwaway
                # workspace, the default destination would be
                # destroyed with it.
                events_output=str(out_dir),
                # Same decoupling for --audit evidence (audit JSONL,
                # degraded marker, floor-refusal records): their
                # default home is `audit_run_dir or output`, and
                # triage reads them from the same durable dir as the
                # proxy events.
                audit_run_dir=str(out_dir),
                caller_label="claude-sub-agent",
            )
    except subprocess.TimeoutExpired:
        return DispatchResult(result={"error": f"timeout after {timeout}s"})
    except (FileNotFoundError, PermissionError) as e:
        # Pre-fix only TimeoutExpired was caught. If `claude_bin`
        # was deleted/moved between the shutil.which() check at
        # caller-time and the subprocess invocation, FileNotFoundError
        # bubbled up as an uncaught exception and aborted the entire
        # dispatch loop (every remaining finding errored out as
        # "consecutive failures"). Same for permission flips on the
        # sandbox binary or out_dir. Convert to a graceful error
        # result so the loop continues.
        return DispatchResult(result={"error": f"sandbox-launch failure: {e!r}"})
    except OSError as e:
        # Catch-all for low-level OS failures (resource exhaustion,
        # ENOENT on a sandbox-internal path) — these are recoverable
        # at the per-finding level even when persistent.
        return DispatchResult(result={"error": f"OS error invoking sandbox: {e!r}"})

    if proc.returncode != 0:
        # Redact + defang stderr before embedding into the error
        # message — the CC child's env carries minted AWS session
        # credentials and SDK verbose output can echo bearer headers;
        # stderr can also carry ANSI / BIDI / control bytes that forge
        # log entries on operator TTYs. Same pattern as
        # parse_cc_structured in core.llm.cc_adapter. Redact BEFORE
        # truncating so a secret split at the cap can't survive as a
        # partial credential.
        stderr_excerpt = sanitise_for_terminal(
            redact_secrets(proc.stderr or ""), max_len=500,
        )
        result = {"error": f"exit code {proc.returncode}: {stderr_excerpt}"}
        write_debug(out_dir, f"dispatch_{_debug_tag}", proc.stdout,
                    proc.stderr, result)
        # Read only outer-envelope usage, never fields from failed analysis.
        try:
            metadata = parse_cc_freeform(proc.stdout, proc.stderr)
        except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
            metadata = {}
        try:
            cost = sanitize_cost(metadata.get("cost_usd", 0))
        except OverflowError:
            cost = 0.0
        model = metadata.get("analysed_by", "")
        return DispatchResult(
            result=result, cost=cost,
            tokens=sanitize_iterations(metadata.get("_tokens", 0)),
            model=model if isinstance(model, str) else "",
        )

    # Parse with debug-on-failure. Pre-fix `parse_cc_structured` /
    # `parse_cc_freeform` exceptions (malformed JSON, missing
    # required envelope field, json.JSONDecodeError on `"...]"`
    # truncated mid-array) propagated up, crashing the dispatch
    # of THIS finding with no artifact saved — operators couldn't
    # see what the subprocess actually wrote, only the Python
    # traceback. write_debug here gives them the raw
    # stdout/stderr to diagnose.
    try:
        if schema:
            parsed = parse_cc_structured(proc.stdout, proc.stderr, "unknown")
        else:
            parsed = parse_cc_freeform(proc.stdout, proc.stderr)
    except (ValueError, KeyError, TypeError) as e:
        result = {"error": f"parse failure: {e!r}"}
        write_debug(out_dir, f"dispatch_parse_{_debug_tag}", proc.stdout,
                    proc.stderr, result)
        return DispatchResult(result=result)

    # Analysis fields cannot supply transport usage or model attribution.
    for key in ("cost_usd", "_tokens", "analysed_by", "duration_seconds"):
        parsed.pop(key, None)
    try:
        metadata = parse_cc_freeform(proc.stdout, proc.stderr)
    except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
        metadata = {}
    if "error" in metadata:
        parsed = {"error": metadata["error"]}
    try:
        cost = sanitize_cost(metadata.get("cost_usd", 0))
    except OverflowError:
        # Unrepresentable integer metadata follows the malformed-cost policy.
        cost = 0.0
    tokens = sanitize_iterations(metadata.get("_tokens", 0))
    model = metadata.get("analysed_by", "claude-code")
    duration = metadata.get("duration_seconds", 0)

    quality = 1.0
    if schema and isinstance(parsed, dict) and "error" not in parsed:
        from core.llm.response_validation import (
            unknown_response_fields,
            validate_structured_response,
        )
        # Strict schema floor — same security property as
        # LLMClient.generate_structured: fields outside the requested
        # schema never reach downstream consumers. The CC subprocess
        # transport bypasses the client, so the check must run here
        # too — but unlike the client's structured path there is NO
        # retry/fallback loop at this level, so treating a benign
        # extra key as a whole-response failure silently dropped an
        # otherwise-valid analysis. Strip the unknown fields, keep
        # the valid subset, and record the event for diagnosis.
        # ``finding_id`` is transport-injected (parse_cc_structured
        # setdefaults it into every envelope), not model-smuggled —
        # exempt it for schemas that don't declare it.
        unknown = [
            k for k in unknown_response_fields(parsed, effective_schema)
            if k != "finding_id"
        ]
        if unknown:
            logger.warning(
                "CC response carried fields outside the requested "
                "schema (%s) — stripped; keeping the valid subset",
                unknown,
            )
            write_debug(
                out_dir, f"dispatch_schema_{_debug_tag}", proc.stdout,
                proc.stderr,
                {"warning": f"unknown fields stripped: {unknown}"},
            )
            for k in unknown:
                parsed.pop(k, None)
        validated = validate_structured_response(parsed, effective_schema)
        parsed = validated.data
        quality = validated.quality
        if validated.quality < 0.5:
            logger.warning("Low-quality CC response (q=%.2f), incomplete: %s",
                           validated.quality, validated.incomplete)

    return DispatchResult(result=parsed, cost=cost, tokens=tokens, model=model,
                          duration=duration, quality=quality)


_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._-]")
_SAFE_ID_MAX = 80


def _safe_id(finding_id: str) -> str:
    r"""Sanitise a finding_id for filesystem use.

    Pre-fix `Path(finding_id).name.replace("..", "_")` was the
    only sanitisation. Three failure modes:

    * NUL bytes: `Path("foo\x00bar").name` returned the
      original value on Linux, then `write_text` raised
      ValueError mid-write.
    * Long IDs: SARIF rule IDs can be 200+ chars (vendor-rule
      pack URIs); concatenated into `cc_<id>.txt` they
      exceeded ext4's 255-byte filename limit and
      `mkdir`/`write_text` failed with ENAMETOOLONG.
    * Path traversal via embedded slash: pre-fix the `.name`
      attribute of `"sub/dir/leaf"` is `"leaf"` — losing the
      sub/dir context but also opening the door to weird
      Windows-path interactions if `finding_id` contained
      backslashes (`Path("a\\b").name` is OS-dependent).

    Allowlist `[A-Za-z0-9._-]` (sub everything else with `_`)
    and cap at 80 chars (well under any FS limit, leaves room
    for the `cc_` prefix and `.txt` suffix). Empty / whitespace
    -> "unknown".
    """
    if not finding_id or not finding_id.strip():
        return "unknown"
    sanitised = _SAFE_ID_RE.sub("_", finding_id.strip())
    # Defence-in-depth: collapse multiple consecutive `..` runs
    # to one `_` so even after sanitisation no traversal token
    # remains (allowlist already excludes `/` so this is mostly
    # cosmetic, but keeps the filename predictable).
    sanitised = sanitised.replace("..", "_")
    if len(sanitised) > _SAFE_ID_MAX:
        # Pre-fix the truncation was a bare `sanitised[:_SAFE_ID_MAX]`,
        # which lost any disambiguation in the truncated tail.
        # Two finding_ids differing only in chars beyond position
        # 80 (vendor-rule URIs in SARIF often share a common
        # prefix and disambiguate by trailing rule/ID/SHA) then
        # sanitise to the SAME truncated string — second
        # finding's debug file CLOBBERS the first's, losing
        # debug evidence for the earlier finding. Operators
        # debugging "why didn't this CC dispatch produce
        # output?" looked at the file for finding A and saw
        # finding B's output instead.
        #
        # Append a short hash suffix derived from the FULL
        # finding_id so collisions are statistically unlikely
        # (8 hex chars from sha256 = 1 in ~4 billion). Trim the
        # prefix to leave room for the `_<hash>` suffix:
        #
        #   prefix(_SAFE_ID_MAX - 9) + "_" + 8-hex
        import hashlib as __hashlib
        _suffix = "_" + __hashlib.sha256(
            finding_id.encode("utf-8", errors="replace"),
        ).hexdigest()[:8]
        sanitised = sanitised[:_SAFE_ID_MAX - len(_suffix)] + _suffix
    return sanitised or "unknown"


def write_debug(
    out_dir: Path | str,
    finding_id: str,
    stdout: str,
    stderr: str,
    result: dict[str, Any],
) -> None:
    """Write CC output to a debug file on failure (secrets redacted).

    The dump persists to disk in the run's output directory, which
    operators share when reporting issues — the child's stderr can
    carry the minted AWS session credentials from its env (SDK
    verbose/error output echoes auth material), so both streams are
    redacted and control bytes defanged (newlines preserved for
    readability) before writing.
    """
    try:
        # Coerce: invoke_cc_simple's callers pass str out_dirs; a bare
        # `str / str` TypeError here would turn a debug-artifact write
        # into a dispatch crash.
        debug_dir = Path(out_dir) / "debug"
        debug_dir.mkdir(parents=True, exist_ok=True)
        safe_id = _safe_id(finding_id)
        debug_file = debug_dir / f"cc_{safe_id}.txt"
        safe_stdout = escape_nonprintable(
            redact_secrets(stdout or "(empty)"), preserve_newlines=True,
        )
        safe_stderr = escape_nonprintable(
            redact_secrets(stderr or "(empty)"), preserve_newlines=True,
        )
        debug_file.write_text(
            f"STDOUT:\n{safe_stdout}\n\nSTDERR:\n{safe_stderr}",
            encoding="utf-8",
        )
        result["cc_debug_file"] = f"debug/cc_{safe_id}.txt"
    except OSError:
        pass


def build_schema(no_exploits: bool = False, no_patches: bool = False) -> dict[str, Any]:
    """Build JSON Schema for CC output, excluding fields the user didn't ask for."""
    schema = copy.deepcopy(FINDING_RESULT_SCHEMA)
    if no_exploits:
        schema["properties"].pop("exploit_code", None)  # type: ignore[attr-defined]
    if no_patches:
        schema["properties"].pop("patch_code", None)  # type: ignore[attr-defined]
    return schema
