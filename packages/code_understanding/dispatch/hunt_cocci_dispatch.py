"""Coccinelle (spatch) dispatch for /understand --hunt — C/C++ targets.

Implements the same ``HuntDispatchFn`` shape as
``hunt_dispatch.default_hunt_dispatch`` so the substrate (multi-model
orchestrator + ``VariantAdapter``) treats it as a drop-in alternative
backend. The difference is what does the work:

  default_hunt_dispatch  → LLM with sandboxed Read/Grep/Glob tools
                          (works on any language, but text-grep
                          precision on C is poor; one variant search
                          is N LLM tool-call rounds)
  cocci_hunt_dispatch    → 1 LLM call to translate the natural-language
                          pattern into a Coccinelle semantic patch
                          (.cocci rule), then ``spatch`` does the
                          AST-level matching deterministically

Cocci is C/C++-only. For other-language targets the dispatch returns
an error variant the substrate filters cleanly into ``failed_models``,
matching how other-shape failures (provider-construction error, bad
repo path) surface today.

Cost / latency profile:
  * 1 LLM round-trip per call, output capped to a small .cocci file
    (~200 tokens). Compares to the LLM-grep dispatch's typical 10-30
    Read/Grep tool rounds plus a final analysis turn.
  * spatch wall-clock dominates: 5-30s on a typical kernel-sized
    subdirectory, deterministic regardless of model temperature.
  * Result quality: AST-level matches, no false hits from text-pattern
    coincidence. Trade-off: pattern must be expressible in SmPL —
    structural patterns work cleanly, semantic ones (data-flow
    properties) need to defer to other tools (CodeQL / IRIS) or fall
    back to the LLM dispatch.

This dispatch is opt-in via ``--hunt-tool=cocci`` on the /understand
CLI. ``--hunt-tool=auto`` (the default once wired) picks cocci when:
  (a) ``spatch`` is on PATH (``packages.coccinelle.runner.is_available``)
  (b) repo contains C/C++ source files (heuristic: any .c/.h/.cpp/.hpp)
otherwise falls through to the default LLM dispatch.
"""

from __future__ import annotations

import contextlib
import logging
import os
import subprocess
from pathlib import Path
from typing import Any
from collections.abc import Callable

from core.llm.config import ModelConfig
from core.run.scratch import scratch_dir
from core.source.streams import preserving_stream_error
from core.llm.providers import create_provider
from packages.coccinelle.models import SpatchResult
from packages.coccinelle.runner import is_available as spatch_is_available
from packages.coccinelle.runner import run_rule as spatch_run_rule

logger = logging.getLogger(__name__)


# Per-call wall-clock + spatch-execution caps. spatch's own --timeout
# applies per-rule on the spatch side; these are the dispatch-level
# safety nets.
DEFAULT_RULE_TIMEOUT_S = 120
# Rule-translation LLM call has tiny output (the rule text); this is
# a rough cap for the model-side budget. Caller can override.
DEFAULT_RULE_GEN_MAX_COST_USD = 0.05


# Heuristic: does this repo look like C/C++? Used by `--hunt-tool=auto`
# to decide whether to route through cocci. Exposed as a function so
# the caller can short-circuit the dispatch entirely (saves the
# spatch_is_available probe + LLM rule-gen call) for non-C targets.
_C_FILE_EXTS: tuple[str, ...] = (".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh")


def repo_looks_c_cpp(repo_path: str, max_files_to_check: int = 200) -> bool:
    """Heuristic check that the repo has C/C++ source. Bounded scan
    so giant repos don't pay a full walk to discover the obvious.

    Noise dirs (.git and other hidden dirs, node_modules, build
    output) are pruned and never consume the file budget — a real C
    repo whose walk order surfaces thousands of .git objects or
    vendored JS first must not exhaust the cap before reaching its
    first ``.c`` file and get refused as "no C/C++ source".
    """
    p = Path(repo_path)
    if not p.is_dir():
        return False
    skip_dirs = {
        "node_modules", "__pycache__", "venv", "env",
        "build", "dist", "target",
    }
    seen = 0
    for dirpath, dirnames, filenames in os.walk(p, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in skip_dirs and not d.startswith(".")
        )
        for fn in sorted(filenames):
            if Path(fn).suffix.lower() in _C_FILE_EXTS:
                return True
            seen += 1
            if seen >= max_files_to_check:
                return False
    return False


# ---------------------------------------------------------------------
# Pattern → Coccinelle rule
# ---------------------------------------------------------------------


_RULE_GEN_SYSTEM = """\
You are a Coccinelle (spatch) rule writer. Your sole job is to translate
a natural-language description of a vulnerability/code pattern into a
Coccinelle semantic patch (.cocci rule) that finds instances of that
pattern in C source code.

Output format: ONLY the rule text, between ```cocci and ``` fences.
No prose, no preamble.

Rule shape — follow this template exactly:

    @r@
    <metavariable declarations, e.g. "expression e1, e2;">
    position p;
    @@
    <pattern with @p attached to the syntax-element you want to flag>

Hard requirements:
  * Exactly ONE named rule block named ``@r@``.
  * The rule MUST declare a ``position p;`` metavariable and attach
    ``@p`` to the construct you want flagged
    (e.g. ``strcpy@p(e1, e2)`` or ``foo@p(...)``).
  * NO ``script:python`` or ``script:ocaml`` blocks. The dispatcher
    auto-injects a Python reporting harness that reads ``r.p`` and
    emits the structured output the parser expects. Adding your own
    script block prevents the harness from being injected and the
    matches won't be parsed.
  * NO transformations (no ``+`` / ``-`` lines that would rewrite
    code). Matching only.
  * Prefer false negatives over false positives. If the pattern is
    ambiguous, encode the strictest reading.
  * Use ``<+...+>`` only when the body is intended to be flexible.

If the pattern needs information that is not structurally available
in C (e.g. taint flow, runtime values, "is this attacker-controlled"),
output exactly:

    UNTRANSLATABLE: <one-sentence reason>

The dispatcher surfaces that and the operator can fall back to the
LLM-grep hunt or use a dataflow tool (CodeQL / IRIS).

Example (for "find all strcpy calls"):

    @r@
    expression e1, e2;
    position p;
    @@
    strcpy@p(e1, e2)
"""


def _strip_fences(text: str) -> str:
    """Pull the rule text out of ```cocci ... ``` fences. If the model
    returned plain text without fences, take the whole thing.

    Find-based walk, match-identical to the lazy-DOTALL fence regex
    it replaces (case-insensitive opener, whitespace run ending in a
    newline, body up to the first later triple-backtick): the regex
    re-scanned to end-of-text from every planted opener when the
    closer was withheld — quadratic on model-produced text."""
    lowered = text.lower()
    pos = 0
    while True:
        opener = lowered.find("```cocci", pos)
        if opener == -1:
            return text.strip()
        run_start = opener + len("```cocci")
        run_end = run_start
        while run_end < len(text) and text[run_end].isspace():
            run_end += 1
        newline = text.rfind("\n", run_start, run_end)
        if newline == -1:
            # No newline after the marker: not a fence opener.
            pos = opener + 1
            continue
        close = text.find("```", newline + 1)
        if close == -1:
            # No closer anywhere later: no opener can match either.
            return text.strip()
        return text[newline + 1:close].strip()


def translate_pattern_to_cocci_rule(
    pattern: str,
    *,
    model: ModelConfig,
    max_cost_usd: float = DEFAULT_RULE_GEN_MAX_COST_USD,
) -> str | None:
    """Single-turn LLM call: pattern → cocci rule text. Returns None
    when the model declared the pattern UNTRANSLATABLE (caller falls
    back to LLM-grep hunt or surfaces the reason)."""
    provider = create_provider(model)

    # Single-turn — no tool use, no agentic loop. ``LLMProvider.generate``
    # is the canonical text-only interface every provider implements
    # (see core/llm/providers.py:143). Falling back to a manual
    # turn-loop would be over-engineering for a one-shot call.
    user_message = (
        f"Translate this pattern into a Coccinelle .cocci rule:\n\n"
        f"{pattern}\n"
    )
    # max_cost_usd enforcement for a one-shot call: the output side is
    # bounded by max_tokens below; the input side is the pattern text,
    # gated here by a size ceiling derived from the budget (≈4 chars
    # per token at a conservative $10/Mtok input price) so a
    # pathological pattern cannot bill unbounded input tokens against
    # a knob that would otherwise be dead.
    max_input_tokens = max(1_000, int(max_cost_usd / 10e-6))
    if len(user_message) // 4 > max_input_tokens:
        logger.warning(
            "cocci_hunt: pattern (%d chars) exceeds the rule-gen "
            "budget ($%.2f) input ceiling — skipping cocci translation",
            len(user_message), max_cost_usd,
        )
        return None
    response = provider.generate(
        prompt=user_message,
        system_prompt=_RULE_GEN_SYSTEM,
        max_tokens=600,
    )
    try:
        actual_cost = float(getattr(response, "cost", 0.0) or 0.0)
    except (TypeError, ValueError):
        actual_cost = 0.0  # provider gave no numeric cost — skip check
    if actual_cost > max_cost_usd:
        logger.warning(
            "cocci_hunt: rule-gen call cost $%.4f exceeded its "
            "$%.4f budget (single-shot call — spend is post-hoc "
            "observable only)",
            actual_cost, max_cost_usd,
        )
    text = (getattr(response, "content", "") or "").strip()
    if not text:
        return None
    if text.upper().startswith("UNTRANSLATABLE"):
        logger.info(
            "cocci_hunt: pattern declared untranslatable: %s",
            text.split(":", 1)[-1].strip()[:200],
        )
        return None
    rule_text = _strip_fences(text)
    if not rule_text:
        return None
    return rule_text


# ---------------------------------------------------------------------
# Spatch result → variant dicts
# ---------------------------------------------------------------------


def _spatch_matches_to_variants(
    result: SpatchResult,
    repo_path: str,
) -> list[dict[str, Any]]:
    """Translate ``SpatchResult.matches`` into the variant-dict shape
    that ``VariantAdapter`` expects: file (relative to repo), line,
    function (best-effort empty unless the rule emitted it), snippet
    (the rule's emitted message), confidence."""
    repo = Path(repo_path).resolve()
    out: list[dict[str, Any]] = []
    for m in result.matches:
        # Normalize file paths to repo-relative when we can. The
        # VariantAdapter's dedup key includes the file path; an
        # absolute spatch-emitted path would bucket separately
        # from the repo-relative path the LLM dispatch emits.
        file_rel = m.file
        try:
            mp = Path(m.file)
            if mp.is_absolute():
                file_rel = str(mp.resolve().relative_to(repo))
        except (ValueError, OSError):
            pass  # leave as-is; cross-FS or non-repo file
        out.append({
            "file": file_rel,
            "line": int(m.line) if m.line else 0,
            "function": "",  # spatch's COCCIRESULT format doesn't
                             # include enclosing function by default;
                             # a future enhancement could add it
                             # via metavariable capture.
            "snippet": m.message or "",
            "confidence": "high",  # AST-level match — high signal
            "tool": "coccinelle",
        })
    return out


# ---------------------------------------------------------------------
# Sandbox runner
# ---------------------------------------------------------------------


def _make_locked_sandbox_runner(
    target: Path,
    scratch_output: Path,
    *,
    caller_label: str = "understand-hunt-cocci",
) -> Callable:
    """Build a subprocess.run-shaped callable around ``core.sandbox.run``
    with reads locked down and a fake $HOME.

    ``restrict_reads=True`` limits reads to the system dirs, ``target``,
    ``scratch_output``, and /tmp (where the rule file and spatch's
    TMPDIR scratch live) — the real $HOME is unreadable. ``fake_home=True``
    points HOME/XDG_*_HOME at an empty directory under ``scratch_output``
    so a hostile rule finds no dotfiles to read even by path guess. A
    spatch installed outside the system dirs (e.g. via opam under $HOME)
    stays loadable through ``tool_paths``.

    Fail-closed when ``core.sandbox`` is unimportable: raises
    ``SandboxUnavailableError`` unless the operator explicitly opted
    into ``RAPTOR_ALLOW_UNSANDBOXED_TOOLS=1`` (loud warning + security
    event), in which case plain ``subprocess.run`` is returned.
    """
    try:
        # Bind the module, not the function: the import failure is
        # detected here (fail-closed BEFORE any tempfiles exist), while
        # ``run`` itself is resolved per call so test seams can patch
        # ``core.sandbox.run``.
        from core import sandbox as core_sandbox  # type: ignore[import-not-found]
    except Exception as exc:  # noqa: BLE001 — any import failure means no isolation
        from core.run.sandbox_policy import require_sandbox_or_optout
        require_sandbox_or_optout(f"{caller_label} (locked sandbox runner)", exc)

        def _unsandboxed_runner(cmd, **kwargs):
            # The opt-out waives the sandbox, never environment
            # hygiene: spatch parses hostile target source and
            # executes an LLM-emitted rule, and bare subprocess.run
            # handed it the operator's FULL environment (tokens,
            # GIT_* overrides). Same fix shape as the joern opt-out
            # lane.
            try:
                from core.config import RaptorConfig
                kwargs.setdefault("env", RaptorConfig.get_safe_env())
            except ImportError:
                pass
            return subprocess.run(cmd, **kwargs)

        return _unsandboxed_runner

    def _runner(cmd, **kwargs):
        sandbox_kwargs: dict[str, Any] = {
            "block_network": True,
            "target": str(target),
            "output": str(scratch_output),
            "restrict_reads": True,
            "fake_home": True,
            "caller_label": caller_label,
            "env_caller_filtered": True,
        }
        exe = cmd[0] if cmd else ""
        if exe and Path(exe).is_absolute():
            from core.sandbox.tool_folders import tool_command, tool_folders
            sandbox_kwargs["tool_paths"] = tool_folders(exe)
            cmd = [tool_command(exe), *cmd[1:]]
        sandbox_kwargs.update({k: v for k, v in kwargs.items() if k != "shell"})
        return core_sandbox.run(cmd, **sandbox_kwargs)

    return _runner


# ---------------------------------------------------------------------
# Dispatch entry point
# ---------------------------------------------------------------------


def cocci_hunt_dispatch(
    model: ModelConfig,
    pattern: str,
    repo_path: str,
    *,
    rule_timeout_s: int = DEFAULT_RULE_TIMEOUT_S,
    rule_gen_max_cost_usd: float = DEFAULT_RULE_GEN_MAX_COST_USD,
    spatch_runner: Callable | None = None,
    sandbox: bool = True,
) -> list[dict[str, Any]]:
    """``HuntDispatchFn`` implementation backed by Coccinelle.

    Same call shape as ``default_hunt_dispatch`` so the substrate's
    ``hunt(...)`` orchestrator treats it as a drop-in alternative.
    Errors are returned as a single-element list with an ``"error"``
    key — substrate convention for ``failed_models`` capture.

    ``sandbox`` (default True) runs spatch through ``core.sandbox.run``
    via ``_make_locked_sandbox_runner``. Critical: cocci rules CAN
    embed ``script:python`` blocks that execute as part of the spatch
    process. The dispatch's rule text is LLM-emitted, and the LLM's
    pattern input is operator-influenced — combined, that's
    arbitrary-code-exec inside the process invoking spatch (the
    coccinelle runner refuses script blocks by default; the sandbox is
    the second layer). The sandbox locks reads to ``target`` (plus
    system dirs and /tmp, where the rule file lives), blocks network,
    and uses a fake $HOME so even a compromised rule can't exfiltrate.
    Fail-closed: when ``core.sandbox`` is unavailable the dispatch
    returns an error variant instead of degrading to an unlocked run —
    hosts that accept unisolated execution opt in explicitly via
    ``RAPTOR_ALLOW_UNSANDBOXED_TOOLS=1``. Tests pass ``sandbox=False``
    for speed; production callers should take the default.
    ``spatch_runner`` overrides everything (lets tests inject a
    fully-stubbed runner).
    """
    if not isinstance(pattern, str) or not pattern.strip():
        return [{"error": "pattern must be a non-empty string"}]
    pattern = pattern.strip()

    if not Path(repo_path).is_dir():
        return [{"error": f"invalid repo_path: {repo_path!r} is not a directory"}]

    if not spatch_is_available():
        return [{"error": (
            "coccinelle (spatch) is not installed; install via your "
            "package manager (e.g. apt install coccinelle) or use "
            "--hunt-tool=llm to fall back to the LLM-grep dispatch"
        )}]

    if not repo_looks_c_cpp(repo_path):
        return [{"error": (
            "target repo has no C/C++ source files; coccinelle is "
            "C/C++-only — use --hunt-tool=llm or --hunt-tool=auto "
            "for other-language targets"
        )}]

    # Step 1: translate the pattern into a cocci rule via 1 LLM call.
    try:
        rule_text = translate_pattern_to_cocci_rule(
            pattern, model=model,
            max_cost_usd=rule_gen_max_cost_usd,
        )
    except Exception as exc:  # noqa: BLE001 - any provider failure
        logger.warning(
            "cocci_hunt: rule-gen call failed for model %s: %s",
            getattr(model, "model_name", "?"), exc,
        )
        return [{"error": (
            f"rule-gen LLM call failed: {type(exc).__name__}: {exc}"
        )}]
    if rule_text is None:
        return [{"error": (
            "pattern declared UNTRANSLATABLE by the rule-gen model "
            "(or model returned empty) — fall back to --hunt-tool=llm "
            "for natural-language pattern hunting, or use a dataflow "
            "tool (CodeQL / IRIS) for taint-shaped patterns"
        )}]

    # Sandbox spatch by default — see docstring. Caller's explicit
    # ``spatch_runner=`` wins (used by tests to inject mocks). Built
    # before the rule tempfile so failure here has nothing to clean up.
    effective_runner = spatch_runner
    with preserving_stream_error(contextlib.ExitStack()) as _scratch_stack:
        if effective_runner is None and sandbox:
            try:
                # Writable scratch for the sandbox: hosts the fake $HOME
                # (fake_home requires an output dir) and bounds Landlock's
                # writable scope. Removed when the stack closes in the
                # finally below; the raptor-cocci-hunt- prefix is listed in
                # the tmp reaper's static tuple, so a SIGKILLed hunt
                # strands nothing past the age floor.
                scratch_output = _scratch_stack.enter_context(
                    scratch_dir("raptor-cocci-hunt-"))
                effective_runner = _make_locked_sandbox_runner(
                    Path(repo_path), scratch_output,
                )
            except Exception as exc:  # noqa: BLE001 - fail closed, surface as error variant
                return [{"error": (
                    f"sandbox unavailable for spatch — refusing to run the "
                    f"LLM-emitted rule unisolated: {type(exc).__name__}: {exc}"
                )}]

        # Step 2: write the rule to a temp file and hand it to spatch.
        # The runner's harness auto-injection writes the harnessed
        # text to its own tempfile when needed (fixed by the
        # runner-fix PR).

        from core.run.scratch import write_temp_text

        rule_path = None
        try:
            rule_path = write_temp_text(rule_text, prefix="tmp", suffix=".cocci")
            result: SpatchResult = spatch_run_rule(
                target=Path(repo_path),
                rule=rule_path,
                timeout=rule_timeout_s,
                no_includes=True,  # operator targets are untrusted
                subprocess_runner=effective_runner,
            )
        except Exception as exc:  # noqa: BLE001 - spatch wrapper failure
            return [{"error": (
                f"spatch invocation failed: {type(exc).__name__}: {exc}"
            )}]
        finally:
            try:
                if rule_path is not None:
                    rule_path.unlink(missing_ok=True)
            except OSError:
                pass

    if not result.ok:
        err = "; ".join(result.errors)[:500] if result.errors else (
            f"spatch returncode {result.returncode}"
        )
        if not result.matches:
            # Nothing matched AND spatch reported errors — surface the
            # error so the operator can refine the pattern. (Empty
            # matches with rc=0 is a legitimate "no variants found"
            # answer — return [] in that case.)
            return [{"error": f"cocci rule did not execute cleanly: {err}"}]
        # Partial yield: the run errored (a file failed to parse, a
        # per-file timeout hit, ...) but still produced matches.
        # Swallowing the errors made the incomplete match set read as
        # a complete answer — stamp each variant with a degradation
        # note instead (extra keys ride variant dicts by contract; an
        # appended error ENTRY would be stripped by the substrate's
        # error filter and surface nowhere).
        logger.warning(
            "cocci hunt: rule did not execute cleanly; %d match(es) "
            "may be a partial set: %s", len(result.matches), err,
        )
        variants = _spatch_matches_to_variants(result, repo_path)
        for v in variants:
            v["degradation"] = (
                f"cocci rule did not execute cleanly: {err}; "
                f"match set may be partial"
            )
        return variants

    return _spatch_matches_to_variants(result, repo_path)
