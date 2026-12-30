"""Shared low-level helpers for core.audit modules.

Three concerns that recur across constraints, propagation, sweep, gaps,
and priority: path containment, identifier validation, and checklist
lookups.  Consolidated here to avoid drift between copies.
"""

from __future__ import annotations

import re
from typing import Any, TYPE_CHECKING

from core.paths import confine
from core.security.log_sanitisation import sanitise_for_terminal

if TYPE_CHECKING:
    from pathlib import Path

IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

_IDENTIFIER_QUALIFIED_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$"
)

SAFE_COCCI_RULE_RE = re.compile(
    r"^[A-Za-z0-9_][A-Za-z0-9_\-.]*\.cocci$",
)


def _safe_join(base: Path, relative: str) -> Path | None:
    """Join *base* + *relative* and verify the result stays under *base*.

    Returns None when the path contains ``..`` segments or resolves
    outside *base*.  Callers should treat None as "path rejected".

    The containment half delegates to :func:`core.paths.confine`; the
    lexical ``..``-segment pre-reject is this helper's own, stricter
    policy (a non-escaping ``a/../b`` is still rejected) and is kept.
    """
    if ".." in relative.split("/"):
        return None
    return confine(base, relative)


def _is_valid_identifier(name: str) -> bool:
    """True when *name* looks like a C / Python identifier."""
    return bool(IDENTIFIER_RE.fullmatch(name))


def _safe_joern_name(value: str) -> str | None:
    """Validate and escape a name for Joern/Scala string interpolation.

    Returns the escaped string, or None when the value is unsafe.
    """
    if not value:
        return None
    try:
        from packages.joern.escaping import (
            escape_scala_string,
            validate_substitution_value,
        )
    except ImportError:
        if not _IDENTIFIER_QUALIFIED_RE.fullmatch(value):
            return None
        return (
            value.replace("\\", "\\\\")
            .replace('"', '\\"')
        )
    if not validate_substitution_value(value):
        return None
    return escape_scala_string(value)


def _safe_joern_name_lenient(value: str) -> str | None:
    """Validate and escape a name for Joern query interpolation.

    Returns the escaped string or None if the value is unsafe.

    Sibling of :func:`_safe_joern_name` with an identical primary path
    (``packages.joern.runner`` validate + escape) but a LENIENT
    ImportError fallback: dotted names are accepted when stripping
    ``.`` / ``_`` leaves ``str.isalnum()`` content (so unicode
    letters and leading digits pass), control characters are
    rejected, and backslashes / double quotes are escaped. The strict
    sibling's fallback only accepts ASCII identifier paths. Merging
    the two means picking one fallback acceptance set — a behaviour
    change deliberately not taken during consolidation.
    """
    try:
        from packages.joern.escaping import (
            escape_scala_string,
            validate_substitution_value,
        )
    except ImportError:
        # Fallback: basic validation
        if not value or not value.replace(".", "").replace("_", "").isalnum():
            return None
        # Reject control characters (codepoint < 0x20)
        if any(ord(ch) < 0x20 for ch in value):
            return None
        return value.replace("\\", "\\\\").replace('"', '\\"')

    if not validate_substitution_value(value):
        return None
    return escape_scala_string(value)


def _find_function_in_checklist(
    checklist: dict[str, Any],
    file_path: str,
    function_name: str,
) -> dict[str, Any] | None:
    """Find a function item in the checklist by file + name.

    Returns the item dict (with ``line_start``, ``line_end``,
    ``metadata``, etc.) or None if not found.
    """
    for file_info in checklist.get("files", []):
        if file_info.get("path") != file_path:
            continue
        for item in file_info.get("items", file_info.get("functions", [])):
            if item.get("name") == function_name:
                return item
    return None


def _find_function_line(
    checklist: dict[str, Any],
    file_path: str,
    function_name: str,
) -> int:
    """Return ``line_start`` for a function, or 0 if not found."""
    item = _find_function_in_checklist(checklist, file_path, function_name)
    if item:
        return item.get("line_start", 0) or 0
    return 0


def _find_function_lines(
    checklist: dict[str, Any],
    file_path: str,
    function_name: str,
) -> tuple[int, int]:
    """Return ``(line_start, line_end)`` for a function, or ``(0, 0)``."""
    item = _find_function_in_checklist(checklist, file_path, function_name)
    if item:
        return (
            item.get("line_start", 0) or 0,
            item.get("line_end", 0) or 0,
        )
    return (0, 0)


def _extract_context_map_set(
    context_map: dict[str, Any] | None,
    section: str,
    *,
    nested_key: str = "",
) -> set:
    """Extract ``file:name`` keys from a context-map section.

    Works for flat lists (``entry_points``, ``sinks``) and for nested
    structures (``trust_boundaries`` with a ``functions`` sub-list).

    Args:
        context_map: Parsed context-map.json.
        section: Top-level key (``"entry_points"``, ``"sinks"``,
                 ``"trust_boundaries"``).
        nested_key: When set, each item under *section* is expected
                    to carry a sub-list with this key (e.g.
                    ``"functions"`` for trust boundaries).
    """
    if not context_map:
        return set()
    result: set[str] = set()
    for item in context_map.get(section, []):
        if nested_key:
            for func in item.get(nested_key, []):
                _add_key(result, func)
        else:
            _add_key(result, item)
    return result


def _add_key(result: set, item: dict[str, Any]) -> None:
    # Context-map entries carry the function name under either "name"
    # or "function" (the LLM-produced context map uses both spellings;
    # the reachability-gate walker documents both); reading only one
    # key drops the other spelling's entries from the membership set.
    name = item.get("name") or item.get("function") or ""
    key = f"{item.get('file', '')}:{name}"
    if key != ":":
        result.add(key)


_SECURITY_SINK_TYPES = frozenset({
    "shell_exec", "shell_execution", "process_execution",
    "file_write", "file_read", "file_delete",
    "code_exec", "code_execution",
    "deserialization",
    "sql_query", "network_request",
    "memory_aliasing",
})


def _is_security_sink(item: dict[str, Any]) -> bool:
    """Check if a sink_detail entry represents a security-relevant sink.

    Uses ``type`` first (LLM-assigned or from ``_classify_sink_type``).
    For ``dangerous_call`` fallback entries, checks ``dangerous_target``
    against ``DANGEROUS_TARGETS`` from sink_discovery (the canonical list).
    """
    if item.get("type", "") in _SECURITY_SINK_TYPES:
        return True
    dt = item.get("dangerous_target", "")
    if dt:
        try:
            from core.inventory.sink_discovery import DANGEROUS_TARGETS
            return dt in DANGEROUS_TARGETS
        except ImportError:
            pass
    return False


def extract_sink_sets(
    context_map: dict[str, Any] | None,
) -> tuple[set, set]:
    """Extract sink keys from ``sink_details``, split by security relevance.

    Returns ``(security_sinks, all_sinks)`` where security_sinks is the
    subset whose ``type`` indicates an OS/process boundary crossing
    (shell exec, file I/O, code loading, etc.) and all_sinks includes
    ``dangerous_call`` entries too.

    Triage should only promote ``security_sinks`` to DEEP_DIVE.
    The full ``all_sinks`` set is used for review context and
    clean-check gating.
    """
    if not context_map:
        return set(), set()
    security = set()
    all_sinks = set()
    for item in context_map.get("sink_details", []):
        key = f"{item.get('file', '')}:{item.get('name', '')}"
        if key == ":":
            continue
        all_sinks.add(key)
        if _is_security_sink(item):
            security.add(key)
    if not all_sinks:
        all_sinks = _extract_context_map_set(context_map, "sinks")
        security = all_sinks
    return security, all_sinks


# ---------------------------------------------------------------------------
# Shared function-boundary helpers for mechanical detectors
# ---------------------------------------------------------------------------

_FUNC_DEF_RE = re.compile(
    r"^(?P<indent>[ \t]*)(?:async\s+)?def\s+(?P<name>[A-Za-z_]\w*)\s*\(",
    re.MULTILINE,
)


_FUNC_DEF_IMPL = _FUNC_DEF_RE
_ENCLOSING_RE_MODULE = re
_ENCLOSING_MATCH_IMPL = re.match

def _find_enclosing_function(lines: list, target_line: int) -> str:
    """Walk backwards from *target_line* (0-indexed) to find the enclosing def."""
    if type(lines) is not list:
        # Keep provider lookup before subscription for indexable adapters.
        for i in range(target_line, -1, -1):
            m = re.match(r"\s*(?:async\s+)?def\s+(\w+)\s*\(", lines[i])
            if m:
                return m.group(1)
        return "<module>"
    for i in range(target_line, -1, -1):
        line = lines[i]
        if (type(line) is str and re is _ENCLOSING_RE_MODULE
                and re.match is _ENCLOSING_MATCH_IMPL and "def" not in line):
            continue
        m = re.match(r"\s*(?:async\s+)?def\s+(\w+)\s*\(", line)
        if m:
            return m.group(1)
    return "<module>"


def _extract_functions_from_source(source: str) -> list:
    """Extract (name, start_line_1indexed, body_text) for each def in *source*.

    Returns a list of 3-tuples. Used by mechanical detectors that need
    per-function source slices without a full AST parse.
    """
    funcs: list = []
    native_source = type(source) is str
    # Every default definition match contains this exact literal.
    if native_source and _FUNC_DEF_RE is _FUNC_DEF_IMPL and "def" not in source:
        return funcs
    # Declaration/data-only native sources need no line-list copy.
    lines = [] if native_source else source.split("\n")  # line-model: preserve the original raw LF model and adapter operations
    prepared = not native_source
    line = 1
    line_offset = 0
    for m in _FUNC_DEF_RE.finditer(source):
        if not prepared:
            lines = source.split("\n")  # line-model: same raw LF body-slicing model as the eager path
            prepared = True
        name = m.group("name")
        indent = len(m.group("indent"))
        if native_source:
            # Matches advance in source order; count each intervening
            # range once rather than rescanning every source prefix.
            offset = m.start()
            line += source.count("\n", line_offset, offset)
            line_offset = offset
            start_line = line
        else:
            start_line = source.count("\n", 0, m.start()) + 1

        body_start_idx = start_line - 1
        end_idx = body_start_idx + 1
        while end_idx < len(lines):
            ln = lines[end_idx]
            stripped = ln.lstrip()
            if stripped and not stripped.startswith("#"):
                line_indent = len(ln) - len(stripped)
                if line_indent <= indent:
                    break
            end_idx += 1

        body = "\n".join(lines[body_start_idx:end_idx])
        funcs.append((name, start_line, body))
    return funcs


# Native dependencies captured where the extraction implementation is defined.
_FUNCTION_EXTRACTION_NATIVE_STATE = (
    _extract_functions_from_source, _extract_functions_from_source.__code__,
    _FUNC_DEF_RE, _FUNC_DEF_IMPL, type, str, len,
)


# ── Progress-line rendering (operator-facing) ────────────────────────

# Verdict glyphs for per-function progress lines. OUTPUT STYLE: ✓/✗
# are fine, no red/green circles. The historical map used a bare "x"
# for error, which rendered as "→ error x" — the trailing letter read
# as noise next to the status word rather than as a failure mark.
STATUS_GLYPHS = {
    "clean": "✓",
    "suspicious": "?",
    "finding": "!",
    "dormant": "~",
    "error": "✗",
}


def _format_progress_line(idx: int, total: int, outcome: Any) -> str:
    """Render one review-progress line for the operator stream.

    ``idx < 0`` is the protocol's "print body verbatim" channel used
    for loop-level announcements (e.g. the budget-exhaustion stop).

    Foreign-derived fields are escaped per-field before interpolation:
    ``outcome.file``/``outcome.function`` are scanned-repo names
    (attacker-chosen bytes on Linux), ``outcome.body`` can relay tool
    output — a name carrying ESC/OSC must not drive the operator's
    terminal. RAPTOR's own framing (counter, arrow, glyph) stays raw.
    """
    if idx < 0:
        return f"  {sanitise_for_terminal(outcome.body, max_len=512)}"
    from core.coverage.journal import left_out_reason
    reason = left_out_reason(outcome)
    if reason:
        return (
            f"  [{idx + 1}/{total}] "
            f"{sanitise_for_terminal(outcome.file)}:"
            f"{sanitise_for_terminal(outcome.function)} "
            f"→ left out, not reviewed ({reason})"
        )
    glyph = STATUS_GLYPHS.get(outcome.status, "·")
    return (
        f"  [{idx + 1}/{total}] "
        f"{sanitise_for_terminal(outcome.file)}:"
        f"{sanitise_for_terminal(outcome.function)} "
        f"→ {sanitise_for_terminal(outcome.status, max_len=32)} {glyph}"
    )


def _envelope_prompt(
    system: str,
    blocks: Any,
    slots: dict[str, Any] | None = None,
    *,
    model_id: str = "",
    transparent_payload: bool = False,
    no_base64_payload: bool = False,
    datamark_payload: bool = False,
) -> tuple[str, str]:
    """Build a ``(user, system)`` message pair via the prompt envelope.

    Canonical construction for the auxiliary /audit LLM calls
    (summaries, glance batches, classification, chain evaluation,
    dark-verify witness generation): trusted instructions in the
    system message, target-/LLM-derived content in ``UntrustedBlock``
    envelopes, identifiers in slots.  The per-model defence profile is
    resolved the same way sibling callsites do — ``get_profile_for``
    when the model is known, CONSERVATIVE otherwise.

    ``transparent_payload=True`` renders the untrusted blocks in the
    clear (no base64, no datamark sentinels) while keeping every
    structural defence: nonce envelope, tag-forgery neutralization
    (which the base64 path skips), autofetch stripping, slot
    discipline, priming. Reserved for the SECURITY-EXTRACTION call
    classes (taint summaries, spec inference): measured live, those
    two asks over an encoded payload are hard-refused 100% by Claude
    models (stop_reason=refusal, ~3s) — "decode this opaque blob and
    extract what reaches memcpy/system/exec" reads as attack mapping
    over deliberately hidden content — while the identical ask over a
    plaintext payload succeeds, and the encoded envelope keeps months
    of clean service on every OTHER call class. The trigger is the
    conjunction, so only the two known-bad classes opt out; general
    classes keep the proven base64 configuration.

    ``datamark_payload=True`` FORCES datamarked-plaintext rendering:
    base64 off, datamarking ON regardless of the model profile. For
    call sites whose payload was admitted on the strength of the
    sentinel interleaving (the injection-preflight escape ladder) —
    ``no_base64_payload`` alone inherits the profile's datamarking
    flag, which is False for CONSERVATIVE/unknown models, and would
    silently ship the flagged source in the clear.

    ``no_base64_payload=True`` clears ONLY the base64 layer, keeping
    the profile's datamarking setting and every structural defence. Middle rendering for
    VERDICT-shaped call classes whose base64 form is hard-refused:
    measured on a live batch-glance workload against Claude via
    Bedrock, the base64 rendering was refused 14/14 (whole batch and
    every singleton, innocuous functions included, with and without
    purpose framing, and with an explicit in-prompt explanation that
    the encoding is the pipeline's own injection defence — the model
    refuses the opaque-blob-plus-security-ask artifact regardless of
    stated rationale), while the identical datamarked-plaintext
    rendering answered 3/3 and bare plaintext 2/2. Datamarking still
    breaks up instruction-shaped sequences inside the payload, so
    prefer this over ``transparent_payload`` when the class does not
    also need sentinel-free text.

    ``blocks`` is an iterable of ``UntrustedBlock``; ``slots`` maps
    slot names to ``TaintedString`` values.  The returned pair plugs
    straight into ``LLMClient.generate(user, system_prompt=system)``.
    """
    import dataclasses

    from core.security.prompt_defense_profiles import (
        CONSERVATIVE,
        get_profile_for,
    )
    from core.security.prompt_envelope import build_prompt

    profile = get_profile_for(model_id) if model_id else CONSERVATIVE
    if transparent_payload and (profile.base64_code or profile.datamarking):
        profile = dataclasses.replace(
            profile, base64_code=False, datamarking=False,
        )
    elif datamark_payload and (
        profile.base64_code or not profile.datamarking
    ):
        profile = dataclasses.replace(
            profile, base64_code=False, datamarking=True,
        )
    elif no_base64_payload and profile.base64_code:
        profile = dataclasses.replace(profile, base64_code=False)
    bundle = build_prompt(
        system=system,
        profile=profile,
        untrusted_blocks=tuple(blocks),
        slots=slots or None,
    )
    user = "\n\n".join(
        m.content for m in bundle.messages if m.role == "user"
    )
    system_text = next(
        (m.content for m in bundle.messages if m.role == "system"), "",
    )
    return user, system_text
