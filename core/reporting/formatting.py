"""Shared formatting utilities for report rendering."""

from typing import Any


# Semgrep builds a rule's name from the folder of its file, so an installation
# in /home/me/raptor puts "home.me.raptor." in front of it.
_SEMGREP_RULES = "engine.semgrep.rules."
_REGISTRY_CACHE = "registry-cache."


def display_rule_id(rule_id: str | None, max_len: int | None = None) -> str:
    """Operator-facing short form of a SARIF rule id.

    Semgrep rule ids in RAPTOR carry a long internal prefix
    (``engine.semgrep.rules.registry-cache.c.lang.security.foo.foo``)
    that's namespacing noise — it's the local-cache reflection of the
    semgrep.dev registry pack path, with the leaf name duplicated
    (semgrep convention: rule file basename matches rule id leaf).
    This helper strips both for terminal/log/patch-header rendering
    while leaving stored/serialised ids untouched (SARIF + provenance
    keep the full id for back-reference and grep-ability).

    - Strips the ``engine.semgrep.rules.`` prefix, the folder of the
      installation in front of it and ``registry-cache.`` after it.
    - With *max_len*, leaves out leading parts of a longer dotted name:
      the last part names the rule.
    - Collapses a trailing ``foo.foo`` duplication to a single ``foo``.
    - CodeQL ``lang/rule-id`` and Coccinelle ``snake_case`` rule ids
      pass through unchanged (already short).
    - Empty / None input returns ``"unknown"`` so callers don't have
      to guard against missing rule ids in format strings.

    Verified safe by grep: no consumer branches on the
    ``registry-cache`` prefix substring, so dropping it in the
    render layer doesn't break behaviour anywhere.
    """
    if not rule_id:
        return "unknown"
    short = rule_id
    before, found, after = short.partition(_SEMGREP_RULES)
    if found and after and (not before or before.endswith(".")):
        short = after.removeprefix(_REGISTRY_CACHE) or after
    # Collapse trailing leaf-duplication: `...foo.foo` -> `...foo`.
    # Split on '.' so it only fires on the rule-id structure, not
    # if the trailing segment happens to repeat a substring within
    # a single token.
    parts = short.split(".")
    if len(parts) >= 2 and parts[-1] == parts[-2]:
        short = ".".join(parts[:-1])
    if max_len is not None and len(short) > max_len:
        parts = short.split(".")
        while len(parts) > 1 and len(".".join(parts)) + 1 > max_len:
            del parts[0]
        last = ".".join(parts)
        short = last if last == short else "…" + last
    return short


#: Security verdicts a validate-pipeline stage can issue. Provenance
#: strings (test_code / dead_code / validated) are deliberately absent
#: — see _stage_ruling_status.
_SECURITY_RULING_STATUSES = frozenset({
    "ruled_out", "ruled_out_unverified", "disproven", "confirmed",
    "exploitable",
})

#: Display strings (prefixes) reserved for the exact status_map
#: entries in get_display_status. The open title-case fallback exists
#: so NEW non-verdict statuses render without a table update — but it
#: must never mint verdict vocabulary: "EXPLOITABLE" misses every
#: exact map key yet title-cases to "Exploitable", which
#: build_findings_summary counts as a full exploitable verdict (and
#: its startswith("Confirmed") / startswith("Error") buckets make the
#: whole prefix space counting-relevant, not just exact strings).
#: Fallback results matching these prefixes render as "Unknown".
_VERDICT_DISPLAY_PREFIXES = (
    "Exploitable", "Likely", "Confirmed", "Ruled Out", "False Positive",
    "Unconfirmed", "Error", "Disproven",
)


def _stage_ruling_status(finding: dict[str, Any]) -> str:
    """A validate-pipeline security ruling for the finding, or "".

    Present when Stage E/F set a ``final_status``, Stage D issued a
    dict ruling whose status is one of the security verdicts, or the
    top-level ``status`` carries one (the IRIS Tier-1 gate refutes by
    setting top-level ``status="disproven"`` only, with no ruling
    object). The agentic pipeline's provenance rulings (``test_code``,
    ``dead_code``, ``validated`` — bare strings, or dict-wrapped by
    the agentic→validate bridge) do not count: they describe code
    provenance, not exploitability, and must not outrank the boolean
    verdict fields.
    """
    final = finding.get("final_status", "")
    if final:
        return str(final)
    ruling = finding.get("ruling")
    if isinstance(ruling, dict):
        status = ruling.get("status", "")
        if status in _SECURITY_RULING_STATUSES:
            return status
    status = finding.get("status", "")
    if status in _SECURITY_RULING_STATUSES:
        return status
    return ""


def get_display_status(finding: dict[str, Any]) -> str:
    """Derive human-readable display status from a finding dict.

    Handles all field formats across pipelines:
    - Validate: ruling.status, final_status
    - Agentic: is_true_positive, is_exploitable, error
    """
    # Check for error first (agentic). Presence alone is not enough:
    # serializers that emit the field unconditionally ship an explicit
    # null, which is "no error", not an error of unknown type.
    if finding.get("error") is not None:
        return f"Error ({finding.get('error_type', 'unknown')})"

    # Boolean fields (agentic pipeline) are the actual verdict — check first.
    # These take priority over the string 'ruling' field, which may describe
    # code provenance (test_code, dead_code) rather than exploitability.
    #
    # Pre-fix the truthy checks below were `if finding.get(field):` which
    # fires on the STRING `"false"` (truthy because non-empty) — so a
    # finding with `{"is_exploitable": "false"}` produced from a tool
    # that stringified the bool got marked "Exploitable", the opposite
    # of its intent. Also `is_true_positive is False` only matched the
    # literal Python False, not the string `"false"` — so the same
    # input ALSO failed the False-positive branch and silently passed
    # through to the next check.
    #
    # Coerce string-encoded booleans up-front so all three branches
    # see Python booleans. Unknown strings stay None (treated as
    # absent — falls through to status-string handling).
    def _coerce_bool(v):
        if v is None or isinstance(v, bool):
            return v
        if isinstance(v, str):
            sl = v.strip().lower()
            if sl in ("true", "1", "yes"):
                return True
            if sl in ("false", "0", "no"):
                return False
        return None
    has_tp = "is_true_positive" in finding
    has_ex = "is_exploitable" in finding
    if has_tp or has_ex:
        tp = _coerce_bool(finding.get("is_true_positive"))
        ex = _coerce_bool(finding.get("is_exploitable"))
        if tp is False:
            return "False Positive"
        # is_exploitable=True beside a ruled_out/disproven ruling is a
        # contradictory shape no mechanical stage produces (prepare_F
        # derives is_exploitable FROM final_status, and the provenance
        # chokepoint demotes forged feasibility claims) — the boolean
        # keeps priority here rather than guessing which side lied.
        if ex is True:
            return "Exploitable"
        # is_true_positive means "real bug", not "security-confirmed":
        # a validate finding can be a true positive whose Stage-D
        # ruling still rules it out (D-4 no security impact, D-2
        # unreachable). When a security ruling exists it decides the
        # display status; the bare boolean only stands in when no
        # ruling was issued (agentic pipeline, mid-pipeline states).
        if tp is True and not _stage_ruling_status(finding):
            return "Confirmed"

    # final_status is authoritative (set after Stage E feasibility adjustment)
    status = finding.get("final_status", "")

    # Fall back to ruling.status (Stage D), then top-level status
    if not status:
        ruling = finding.get("ruling", {})
        if isinstance(ruling, dict):
            status = ruling.get("status", "")
        else:
            status = str(ruling) if ruling else ""
    status = status or finding.get("status", "")

    status_map = {
        "exploitable": "Exploitable",
        # Explicit entry: the title-case fallback rendered this
        # schema-legal orchestrator-minted status as "Likely
        # Exploitable" OUTSIDE the map, so the counting code filed it
        # under "other" and the report flagged a "possible pipeline
        # bug" — the same fallback-mints-vocabulary class as
        # confirmed_unverified / ruled_out_unverified below.
        "likely_exploitable": "Likely Exploitable",
        "confirmed": "Confirmed",
        "confirmed_constrained": "Confirmed (Constrained)",
        "confirmed_blocked": "Confirmed (Blocked)",
        # Explicit entry: the title-case fallback rendered this as
        # "Confirmed Unverified", which the counting code's
        # startswith("Confirmed") bucketed as confirmed_unrestricted
        # ("real, reachable, no notable mitigation") — the opposite
        # meaning.
        "confirmed_unverified": "Confirmed (Unverified)",
        "ruled_out": "Ruled Out",
        # Explicit entry for the same reason as confirmed_unverified:
        # the title-case fallback would render "Ruled Out Unverified"
        # and the counting code's exact-match buckets would file it
        # under "other" instead of its own bucket.
        "ruled_out_unverified": "Ruled Out (Unverified)",
        "false_positive": "False Positive",
        "poc_success": "Exploitable",
        "not_disproven": "Unconfirmed",
        "unconfirmed": "Unconfirmed",
        "disproven": "Ruled Out",
        "validated": "Confirmed",
        "test_code": "Ruled Out",
        "dead_code": "Ruled Out",
        "mitigated": "Ruled Out",
        "unreachable": "Ruled Out",
        # No verdict: /agentic did not get to this finding, or the model gave
        # no usable answer. Never a statement about the code.
        "skipped": "Not analysed",
        "skipped_over_budget": "Not analysed",
        "skipped_filtered": "Not analysed",
        "skipped_tool_absent": "Not analysed",
        "analysed": "Not analysed",
    }
    mapped = status_map.get(status)
    if mapped is not None:
        return mapped
    if not status:
        return "Unknown"
    # Open fallback for unknown NON-verdict statuses only — verdict
    # vocabulary comes exclusively from the exact map entries above
    # (see _VERDICT_DISPLAY_PREFIXES).
    title = status.replace("_", " ").title()
    if title.startswith(_VERDICT_DISPLAY_PREFIXES):
        return "Unknown"
    return title


_DISPLAY_NAMES = {
    "null_deref": "Null Pointer Dereference",
    "xss": "Cross-Site Scripting",
    "ssrf": "Server-Side Request Forgery",
    "csrf": "Cross-Site Request Forgery",
    "xxe": "XML External Entity",
    "rce": "Remote Code Execution",
    "lfi": "Local File Inclusion",
    "rfi": "Remote File Inclusion",
    "idor": "Insecure Direct Object Reference",
    "sca": "Software Composition Analysis",
    "weak_crypto": "Weak Cryptography",
    "sql_injection": "SQL Injection",
    "out_of_bounds_read": "Out-of-Bounds Read",
    "out_of_bounds_write": "Out-of-Bounds Write",
}


def title_case_type(vuln_type: str) -> str:
    """Convert snake_case vuln_type to human-readable display name."""
    if not vuln_type:
        return "—"
    return _DISPLAY_NAMES.get(vuln_type, vuln_type.replace("_", " ").title())


def truncate_path(path: str, max_len: int = 40) -> str:
    """Truncate long paths with ``...`` prefix.

    For ASCII-only paths (the common case), code-point length and
    display width agree — use a fast slice path. For paths containing
    non-ASCII bytes (CJK file names, emoji folder names — they exist
    in real codebases), the naive `path[-(max_len - 3):]` slice can:
      * cut mid-grapheme on combining-character sequences,
      * count wide chars (CJK ideographs, fullwidth glyphs, most
        emoji) as 1 column when they actually take 2 — so the
        truncated path overflows the column the caller sized for it.

    Slow-path uses ``_display_width`` (from `core.reporting.console`)
    to walk back from the path tail until the visible width fits.
    Walks character by character — costs O(N) per call only on
    non-ASCII paths; ASCII is O(1).
    """
    # Fast ASCII path.
    if path.isascii():
        if len(path) > max_len:
            return "..." + path[-(max_len - 3):]
        return path

    # Slow path: build the suffix from the right edge, accumulating
    # display width until adding the next char would exceed
    # max_len - 3. `_display_width` belongs to console module — local
    # import to avoid an unconditional dependency.
    from core.reporting.console import _cell_code_point_cap, _display_width
    # Display width alone cannot bound the LENGTH of the result:
    # combining marks are zero columns wide, so a path component
    # flooded with them (≤255 bytes per component, thousands across a
    # multi-component path from a scanned repo) reports a tiny width
    # while carrying thousands of code points into the column the
    # caller sized for max_len. Enforce the shared code-point ceiling
    # in both branches; legitimate paths never approach 4 code points
    # per display column, and a flood cut mid-cluster is already
    # unrenderable text.
    hard_cap = _cell_code_point_cap(max_len)
    if _display_width(path) <= max_len:
        if len(path) > hard_cap:
            return "..." + path[-hard_cap:]
        return path
    target = max_len - 3
    suffix_chars: list[str] = []
    width = 0
    for ch in reversed(path):
        w = _display_width(ch)
        if w < 0:
            w = 1
        if width + w > target:
            break
        suffix_chars.append(ch)
        width += w
        if len(suffix_chars) >= hard_cap:
            break  # zero-width flood: bound code points, not just width
    return "..." + "".join(reversed(suffix_chars))


def format_elapsed(seconds: float) -> str:
    """Format seconds as human-readable duration."""
    # Round to whole seconds BEFORE branching: branching on the raw
    # float sent 59.6 down the seconds arm, which then rendered the
    # rounded "60s" instead of crossing into "1m 0s".
    total = round(seconds)
    if total < 60:
        return f"{total}s"
    minutes = total // 60
    secs = total % 60
    if minutes < 60:
        return f"{minutes}m {secs}s"
    hours = minutes // 60
    mins = minutes % 60
    return f"{hours}h {mins}m"
