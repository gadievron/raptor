"""Deterministic operator summaries, independent of optional report files."""
from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, field
import shutil

from core.schema_constants import severity_rank
from core.security.log_sanitisation import sanitise_for_terminal
from core.security.markdown_render import md_inline, md_prose
from .document import ReportContext


@dataclass
class OperatorSummary:
    title: str
    target: str
    state: str
    total: int
    rows: list[dict]
    counts: dict[str, int]
    diagnostics: list[str] = field(default_factory=list)
    stages: list[dict] = field(default_factory=list)
    actions: list[str] = field(default_factory=list)
    accounting: dict = field(default_factory=dict)
    snapshot_id: str = ""
    diagnostic_total: int = 0
    stage_total: int = 0
    scanner_levels: dict[str, int] = field(default_factory=dict)
    security_severities: dict[str, int] = field(default_factory=dict)
    tools: dict[str, int] = field(default_factory=dict)
    findings_available: bool = True
    #: What the run left out: {"what", "next_step"} each, shown first.
    gaps: list[dict] = field(default_factory=list)
    left_out: list[str] = field(default_factory=list)
    nothing_scanned: bool = False
    metrics: dict = field(default_factory=dict)
    run_id: str = ""
    pass_id: str = ""
    attempt_id: str = ""
    captured_at: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


def _by_fault(findings: list[tuple[int, dict]]) -> list[list[tuple[int, dict]]]:
    """Put the rules that hit the same fault together; the order of the first ones stays.

    Same fault means: same line, CWE and status, columns that overlap, and no
    rule twice. Such hits usually are one fault, but nested calls can be two;
    the row counts every rule, and the reports show each finding.
    """
    def place(row: dict) -> tuple | None:
        span = (row.get("line"), row.get("start_column"), row.get("end_line") or row.get("line"), row.get("end_column"))
        return span if row.get("file") and row.get("cwe_id") and all(type(number) is int for number in span) else None

    lines: dict[tuple, list[tuple[tuple, int, dict]]] = {}
    for number, row in findings:
        if span := place(row):
            key = (row["file"], row["line"], row["cwe_id"], row.get("status"), bool(row.get("suppressed")))
            lines.setdefault(key, []).append((span, number, row))
    group_of: dict[int, list[int]] = {}
    for hits in lines.values():
        groups: list[list[tuple[int, dict]]] = []
        end = (0, 0)
        for span, number, row in sorted(hits, key=lambda hit: hit[:2]):
            if not groups or span[:2] >= end:
                groups.append([])
            groups[-1].append((number, row))
            end = max(end, span[2:])
        for group in groups:
            if len({(row.get("tool"), row.get("rule_id")) for _number, row in group}) == len(group):
                numbers = [number for number, _row in group]
                group_of.update(dict.fromkeys(numbers, numbers))
    rows = dict(findings)
    shown: set[int] = set()
    faults = []
    for number, row in findings:
        if number not in shown:
            others = [other for other in group_of.get(number, []) if other != number]
            shown.update(others)
            faults.append([(number, row), *((other, rows[other]) for other in others)])
    return faults


def build_operator_summary(context: ReportContext, *, limit: int = 12, show_suppressed: bool = False) -> OperatorSummary:
    if not 1 <= limit <= 100:
        raise ValueError("Summary limit must be between 1 and 100")
    def status(finding):
        value = finding.get("status")
        return "Unknown" if value is None else value

    # Shared ascending severity ranking, negated for the worst-first
    # summary; unknown labels sink to the bottom tier.
    indexed = list(enumerate(context.findings, 1))
    indexed.sort(key=lambda pair: (-severity_rank(str(pair[1].get("severity", ""))),
                                  str(pair[1].get("tool", "")), str(pair[1].get("file", "")),
                                  pair[1].get("line") or 0, pair[0]))
    eligible = [(i, f) for i, f in indexed if show_suppressed or not f.get("suppressed")]
    rows = []
    for (i, f), *others in _by_fault(eligible)[:limit]:
        rows.append({"ref": f"F{i:05d}", "occurrence_ref": f.get("occurrence_ref", ""),
                     "tool": f.get("tool", ""), "rule": f.get("rule_id", ""),
                     "location": f"{f.get('file') or 'unknown'}" + (f":{f['line']}" if f.get("line") else ""),
                     "status": status(f), "level": f.get("scanner_level") or f.get("severity") or "unknown",
                     "other_refs": [f"F{other:05d}" for other, _row in others]})
    counts = dict(Counter(status(f) for f in context.findings))
    diagnostics = list(context.diagnostics)

    def metadata_object(namespace, label):
        value = context.extensions.get(namespace, {})
        if isinstance(value, dict):
            return value
        diagnostics.append(f"Captured {label} unavailable: expected object metadata")
        return {}

    accounting = metadata_object("raptor.accounting", "accounting")
    metrics = metadata_object("raptor.metrics", "metrics")
    outcome = metadata_object("raptor.outcome", "outcome")
    gaps = outcome.get("gaps", [])
    left_out = outcome.get("left_out", [])
    known = {s.stage_id for s in context.stages}
    for stage in context.expected_stages:
        if stage not in known:
            diagnostics.append(f"Expected stage {stage} has no result; coverage unknown")
    for f in context.findings:
        diagnostics.extend(f.get("diagnostics", []))
    stages = []
    for s in context.stages:
        stages.append({"stage": s.stage_id, "state": s.state, "reason": s.reason})
        diagnostics.extend(s.diagnostics)
    suppressed = sum(bool(f.get("suppressed")) for f in context.findings)
    if suppressed:
        diagnostics.append(f"{suppressed} suppressed result(s) retained; {'shown' if show_suppressed else 'hidden from quick view'}")
    actions = []
    if context.kind in {"scan", "codeql"} and context.findings:
        actions.append("Use /validate on the SARIF artifacts for validation; scanner findings are Unconfirmed.")
    state = context.completion_state
    if state not in {"failed", "cancelled"} and (any(s.state in {"failed", "partial", "unknown", "cancelled"} for s in context.stages) or any(s not in known for s in context.expected_stages)):
        state = "partial"
    unique_notes = list(dict.fromkeys(diagnostics))
    try:
        snapshot_id = context.snapshot_id
    except (ValueError, TypeError):
        snapshot_id = ""
        unique_notes.append("Reporting snapshot could not be serialized; this quick view still describes the available findings")
    visible_notes = unique_notes[:30]
    if len(unique_notes) > len(visible_notes):
        visible_notes.append(f"{len(unique_notes) - len(visible_notes)} additional diagnostics retained in report context")
    return OperatorSummary(
        title=f"RAPTOR {context.kind.title()} Summary", target=context.target, state=state,
        total=len(context.findings), rows=rows, counts=counts, diagnostics=visible_notes,
        stages=stages[:30], actions=actions, accounting=accounting,
        snapshot_id=snapshot_id, diagnostic_total=len(unique_notes), stage_total=len(stages),
        scanner_levels=dict(Counter(str(f.get("scanner_level")) if f.get("scanner_level") in ("error", "warning", "note", "none") else "unknown"
                                    for f in context.findings if f.get("scanner_level") is not None)),
        security_severities=dict(Counter(str(f.get("severity")).lower() if str(f.get("severity")).lower() in ("critical", "high", "medium", "moderate", "low", "info", "informational", "none") else "unknown"
                                         for f in context.findings if f.get("severity") is not None)),
        tools=dict(Counter(str(f.get("tool") or "unknown") for f in context.findings)),
        findings_available=context.extensions.get("raptor.findings_available") is not False,
        gaps=[{"what": str(gap.get("what") or ""), "next_step": str(gap.get("next_step") or "")}
              for gap in gaps[:20] if isinstance(gap, dict)] if isinstance(gaps, list) else [],
        left_out=[str(text) for text in left_out[:20]] if isinstance(left_out, list) else [],
        nothing_scanned=outcome.get("nothing_scanned") is True,
        metrics={k: v for k, v in metrics.items()
                 if v is None or isinstance(v, (str, int, float, bool))},
        run_id=context.run_id, pass_id=context.pass_id, attempt_id=context.attempt_id, captured_at=context.generated_at,
    )


def render_operator_summary(summary: OperatorSummary, *, markdown: bool = False, width: int | None = None) -> str:
    """Render the same bounded data for a terminal or Claude/chat handoff."""
    width = max(40, min(width or shutil.get_terminal_size((100, 24)).columns, 180))
    safe = md_inline if markdown else lambda x: sanitise_for_terminal(str(x), max_len=500)
    lines = [("## " if markdown else "") + safe(summary.title), "",
             f"Outcome: {safe(summary.state)}" + (" (nothing was scanned)" if summary.nothing_scanned else "")]
    for gap in summary.gaps:
        lines.append("Not done: " + safe(gap["what"]))
        if gap["next_step"]:
            lines.append("What to do: " + safe(gap["next_step"]))
    lines.extend("Left out: " + safe(text) for text in summary.left_out)
    lines.append(f"Target: {safe(summary.target or 'not recorded')}")
    if summary.findings_available:
        lines.append(f"Captured findings: {summary.total}" + ("; " if summary.counts else "") + "; ".join(f"{safe(k)}: {v}" for k, v in sorted(summary.counts.items())[:20]))
    else:
        lines.append("Structured command result captured; this command does not supply a finding population.")
    if len(summary.counts) > 20:
        lines.append(f"{len(summary.counts) - 20} additional status categories retained in summary.json")
    if summary.pass_id or summary.attempt_id:
        lines.append(f"Run: {safe(summary.run_id)}; pass: {safe(summary.pass_id or 'not recorded')}; attempt: {safe(summary.attempt_id or 'not recorded')}")
    for label, counts in (("Scanner levels", summary.scanner_levels), ("Security severities", summary.security_severities), ("Findings by tool", summary.tools)):
        if counts:
            lines.append(label + ": " + "; ".join(f"{safe(k)}={v}" for k, v in sorted(counts.items())[:20]))
            if len(counts) > 20:
                lines.append(f"{len(counts) - 20} additional categories retained in summary.json")
    if summary.findings_available and not summary.total:
        lines.append("No findings, because nothing was scanned." if summary.nothing_scanned else
                     "No findings in captured results; completeness and scope limits below still apply.")
    for key, value in list(summary.metrics.items())[:20]:
        lines.append(f"{safe(key)}: {safe(value)}")
    if len(summary.metrics) > 20:
        lines.append(f"{len(summary.metrics) - 20} additional metrics omitted from quick view")
    if summary.accounting:
        lines.append("Accounting: " + "; ".join(f"{safe(k)}={safe(v)}" for k, v in list(summary.accounting.items())[:20]))
        if len(summary.accounting) > 20:
            lines.append(f"{len(summary.accounting) - 20} additional accounting fields retained in summary.json")
    for s in summary.stages:
        lines.append(f"Tool/stage {safe(s['stage'])}: {safe(s['state'])}" + (f" ({safe(s['reason'])})" if s["reason"] else ""))
    if summary.stage_total > len(summary.stages):
        lines.append(f"{summary.stage_total - len(summary.stages)} additional stages retained in report context")
    if summary.rows:
        def others(row):
            more = len(row.get("other_refs") or [])
            return f" (and {more} other rule{'' if more == 1 else 's'})" if more else ""

        covered = sum(1 + len(row.get("other_refs") or []) for row in summary.rows)
        places = f" in {len(summary.rows)} place{'' if len(summary.rows) == 1 else 's'}" if covered > len(summary.rows) else ""
        lines.extend(["", f"Showing {covered} of {summary.total} captured findings{places} (severity, tool, location order)."])
        if markdown:
            lines.extend(["", "| Ref | Tool / rule | Location | Status | Scanner level / severity |", "|---|---|---|---|---|"])
            for r in summary.rows:
                lines.append("| " + " | ".join(safe(v) for v in (r["ref"], f"{r['tool']} / {r['rule']}{others(r)}", r["location"], r["status"], r["level"])) + " |")
        else:
            def card(value):
                text = safe(value)
                return "  " + (text if len(text) <= width - 2 else text[:width - 3] + "…")

            for r in summary.rows:
                # Cards keep status/location readable on narrow terminals.
                lines.extend([f"{safe(r['ref'])}  {safe(r['status'])}  [{safe(r['level'])}]{others(r)}",
                              card(f"{r['tool']} / {r['rule']}"),
                              card(r["location"])])
    for note in summary.diagnostics:
        lines.append("Warning: " + safe(note))
    for action in summary.actions:
        lines.append("Next: " + (md_prose(action) if markdown else safe(action)))
    return "\n".join(lines) + "\n"
