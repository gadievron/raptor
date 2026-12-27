"""Enrich flow traces with sibling callers for each intermediate step.

For each function in a flow trace, queries the project call graph for
other callers (siblings) that also invoke that function.  These represent
alternative paths to the same code — if one path is exploitable, siblings
may be too.

This addresses the observation that DFS traces one path but misses
siblings that reach the same internal function via different entry points.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_FUNC_FROM_DEF_RE = re.compile(
    r"^(.+?):(\d+)$",
)


def _function_name_from_step(step: dict[str, Any]) -> str | None:
    """Extract the function name a trace step carries directly, from
    its ``function`` or ``callee`` key.

    Steps that name neither return ``None``; callers then fall back to
    :func:`_resolve_function_from_checklist`, which maps the step's
    "file:line" ``definition`` to a function via the checklist.
    """
    return step.get("function") or step.get("callee") or None


def _resolve_function_from_checklist(
    definition: str,
    checklist: dict[str, Any],
) -> str | None:
    """Resolve a definition like 'src/auth.py:34' to a function name
    using the checklist inventory.

    Span containment via the shared ``enclosing_function`` primitive
    (line_start <= line <= line_end, innermost wins, open-ended range
    when line_end is absent) — the previous nearest-line_start
    heuristic attributed points inside one function to a neighbour
    that merely STARTED closer, and returned nothing at all more than
    20 lines into any long body. Checklist items that carry ``line``
    instead of ``line_start`` (legacy shape, as with the ``functions``
    section key) are normalised into a shim record so one resolver
    owns the semantics.
    """
    m = _FUNC_FROM_DEF_RE.match(definition or "")
    if not m:
        return None
    file_path = m.group(1)
    line = int(m.group(2))

    from core.analysis.reachability import enclosing_function

    for fi in checklist.get("files", []):
        if not isinstance(fi, dict) or fi.get("path") != file_path:
            continue
        funcs = fi.get("items") or fi.get("functions") or []
        if not isinstance(funcs, list):
            return None
        items = [
            {**f, "line_start": f.get("line_start") or f.get("line")}
            for f in funcs if isinstance(f, dict)
        ]
        shim = {"files": [{"path": file_path, "items": items}]}
        fn = enclosing_function(shim, file_path, line)
        return fn.name if fn is not None else None
    return None


def _build_reverse_call_map(
    checklist: dict[str, Any],
) -> dict[str, list[dict[str, str]]]:
    """Build a map of function_name → list of callers from checklist call graphs.

    Each caller entry has {file, function, line}.
    """
    reverse: dict[str, list[dict[str, str]]] = {}

    for fi in checklist.get("files", []):
        cg = fi.get("call_graph")
        if not isinstance(cg, dict):
            continue
        for call in cg.get("calls", []):
            caller = call.get("caller") or "<module>"
            chain = call.get("chain", [])
            line = call.get("line", 0)
            if len(chain) == 1:
                callee = chain[0]
                reverse.setdefault(callee, []).append({
                    "file": fi.get("path", ""),
                    "function": caller,
                    "line": str(line),
                })
            elif len(chain) == 2 and chain[0] in ("self", "this"):
                callee = chain[1]
                reverse.setdefault(callee, []).append({
                    "file": fi.get("path", ""),
                    "function": caller,
                    "line": str(line),
                })

    return reverse


def _enrich_trace_with_siblings(
    trace_data: dict[str, Any],
    checklist: dict[str, Any],
) -> dict[str, Any]:
    """Add ``siblings`` field to each intermediate step in a flow trace.

    For each step that isn't the entry (the final sink step is
    processed too, and may receive advisory ``siblings``), resolves
    the function name and looks up other callers in the call graph.
    The caller that's already ON the trace is excluded.

    Modifies *trace_data* in place and returns it.
    """
    steps = trace_data.get("steps", [])
    if not steps:
        return trace_data

    reverse_map = _build_reverse_call_map(checklist)

    trace_functions: set[str] = set()
    for step in steps:
        defn = step.get("definition", "")
        fname = _function_name_from_step(step) or _resolve_function_from_checklist(
            defn, checklist,
        )
        if fname:
            trace_functions.add(fname)

    for step in steps:
        step_type = step.get("type", "")
        if step_type == "entry":
            continue

        defn = step.get("definition", "")
        func_name = _function_name_from_step(step) or _resolve_function_from_checklist(
            defn, checklist,
        )
        if not func_name:
            continue

        callers = reverse_map.get(func_name, [])
        siblings = [
            c for c in callers
            if c["function"] not in trace_functions
            and c["function"] != "<module>"
        ]

        if siblings:
            seen: set[tuple[str, str]] = set()
            deduped: list[dict[str, str]] = []
            for s in siblings:
                key = (s["file"], s["function"])
                if key not in seen:
                    seen.add(key)
                    deduped.append(s)
            step["siblings"] = deduped

    return trace_data


def enrich_all_traces(
    output_dir: str | Path,
    checklist: dict[str, Any],
) -> int:
    """Enrich all flow-trace-*.json files in *output_dir*.

    Returns the number of traces enriched.
    """
    from core.json import load_json, save_json

    out = Path(output_dir)
    count = 0
    for trace_path in sorted(out.glob("flow-trace-*.json")):
        data = load_json(trace_path, max_bytes=64 * 1024 * 1024)
        if data is None:
            logger.debug("skipping unreadable trace: %s", trace_path)
            continue

        enriched = _enrich_trace_with_siblings(data, checklist)
        # Atomic replace: the trace is rewritten in place while other
        # consumers (/diagram, the validate bridge) may read it — an
        # in-place write_text left a truncated JSON file visible on
        # crash or concurrent read.
        save_json(trace_path, enriched)
        count += 1
        n_siblings = sum(
            1 for s in enriched.get("steps", []) if s.get("siblings")
        )
        if n_siblings:
            logger.info(
                "trace widening: %s — %d steps with siblings",
                trace_path.name, n_siblings,
            )

    return count


def enrich_trace_with_assumption_filter(
    trace_data: dict[str, Any],
    checklist: dict[str, Any],
    assumptions: list[Any],
) -> dict[str, Any]:
    """Like ``enrich_trace_with_siblings`` but marks which siblings
    lack the enforcer from the relevant assumption.

    Each sibling gets an additional ``lacks_enforcer`` field when
    the caller doesn't invoke any of the assumption's ``enforced_by``
    functions.
    """
    trace_data = _enrich_trace_with_siblings(trace_data, checklist)

    enforcer_names: set[str] = set()
    for a in assumptions:
        enforced = getattr(a, "enforced_by", None) or []
        enforcer_names.update(enforced)

    if not enforcer_names:
        return trace_data

    forward_map = _build_forward_call_map(checklist)

    for step in trace_data.get("steps", []):
        siblings = step.get("siblings")
        if not siblings:
            continue
        for sibling in siblings:
            sfile = sibling.get("file", "")
            sfunc = sibling.get("function", "")
            callees = forward_map.get((sfile, sfunc), set())
            if not (callees & enforcer_names):
                sibling["lacks_enforcer"] = True

    return trace_data


def _build_forward_call_map(
    checklist: dict[str, Any],
) -> dict[tuple[str, str], set[str]]:
    """Build a map of (file, function) -> set of callee names."""
    forward: dict[tuple[str, str], set[str]] = {}

    for fi in checklist.get("files", []):
        cg = fi.get("call_graph")
        if not isinstance(cg, dict):
            continue
        for call in cg.get("calls", []):
            caller = call.get("caller") or "<module>"
            key = (fi.get("path", ""), caller)
            chain = call.get("chain", [])
            if len(chain) == 1:
                forward.setdefault(key, set()).add(chain[0])
            elif len(chain) == 2 and chain[0] in ("self", "this"):
                forward.setdefault(key, set()).add(chain[1])

    return forward
