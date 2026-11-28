"""
Diagram renderer: discovers JSON outputs in an /understand or /validate output
directory and produces a consolidated diagrams.md with all Mermaid charts.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from core.artifacts.provenance import provenance_of
from core.atomic_fs import write_text_atomically
from core.json import load_json as _load_json
from core.security.markdown_render import md_inline
from core.security.prompt_output_sanitise import sanitise_code, sanitise_string

from . import (
    attack_paths,
    attack_tree,
    context_map,
    findings_summary,
    flow_trace,
    graph_memory,
    hypotheses,
    edge_obligations,
)
from .envelope import unwrap_list
from .sanitize import detect_id_collisions, sanitize as _sanitize

_FLOW_TRACE_GLOB = "flow-trace-*.json"
_GRAPH_FILENAME = "raptor.graph.sqlite"


def _section(title: str, body: str, level: int = 2) -> str:
    # Headings are one line by contract; collapse whitespace so a
    # crafted title (trace name, forward-reachable entry label) cannot
    # inject extra heading/list lines below the real one.
    heading = "#" * level
    title = " ".join(str(title).split()).strip()
    return f"{heading} {title}\n\n{body}\n"


def _fence(diagram: str) -> str:
    """Defang a generated diagram string before embedding in ```mermaid.

    The generators label-sanitise via ``packages.diagram.sanitize``, but
    the renderer is the last hop before the string lands inside a
    markdown fence — ``sanitise_code`` neutralises embedded 3+ backtick
    runs (zero-width space after the second backtick) and escapes
    ANSI/BIDI/control bytes so a crafted JSON value that survived a
    generator cannot terminate the fence and spill live markdown.
    Benign Mermaid text (no backtick runs, printable chars) is unchanged.
    """
    return sanitise_code(str(diagram), max_chars=200_000)


def _err(exc: object) -> str:
    """One-line sanitised rendering of an exception for report prose."""
    return sanitise_string(" ".join(str(exc).split()), max_chars=300)


def _id_collision_warning(data: object) -> str:
    """Markdown warning when sanitized node IDs collapse distinct nodes.

    ``sanitize_id`` deterministically maps every non-``[A-Za-z0-9_-]``
    character to ``_``, so raw ids like ``foo!`` and ``foo?`` both
    render as the single Mermaid node ``foo_`` — structural information
    silently lost. Surface that next to the diagram so the operator
    knows which input ids in attack-tree.json need disambiguation.
    Raw ids are LLM-derived (untrusted); they go through the label
    sanitizer before landing in report prose.
    """
    if not isinstance(data, dict):
        return ""
    raw_ids = [
        n.get("id", "?") for n in data.get("nodes", [])
        if isinstance(n, dict)
    ]
    root = data.get("root")
    if root is not None:
        raw_ids.append(root)
    collisions = detect_id_collisions(raw_ids)
    if not collisions:
        return ""
    # md_inline, not the Mermaid label sanitizer: this text lands on a
    # MARKDOWN line, where an embedded backtick closes the wrapping
    # `…` span and the tail renders live (image autofetch included).
    # md_inline entity-escapes backticks/pipes and strips autofetch
    # markup; the sanitized id is already [A-Za-z0-9_-]-only.
    shown = "; ".join(
        "%s → `%s`" % (
            ", ".join(
                f"`{md_inline(r, max_chars=40)}`" for r in sorted(set(raws))
            ),
            sanitized,
        )
        for sanitized, raws in collisions[:5]
    )
    more = "" if len(collisions) <= 5 else f" (+{len(collisions) - 5} more)"
    return (
        f"\n\n> Warning: {len(collisions)} node-ID collision(s) after "
        f"sanitization — distinct source nodes render as one Mermaid "
        f"node: {shown}{more}. Rename the colliding ids in "
        f"`attack-tree.json` to disambiguate."
    )


def _provenance_note(data: object) -> str:
    """Render the artifact's provenance stamp as a source annotation.

    Visibility plumbing only (docs/security.md I2-(b)): when the writer
    stamped the artifact untrusted, say so next to the diagram. Legacy
    artifacts (no stamp) render exactly as before.
    """
    prov = provenance_of(data)
    if prov["legacy"] or not prov["untrusted"]:
        return ""
    generator = sanitise_string(
        " ".join(str(prov["generator"]).split()), max_chars=60,
    ).replace("`", "\\`")
    return (
        f"\n\n_Provenance: LLM-derived content (untrusted), generator "
        f"`{generator}` — verify against source before acting._"
    )


def _derive_directory_target(out_dir: Path) -> str | None:
    """Derive the run directory's analysis target, honestly.

    The ``target_path`` sealed into ``.raptor-run.json`` at start_run
    is authoritative. ``checklist.json``'s ``target_path`` is written
    by analysis stages into the run dir — an artifact-derived value is
    a HINT that can drift or be tampered with, so it is corroborated
    against the sealed record when one exists, then existence-gated:
    the value must resolve to an existing directory before use, and it
    is used only to SCOPE a graph read, never to author output.
    Returns None when no trustworthy target can be derived.
    """
    from core.run.metadata import corroborate_target_path, load_run_metadata

    meta = load_run_metadata(out_dir) or {}
    candidate = meta.get("target_path")
    if not (isinstance(candidate, str) and candidate):
        # Meta accessor: sharded checklists answer target_path from
        # the index manifest without loading the file inventory.
        from core.inventory import read_checklist_meta
        candidate = read_checklist_meta(out_dir).get("target_path")
        if not (isinstance(candidate, str) and candidate):
            return None
        if corroborate_target_path(out_dir, candidate):
            return None  # artifact value contradicts the sealed record
    try:
        resolved = Path(candidate).resolve()
        if not resolved.is_dir():
            return None
    except OSError:
        return None
    return str(resolved)


def _served_target_matches(served: object, wanted: str) -> bool:
    """True when the graph snapshot's target is the derived target.

    ``build_context_map`` falls back to the latest ANY-target snapshot
    when the requested target has none, so the served ``meta.target``
    must be checked against what this directory is actually about.
    """
    if not isinstance(served, str) or not served:
        return False
    try:
        return Path(served).resolve() == Path(wanted).resolve()
    except OSError:
        return False


def _graph_path_for_directory(out_dir: Path, target: str | None) -> Path | None:
    direct = out_dir / "graph" / _GRAPH_FILENAME
    if direct.exists():
        return direct

    if not target:
        return None

    from core.understand_graph import graph_path_for_run

    graph_path = graph_path_for_run(out_dir, target)
    return graph_path if graph_path.exists() else None


def render_directory(out_dir: Path, target: str | None = None, *, artifact_loader=None,
                     allow_graph_fallback: bool = True,
                     source_observer: Callable[[Path], None] | None = None) -> str:
    out_dir = Path(out_dir)
    native_loader = artifact_loader or _load_json
    def load_artifact(path):
        if source_observer is not None:
            source_observer(Path(path))
        return native_loader(path)
    sections: list[str] = []

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    # Shared inline escaping keeps operator labels inside the heading slot,
    # including backticks, control bytes and autofetch markup.
    safe_target = md_inline(target or "")
    target_str = f" for `{safe_target}`" if target else ""
    sections.append(f"# Security Diagrams{target_str}\n\n_Generated {now}_\n")

    # --- Findings summary pies (exec summary, shown first) ---
    findings_path = out_dir / "findings.json"
    orch_path_early = out_dir / "orchestrated_report.json"
    summary_findings = None
    # Shape-guard every element: these artifacts may be partially
    # written or drifted, and a non-dict entry would raise out of
    # render_directory() before the per-section try/except degradation
    # every other block gets.
    if findings_path.exists():
        fdata = load_artifact(findings_path)
        if fdata and isinstance(fdata, dict):
            f_list = fdata.get("findings")
            if isinstance(f_list, list):
                summary_findings = [r for r in f_list if isinstance(r, dict)]
    elif orch_path_early.exists():
        odata = load_artifact(orch_path_early)
        if odata and isinstance(odata, dict):
            results = odata.get("results")
            if isinstance(results, list):
                summary_findings = [
                    r for r in results
                    if isinstance(r, dict) and "is_true_positive" in r
                ]

    if summary_findings and len(summary_findings) >= 2:
        try:
            verdict = findings_summary.generate_verdict_pie(summary_findings)
            vtype = findings_summary.generate_type_pie(summary_findings)
            severity = findings_summary.generate_severity_pie(summary_findings)
            body = (
                f"```mermaid\n{_fence(verdict)}\n```\n\n"
                f"```mermaid\n{_fence(vtype)}\n```\n\n"
                f"```mermaid\n{_fence(severity)}\n```"
            )
            sections.append(_section("Findings Summary", body))
        except Exception as exc:  # noqa: BLE001
            sections.append(_section("Findings Summary", f"> Could not render: {_err(exc)}"))

    # --- Context map / graph memory / attack surface ---
    context_map_rendered = False
    for fname, title in [
        ("context-map.json", "Context Map, Entry Points, Trust Boundaries, Sinks"),
        ("context-map.graph.json", "Context Map from Graph Memory"),
        ("attack-surface.json", "Attack Surface (Stage B)"),
    ]:
        fpath = out_dir / fname
        if not fpath.exists():
            continue
        try:
            data = load_artifact(fpath)
            if data is None:
                msg = "failed to parse JSON"
                raise ValueError(msg)
            if isinstance(data, dict) and "meta" not in data and target:
                data = dict(data)
                data["meta"] = {"target": target}
            diagram = context_map.generate(data)
            body = (f"_Source: `{fname}`_{_provenance_note(data)}"
                    f"\n\n```mermaid\n{_fence(diagram)}\n```")
            sections.append(_section(title, body))
            if fname.startswith("context-map"):
                context_map_rendered = True
            # Per-entry forward-reachable diagrams (substrate-derived
            # call closure from /understand --map's MAP-5b step).
            # Only fires for context-map.json today; attack-surface.json
            # uses a different shape but the helper safely returns []
            # when no entry has forward_reachable.
            try:
                fr_blocks = context_map.generate_forward_reachable_blocks(
                    data,
                )
            except Exception as exc:  # noqa: BLE001
                fr_blocks = []
                sections.append(_section(
                    f"{title} — Forward Reachability",
                    f"> Could not render forward-reachable blocks: {_err(exc)}",
                ))
            if fr_blocks:
                sub_sections: list[str] = []
                for sub_title, sub_diagram in fr_blocks:
                    # The block title carries entry-point id + host
                    # strings from context-map.json — same provenance
                    # as the flow-trace headings below, so it gets the
                    # same md_inline pass (headings are live markdown:
                    # image/link markup would otherwise survive into
                    # an autofetch lane).
                    sub_sections.append(_section(
                        md_inline(sub_title),
                        f"```mermaid\n{_fence(sub_diagram)}\n```",
                        level=3,
                    ))
                sections.append(_section(
                    f"{title} — Forward Reachability per Entry Point",
                    "_Source: `" + fname + "` (`forward_reachable` "
                    "field per entry, populated by "
                    "`raptor-enrich-context-map-callgraph`)_\n\n"
                    + "\n".join(sub_sections),
                ))
        except Exception as exc:  # noqa: BLE001
            sections.append(_section(title, f"> Could not render `{fname}`: {_err(exc)}"))

    if not context_map_rendered and allow_graph_fallback:
        try:
            from core.understand_graph import build_context_map
            # The persistent graph serves whichever snapshot matches
            # the requested target — and the latest ANY-target snapshot
            # when none does. Without a trustworthy target for this
            # directory, that is an any-target answer (possibly another
            # codebase), so the fallback section is not served at all.
            graph_target = _derive_directory_target(out_dir)
            graph_path = (_graph_path_for_directory(out_dir, graph_target)
                          if graph_target else None)
            if graph_target and graph_path and graph_path.exists():
                if source_observer is not None:
                    source_observer(graph_path)
                data, stale = build_context_map(graph_path, graph_target)
                if data and _served_target_matches(
                        (data.get("meta") or {}).get("target"),
                        graph_target):
                    diagram = context_map.generate(data)
                    stale_note = (
                        f"\n\n_Stale files excluded: {len(stale)}_"
                        if stale else ""
                    )
                    body = (
                        f"_Source: `{graph_path}` (persistent /understand graph)_"
                        f"{stale_note}\n\n```mermaid\n{_fence(diagram)}\n```"
                    )
                    sections.append(_section(
                        "Context Map from Graph Memory",
                        body,
                    ))
        except Exception as exc:  # noqa: BLE001
            sections.append(_section(
                "Context Map from Graph Memory",
                f"> Could not render graph memory: {_err(exc)}",
            ))

    # --- Edge obligations (--edges) ---
    eo_path = out_dir / "edge-obligations.json"
    if eo_path.exists():
        try:
            data = load_artifact(eo_path)
            if data is None:
                msg = "failed to parse JSON"
                raise ValueError(msg)
            diagram = edge_obligations.generate(data)
            body = (f"_Source: `edge-obligations.json`_"
                    f"{_provenance_note(data)}\n\n"
                    f"```mermaid\n{_fence(diagram)}\n```")
            sections.append(_section(
                "Edge Obligations (tier-1 solid, tier-2 dashed)", body))
        except Exception as exc:  # noqa: BLE001
            sections.append(_section(
                "Edge Obligations",
                f"> Could not render `edge-obligations.json`: {_err(exc)}"))

    # --- Flow traces ---
    trace_files = sorted(out_dir.glob(_FLOW_TRACE_GLOB))
    if trace_files:
        trace_sections: list[str] = []
        for tf in trace_files:
            try:
                data = load_artifact(tf)
                if data is None:
                    msg = "failed to parse JSON"
                    raise ValueError(msg)
                # `id` / `name` come raw from the flow-trace JSON; route them
                # through the shared sanitizer so a crafted value can't break
                # the heading out of its line or the markdown structure, then
                # through md_inline for the heading's OWN context (a heading
                # is markdown, not a Mermaid label: backticks and image
                # markup are live there and the label sanitizer leaves both).
                raw_id = data.get("id", tf.stem)
                trace_id = _sanitize(raw_id)
                name = _sanitize(data.get("name", raw_id))
                diagram = flow_trace.generate(data)
                # tf.name is an on-disk file name from the run dir —
                # same slot as the error path below: a backtick in the
                # name closes the wrapping code span (the tail renders
                # as live markdown) and ESC bytes ride into diagrams.md
                # raw, so md_inline it here too.
                body = (f"_Source: `{md_inline(tf.name)}`_{_provenance_note(data)}"
                        f"\n\n```mermaid\n{_fence(diagram)}\n```")
                heading = md_inline(f"{trace_id}: {name}")
                trace_sections.append(_section(heading, body, level=3))
            except Exception as exc:  # noqa: BLE001
                # tf.stem / tf.name are on-disk file names from the
                # run dir — md_inline both: the heading is live
                # markdown, and in the body a backtick in the name
                # would close the wrapping code span (the tail then
                # renders as live markdown) while ESC bytes would
                # ride into diagrams.md raw.
                trace_sections.append(_section(md_inline(tf.stem), f"> Could not render `{md_inline(tf.name)}`: {_err(exc)}", level=3))
        sections.append(_section("Data Flow Traces", "\n".join(trace_sections)))

    # --- Attack tree (with companion files for enrichment) ---
    tree_path = out_dir / "attack-tree.json"
    if tree_path.exists():
        try:
            data = load_artifact(tree_path)
            if data is None:
                msg = "failed to parse JSON"
                raise ValueError(msg)

            # Load companion files for cross-referencing
            ap_data = _load_optional_list(out_dir / "attack-paths.json", loader=load_artifact)
            disproven_data = _load_disproven(out_dir / "disproven.json", loader=load_artifact)
            hyp_data = _load_optional_list(out_dir / "hypotheses.json", loader=load_artifact)

            enriched = any([ap_data, disproven_data, hyp_data])
            note = " _(enriched with proximity scores and disproven reasons)_" if enriched else ""

            diagram = attack_tree.generate(
                data,
                attack_paths=ap_data,
                disproven=disproven_data,
                hypotheses=hyp_data,
            )
            body = (f"_Source: `attack-tree.json`_{note}{_provenance_note(data)}"
                    f"\n\n```mermaid\n{_fence(diagram)}\n```"
                    f"{_id_collision_warning(data)}")
            sections.append(_section("Attack Tree", body))
        except Exception as exc:  # noqa: BLE001
            sections.append(_section("Attack Tree", f"> Could not render `attack-tree.json`: {_err(exc)}"))

    # --- Hypotheses (separate evidence-chain diagram) ---
    hyp_path = out_dir / "hypotheses.json"
    if hyp_path.exists():
        try:
            raw = load_artifact(hyp_path)
            if raw is None:
                msg = "failed to parse JSON"
                raise ValueError(msg)
            hyp_list = raw if isinstance(raw, list) else raw.get("hypotheses", [])
            if hyp_list:
                diagram = hypotheses.generate(hyp_list)
                body = (f"_Source: `hypotheses.json`_{_provenance_note(raw)}"
                        f"\n\n```mermaid\n{_fence(diagram)}\n```")
                sections.append(_section("Hypotheses — Evidence Chain", body))
        except Exception as exc:  # noqa: BLE001
            sections.append(_section("Hypotheses — Evidence Chain", f"> Could not render `hypotheses.json`: {_err(exc)}"))

    # --- Graph-priority paths (Stage 0 graph handoff) ---
    graph_paths_path = out_dir / "graph-priority-paths.json"
    if graph_paths_path.exists():
        try:
            data = load_artifact(graph_paths_path)
            if data is None:
                msg = "failed to parse JSON"
                raise ValueError(msg)
            # Provenance from the artifact as loaded (bare stamped
            # list, or a stamped dict envelope) — computed before the
            # unwrap discards the envelope, and re-checked on the
            # payload when the envelope itself carries no stamp.
            prov_note = _provenance_note(data)
            if isinstance(data, dict):
                # Shared envelope discipline (see envelope.py): the
                # previous or-chain accepted a truthy non-list `paths`
                # value and silently dropped the section.
                data = unwrap_list(
                    data, keys=("paths", "graph_paths", "items"),
                ) or []
                if not prov_note:
                    prov_note = _provenance_note(data)
            if isinstance(data, list):
                diagram = graph_memory.generate_priority_paths(data)
                body = (f"_Source: `graph-priority-paths.json`_{prov_note}"
                        f"\n\n```mermaid\n{_fence(diagram)}\n```")
                sections.append(_section("Graph Priority Paths", body))
        except Exception as exc:  # noqa: BLE001
            sections.append(_section("Graph Priority Paths", f"> Could not render `graph-priority-paths.json`: {_err(exc)}"))

    # --- Attack paths ---
    paths_path = out_dir / "attack-paths.json"
    if paths_path.exists():
        try:
            data = load_artifact(paths_path)
            if data is None:
                msg = "failed to parse JSON"
                raise ValueError(msg)
            prov_note = _provenance_note(data)
            data = unwrap_list(data, keys=("paths", "attack_paths"))
            if isinstance(data, list) and data:
                body = (f"_Source: `attack-paths.json`_{prov_note}\n\n"
                        + attack_paths.generate(data))
                sections.append(_section("Attack Paths", body))
        except Exception as exc:  # noqa: BLE001
            sections.append(_section("Attack Paths", f"> Could not render `attack-paths.json`: {_err(exc)}"))

    # --- Graph diff output ---
    for diff_name in ("graph-diff.json", "understand-graph-diff.json"):
        diff_path = out_dir / diff_name
        if not diff_path.exists():
            continue
        try:
            data = load_artifact(diff_path)
            if data is None:
                msg = "failed to parse JSON"
                raise ValueError(msg)
            if isinstance(data, dict):
                diagram = graph_memory.generate_diff(data)
                body = (f"_Source: `{diff_name}`_{_provenance_note(data)}"
                        f"\n\n```mermaid\n{_fence(diagram)}\n```")
                sections.append(_section("Graph Snapshot Diff", body))
        except Exception as exc:  # noqa: BLE001
            sections.append(_section("Graph Snapshot Diff", f"> Could not render `{diff_name}`: {_err(exc)}"))

    if len(sections) <= 1:
        sections.append("> No renderable JSON outputs found in this directory.\n")

    return "\n".join(sections)


def _load_optional_list(path: Path, *, loader=None) -> list | None:
    """Load a JSON file that contains a list, either bare or in a dict envelope.

    Handles bare lists ([...]) and dict envelopes. Envelopes are
    unwrapped by KNOWN payload key first; a positional
    first-list-value fallback is accepted only when the dict carries
    exactly ONE list — with several, "whichever list comes first" can
    silently return a metadata array instead of the payload.
    Returns None if the file is missing, unreadable, or no list can
    be found.
    """
    data = (loader or _load_json)(path)
    if data is None:
        return None
    return unwrap_list(data, keys=("paths", "attack_paths", "hypotheses"))


def _load_disproven(path: Path, *, loader=None) -> list | None:
    """Load disproven.json — unwraps the {'disproven': [...]} envelope
    through the shared discipline (single-list fallback included)."""
    data = (loader or _load_json)(path)
    if data is None:
        return None
    return unwrap_list(data, keys=("disproven",))


def render_and_write(out_dir: Path, target: str | None = None, *,
                     source_observer: Callable[[Path], None] | None = None,
                     rendered_observer: Callable[[str], None] | None = None) -> Path:
    if source_observer is None:
        content = render_directory(out_dir, target)
    else:
        content = render_directory(out_dir, target, source_observer=source_observer)
    if rendered_observer is not None:
        rendered_observer(content)
    output_path = out_dir / "diagrams.md"
    # Atomic: diagrams.md is re-rendered and consumed by other tools —
    # a crash mid-write left a half-written report in place.
    write_text_atomically(output_path, content)
    return output_path
