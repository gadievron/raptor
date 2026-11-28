"""Operator diagram rendering; native output and optional portable companions."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys
from typing import Sequence

from core.reporting.options import add_report_arguments, options_from_args
from core.security.log_sanitisation import sanitise_for_terminal


_MAX_CAPTURE_SOURCES = 1000

_USAGE = "Usage: raptor-render-diagrams <output_dir> [--target <name>] [--force] [--stdout] [--report-format FORMAT] [--report-output PATH] [--no-report]"


def _maybe_write_graph_diff(out_dir: Path, target: str | None) -> None:
    """Materialise graph-diff.json for the renderer when it is absent.

    The renderer has always known how to draw a graph snapshot diff,
    but the only producer was an operator hand-piping
    ``raptor-graph-query --diff`` output into the run directory.  When
    the run's graph holds two comparable snapshots, write the same
    payload here so /diagram surfaces the drift without manual piping.
    An existing file (e.g. an operator-chosen base/head pair) is never
    overwritten, and a non-diffable graph (absent, or fewer than two
    snapshots) writes nothing.  Best-effort: a failure here degrades to
    the pre-existing no-diff rendering.
    """
    diff_path = out_dir / "graph-diff.json"
    if diff_path.exists():
        return
    try:
        from core.json import save_json
        from core.project.project import _projects_dir
        from core.understand_graph import graph_diff
        from core.understand_graph.store import (
            GRAPH_FILENAME,
            graph_path_for_run,
        )

        if _projects_dir().is_dir():
            db_path = graph_path_for_run(out_dir, target)
        else:
            # No project registry on this host: the only possible graph
            # is the run-local one, and resolving through
            # ProjectManager would CREATE the registry dir as a side
            # effect — a diagram render must not mint operator state.
            db_path = out_dir / "graph" / GRAPH_FILENAME
        if not Path(db_path).exists():
            return
        payload = graph_diff(db_path, target)
        if not (isinstance(payload, dict)
                and payload.get("is_diffable") is True):
            return
        save_json(diff_path, payload)
    except Exception:  # noqa: BLE001 — diff materialisation is additive to the render
        import logging
        logging.getLogger(__name__).debug(
            "graph-diff materialisation failed", exc_info=True)


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print(_USAGE, file=sys.stderr)
        return 1
    if argv[0] in ("-h", "--help"):
        print(_USAGE)
        return 0
    out_dir = Path(argv[0])
    force = "--force" in argv
    stdout = "--stdout" in argv
    target = None
    if "--target" in argv:
        idx = argv.index("--target")
        if idx + 1 >= len(argv):
            print("ERROR: --target requires a value (e.g. --target my-app)", file=sys.stderr)
            return 1
        target = argv[idx + 1]
        if target.startswith("--"):
            print(f"ERROR: --target value {sanitise_for_terminal(repr(target), max_len=300)} looks like a flag; --target requires a non-flag value", file=sys.stderr)
            return 1
    parser = argparse.ArgumentParser(prog="raptor-render-diagrams", add_help=False)
    add_report_arguments(parser)
    report_args, _ = parser.parse_known_args(argv[1:])
    report_args._report_options = options_from_args(report_args, parser)
    if not out_dir.exists():
        print(f"ERROR: directory not found: {sanitise_for_terminal(str(out_dir))}", file=sys.stderr)
        return 1
    default_out = out_dir / "diagrams.md"
    if default_out.exists() and not force and not stdout:
        print(f"ERROR: {sanitise_for_terminal(str(default_out))} already exists. Pass --force to overwrite.", file=sys.stderr)
        return 1
    if not stdout:
        # --stdout is the read-only display mode; only the writing mode
        # (which already creates diagrams.md here) materialises inputs.
        _maybe_write_graph_diff(out_dir, target)
    try:
        from .renderer import render_and_write, render_directory
        selected = bool(report_args.report_format or report_args.report_output)
        sources: list[Path] = []
        seen_sources: set[Path] = set()
        report_args._source_capture_complete = True
        def capture_source(path: Path) -> None:
            if path in seen_sources:
                return
            if len(sources) >= _MAX_CAPTURE_SOURCES:
                report_args._source_capture_complete = False
                return
            seen_sources.add(path)
            sources.append(path)
        captured: list[str] = []
        if stdout:
            if selected:
                content = render_directory(out_dir, target=target, source_observer=capture_source)
            else:
                content = render_directory(out_dir, target=target)
            captured.append(content)
            print(content, end="")
        else:
            if selected:
                output = render_and_write(out_dir, target=target, source_observer=capture_source, rendered_observer=captured.append)
            else:
                output = render_and_write(out_dir, target=target, rendered_observer=captured.append)
            print(f"Diagrams: {sanitise_for_terminal(str(output))}")
    except Exception as exc:  # native renderer failures retain the existing CLI status
        print(f"Diagram error: {sanitise_for_terminal(str(exc))}", file=sys.stderr)
        return 1
    diagram_count = captured[0].count("```mermaid\n") if captured else None
    if not selected and diagram_count is not None:
        print(f"Diagrams rendered: {diagram_count}", file=sys.stderr)
    from .cli_reporting import complete_diagram_report
    result = complete_diagram_report(report_args, captured[0] if captured else None, out_dir, target, sources)
    if selected and result is None and diagram_count is not None:
        print(f"Diagrams rendered: {diagram_count}", file=sys.stderr)
    return 0
