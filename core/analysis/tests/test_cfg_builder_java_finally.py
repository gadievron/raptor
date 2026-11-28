"""``finally`` wiring in the Java CFG builder.

A ``finally`` block runs on EVERY completion of the try region —
normal fall-through, a thrown exception, and abrupt ``return`` /
``break`` / ``continue``. Modelling only the normal-completion tails
makes any statement inside ``finally`` a false cut vertex: a sanitizer
there appears to dominate the sink even though an exception thrown
before the sanitizing assignment skips it (the false-suppression
direction). These pins hold the abrupt-completion edges in place and
keep the normal path intact.
"""
from __future__ import annotations

import pytest

pytest.importorskip("tree_sitter_java")

from core.analysis.cfg_builder_java import build_java_intraproc_cfg  # noqa: E402


def _cfg(body: str, *,
         params: str = "String x, java.io.PrintWriter out",
         name: str = "handle"):
    src = ("public class T {\n"
           f"    public void {name}({params}) {{\n"
           f"{body}    }}\n}}\n")
    return build_java_intraproc_cfg(src, name), src


def _node(cfg, prefix: str):
    hits = [n for n in cfg.nodes() if n.label.startswith(prefix)]
    assert hits, f"no node labelled {prefix!r}"
    return hits[0]


def _simple_paths(cfg, dest):
    """All simple paths entry→dest (small fixture CFGs only)."""
    paths: list[list] = []

    def dfs(node, path, seen):
        if node is dest:
            paths.append(list(path))
            return
        for s in cfg.successors(node):
            if s in seen:
                continue
            seen.add(s)
            path.append(s)
            dfs(s, path, seen)
            path.pop()
            seen.discard(s)

    dfs(cfg.entry, [cfg.entry], {cfg.entry})
    return paths


class TestExceptionalEntryIntoFinally:
    def test_throw_before_sanitize_reaches_finally_sink(self):
        # risky() can throw BEFORE x = clean(x) runs; the finally
        # sink(x) still executes. A path entry→sink avoiding clean(x)
        # must exist, or clean(x) is a false cut vertex.
        cfg, _ = _cfg(
            "        try {\n"
            "            risky();\n"
            "            x = clean(x);\n"
            "        } finally {\n"
            "            sink(x);\n"
            "        }\n")
        assert cfg is not None
        sink = _node(cfg, "sink")
        clean = _node(cfg, "x = clean")
        paths = _simple_paths(cfg, sink)
        assert paths, "finally body unreachable"
        assert any(clean not in p for p in paths), (
            "no exceptional path into finally bypasses the sanitizer "
            "— finally wired only from normal-completion tails")

    def test_normal_completion_still_flows_through_finally(self):
        # The pre-existing behavior must survive: the normal path
        # try-tail → finally → following statement stays connected.
        cfg, _ = _cfg(
            "        try {\n"
            "            x = clean(x);\n"
            "        } finally {\n"
            "            audit(x);\n"
            "        }\n"
            "        out.println(x);\n")
        assert cfg is not None
        println = _node(cfg, "out.println")
        clean = _node(cfg, "x = clean")
        audit = _node(cfg, "audit")
        paths = _simple_paths(cfg, println)
        assert any(clean in p and audit in p for p in paths), (
            "normal completion no longer threads try → finally → join")


class TestAbruptCompletionRoutesThroughFinally:
    def test_return_in_try_still_runs_finally(self):
        # `return` inside try transfers to exit, but finally runs
        # first: the finally body must be reachable even though the
        # try tail never falls through.
        cfg, _ = _cfg(
            "        try {\n"
            "            if (x.isEmpty()) { return; }\n"
            "            x = clean(x);\n"
            "        } finally {\n"
            "            sink(x);\n"
            "        }\n")
        assert cfg is not None
        sink = _node(cfg, "sink")
        clean = _node(cfg, "x = clean")
        paths = _simple_paths(cfg, sink)
        assert any(clean not in p for p in paths), (
            "return-through-finally path missing: the un-sanitized "
            "early return never reaches the finally sink")

    def test_break_in_try_reaches_jump_target_via_finally(self):
        # `break` inside try/finally: control reaches the loop's join
        # THROUGH the finally block, so the post-loop statement must
        # be reachable on a path containing the finally body. A
        # standard `for` loop is used because its break target is a
        # distinct for-join node (while/enhanced-for route break
        # through the header, which a simple-path walk cannot revisit).
        cfg, _ = _cfg(
            "        for (int i = 0; i < 3; i++) {\n"
            "            try {\n"
            "                break;\n"
            "            } finally {\n"
            "                sink(x);\n"
            "            }\n"
            "        }\n"
            "        out.println(x);\n")
        assert cfg is not None
        println = _node(cfg, "out.println")
        sink = _node(cfg, "sink")
        paths = _simple_paths(cfg, println)
        assert any(sink in p for p in paths), (
            "break bypasses finally: no entry→post-loop path runs "
            "the finally body")
