"""Closure gate: no direct checklist.json JSON-load outside core.inventory.

The checklist accessors (``core.inventory.read_checklist`` /
``read_checklist_meta`` / ``iter_checklist_items`` /
``checklist_exists``) own three properties a bespoke load silently
drops: the writers' flock (torn-read safety against a concurrent
``update_checklist``), project-symlink resolution (read and write
sides pointed at the same inode), and the sharded ``checklist/``
layout with its integrity contract — a hand-rolled ``load_json(dir /
"checklist.json")`` reads NOTHING once a big target's inventory goes
sharded.

This census derives every call site from the runtime-source universe
(shared ``runtime_file_universe()`` derivation) and flags any JSON
loader call whose arguments carry the literal ``"checklist.json"`` —
or a local name assigned from an expression carrying it — outside
``core/inventory/``. An adjudicated exception carries an inline
justification marker on the call's first line::

    data = load_json(cl, ...)  # checklist-direct-read: <why>

There is deliberately NO allowlist file: the marker at the call site
is the adjudication record (same doctrine as
``test_load_json_budget_closure.py``).
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

from contextlib import nullcontext as _path_nullcontext
from unittest.mock import patch as _path_patch
import pytest as _path_pytest

with (_path_patch.object(sys, "path", sys.path.copy())
      if __name__ != "__main__" else _path_nullcontext()):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

    from runtime_universe import repo_root, runtime_file_universe  # noqa: E402

    _MARKER = "checklist-direct-read:"
    # The marker must carry an actual justification — a bare marker is a
    # rubber stamp, not an adjudication record.
    _MARKER_RE = re.compile(re.escape(_MARKER) + r"[ \t]*\S")

    _LITERAL = "checklist.json"

    #: JSON loader spellings (name or attribute form). ``load`` covers
    #: ``json.load``; the budgeted/unbounded variants cover core.json.
    _LOADER_NAMES = frozenset({
        "load_json",
        "load_json_with_comments",
        "load_json_unbounded",
        "load_json_bounded",
        "load",
        "loads",
    })

    #: The accessor home — the ONLY place direct checklist.json parsing
    #: lives (plus its own builder, which writes the artifact).
    _EXEMPT_PREFIX = "core/inventory/"




@_path_pytest.fixture(autouse=True)
def _scoped_helper_import_path(monkeypatch):
    """Keep lazy helper imports available without modifying borrowed path lists."""
    monkeypatch.setattr(sys, "path", sys.path.copy())
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))


def _call_name(node: ast.Call) -> str | None:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return None


def _contains_literal(node: ast.AST) -> bool:
    return any(
        isinstance(n, ast.Constant) and n.value == _LITERAL
        for n in ast.walk(node)
    )


def _census_offenders(rel: str, source: str) -> list[str]:
    """Direct checklist.json loader spellings lacking the marker."""
    if rel.startswith(_EXEMPT_PREFIX):
        return []
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    lines = source.splitlines()
    offenders: list[str] = []

    def _line_has_marker(lineno: int) -> bool:
        return _MARKER_RE.search(lines[lineno - 1]) is not None

    def _visit(node: ast.AST, tainted: frozenset[str]) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            # Fresh function scope: collect simple names assigned
            # from expressions carrying the literal (the
            # ``cl = d / "checklist.json"; load_json(cl)`` spelling).
            names: set[str] = set()
            for sub in ast.walk(node):
                if isinstance(sub, ast.Assign) and _contains_literal(
                        sub.value):
                    for tgt in sub.targets:
                        if isinstance(tgt, ast.Name):
                            names.add(tgt.id)
            tainted = frozenset(names)
        if isinstance(node, ast.Call):
            name = _call_name(node)
            if name in _LOADER_NAMES:
                args = list(node.args) + [
                    kw.value for kw in node.keywords
                ]
                direct = any(_contains_literal(a) for a in args)
                via_name = any(
                    isinstance(a, ast.Name) and a.id in tainted
                    for a in args
                )
                if (direct or via_name) and not _line_has_marker(
                        node.lineno):
                    offenders.append(
                        f"{rel}:{node.lineno}: {name}(...) reads "
                        "checklist.json directly"
                    )
        for child in ast.iter_child_nodes(node):
            _visit(child, tainted)

    _visit(tree, frozenset())
    return offenders


def test_no_direct_checklist_json_loads_outside_core_inventory() -> None:
    repo = repo_root()
    offenders: list[str] = []
    for path in runtime_file_universe(repo, include_dev_scripts=True):
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if _LITERAL not in source:
            continue
        rel = path.relative_to(repo).as_posix()
        offenders.extend(_census_offenders(rel, source))
    assert not offenders, (
        "direct checklist.json JSON-load outside core.inventory — "
        "route it through core.inventory.read_checklist / "
        "read_checklist_meta / iter_checklist_items (flock, symlink "
        "resolution, sharded layout), or adjudicate with an inline "
        f"'# {_MARKER} <why>' on the call's first line:\n"
        + "\n".join(offenders)
    )


class TestCensusMechanics:
    """The census's own failure directions, on planted sources."""

    def test_direct_literal_flagged(self):
        src = 'data = load_json(run / "checklist.json")\n'
        assert _census_offenders("core/audit/x.py", src)

    def test_attribute_loader_flagged(self):
        src = 'data = json.load(open(d / "checklist.json"))\n'
        assert _census_offenders("packages/x.py", src)

    def test_assigned_name_flagged(self):
        src = (
            "def f(d):\n"
            '    cl = d / "checklist.json"\n'
            "    return load_json(cl)\n"
        )
        assert _census_offenders("core/audit/x.py", src)

    def test_marker_with_justification_passes(self):
        src = (
            'data = load_json(d / "checklist.json")  '
            "# checklist-direct-read: run-local promote read, "
            "symlink-excluded\n"
        )
        assert _census_offenders("core/run/x.py", src) == []

    def test_bare_marker_flagged(self):
        src = (
            'data = load_json(d / "checklist.json")  '
            "# checklist-direct-read:\n"
        )
        assert _census_offenders("core/run/x.py", src)

    def test_core_inventory_exempt(self):
        src = 'data = load_json(d / "checklist.json")\n'
        assert _census_offenders("core/inventory/builder.py", src) == []

    def test_other_literals_not_flagged(self):
        src = (
            'a = load_json(d / "binary-checklist.json")\n'
            'b = load_json(d / "findings.json")\n'
            'c = save_json(d / "checklist.json", data)\n'
        )
        assert _census_offenders("core/audit/x.py", src) == []

    def test_accessor_reads_not_flagged(self):
        src = (
            "from core.inventory import read_checklist\n"
            "data = read_checklist(out_dir)\n"
        )
        assert _census_offenders("core/audit/x.py", src) == []

    def test_unparseable_source_skipped(self):
        assert _census_offenders("core/x.py", "def broken(:\n") == []


class TestCensusAnchorsLive:
    """Vacuity pins: the live census is only meaningful while its
    vocabulary still matches the tree. A rename of the checklist file,
    the accessor home, or the loader helpers would leave the census
    green with an EMPTY candidate set — these anchors redden instead,
    forcing the census vocabulary to follow the rename."""

    def test_checklist_literal_still_lives_in_core_inventory(self):
        repo = repo_root()
        home = repo / "core" / "inventory"
        assert home.is_dir(), "core/inventory moved — update the census"
        carriers = [
            p for p in runtime_file_universe(repo)
            if p.is_relative_to(home)
            and _LITERAL in p.read_text(encoding="utf-8", errors="replace")
        ]
        assert carriers, (
            f"no core/inventory module mentions {_LITERAL!r} — the "
            "checklist layout changed; retarget this census's literal"
        )

    def test_accessors_and_loaders_still_exist(self):
        repo = repo_root()
        accessors = (repo / "core" / "inventory" / "__init__.py").read_text(
            encoding="utf-8")
        for name in ("read_checklist", "read_checklist_meta",
                     "iter_checklist_items"):
            assert f"def {name}(" in accessors, (
                f"core.inventory.{name} gone — the failure message "
                "below routes offenders to a nonexistent accessor"
            )
        loaders = (repo / "core" / "json" / "utils.py").read_text(
            encoding="utf-8")
        bounded = (repo / "core" / "json" / "bounded.py").read_text(
            encoding="utf-8")
        for name in sorted(_LOADER_NAMES - {"load", "loads"}):
            assert (f"def {name}(" in loaders
                    or f"def {name}(" in bounded), (
                f"loader {name} no longer defined in core.json — "
                "the census vocabulary is stale"
            )
