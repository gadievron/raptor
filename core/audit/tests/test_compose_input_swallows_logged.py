"""Compose-input feeders must not swallow failures silently.

The weakness-inventory and journal-index builders feed seam-bundle /
composition inputs that downstream stages consume as COMPLETE. A
pass-only exception handler around them detaches later-stage oddities
from the swallowed origin: the run proceeds on partially-populated
inputs with no log line to tie the symptoms back. This locks the
contract structurally: any try block that calls these feeders must log
in its handlers, never pass-only.
"""

from __future__ import annotations

import ast
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]

# Feeder calls whose results are consumed-as-complete downstream.
_COMPOSE_FEEDERS = {"build_weakness_inventory", "load_entries"}

_AUDIT_MODULES = (
    "core/audit/orchestrator.py",
    "core/audit/discovery.py",
)


def _called_names(nodes: list[ast.stmt]) -> set[str]:
    names: set[str] = set()
    for stmt in nodes:
        for sub in ast.walk(stmt):
            if isinstance(sub, ast.Call):
                func = sub.func
                if isinstance(func, ast.Name):
                    names.add(func.id)
                elif isinstance(func, ast.Attribute):
                    names.add(func.attr)
    return names


def test_compose_feeder_swallows_are_logged_not_pass_only() -> None:
    offenders: list[str] = []
    for rel in _AUDIT_MODULES:
        path = REPO_ROOT / rel
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Try):
                continue
            if not (_COMPOSE_FEEDERS & _called_names(node.body)):
                continue
            for handler in node.handlers:
                if len(handler.body) == 1 and isinstance(
                        handler.body[0], ast.Pass):
                    offenders.append(f"{rel}:{handler.lineno}")
    assert not offenders, (
        "pass-only exception handler(s) around compose-input feeders "
        f"(must log the swallowed origin): {offenders}"
    )


def test_discovery_has_no_exception_tuple_smell() -> None:
    """`except (ImportError, Exception)` — Exception subsumes the
    tuple; the collapsed form must not regrow."""
    path = REPO_ROOT / "core/audit/discovery.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.ExceptHandler):
            continue
        if isinstance(node.type, ast.Tuple):
            names = {
                e.id for e in node.type.elts if isinstance(e, ast.Name)
            }
            assert "Exception" not in names, (
                f"core/audit/discovery.py:{node.lineno}: Exception in a "
                "tuple handler subsumes its siblings — catch Exception "
                "alone"
            )
