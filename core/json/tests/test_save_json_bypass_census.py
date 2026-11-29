"""Census: runtime JSON artifact writes go through ``save_json``.

Handing ``json.dumps(...)`` output straight to the atomic-write
primitives silently loses what the shared helper owns on top of the
same substrate: non-finite-float rejection (a bare ``NaN`` serialises
fine and then fails ``load_json`` at read time) and Path/datetime
stringification. The drift class kept returning one site at a time
(checkpoint sidecars, token maps, composition leads, staged configs),
so the census walks the runtime trees and flags every
``write_text_atomically`` / ``write_bytes_atomically`` call that
inlines a ``json.dumps`` argument. Deliberate byte contracts are
unaffected: canonical-bytes writers use ``dumps_canonical``, which
this census does not match.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

# core/json/tests → core/json → core → repo root. Anchored to this
# file, not RAPTOR_DIR, so the census inspects its own worktree.
REPO = Path(__file__).resolve().parents[3]

RUNTIME_TREES = ("core", "packages", "libexec", "plugins", "engine")

_WRITERS = {"write_text_atomically", "write_bytes_atomically"}

# Adjudicated bypasses (file → reason). Each is a shape save_json
# cannot express — never a convenience shortcut. A new entry needs the
# same standard: name the contract that forbids save_json.
_EXEMPT: dict[str, str] = {
    # matches.jsonl: a whole-file-ATOMIC JSONL snapshot (one
    # json.dumps per line inside a join). save_json writes a single
    # JSON document, and core/json/jsonl.py owns incremental appends,
    # not atomic whole-file snapshots.
    "packages/checker_synthesis/replay_sweep.py":
        "atomic whole-file JSONL snapshot",
}


def _callee_name(node: ast.Call) -> str:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _is_json_dumps(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "dumps"
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "json"
    )


def _offenders() -> tuple[list[str], int]:
    offenders: list[str] = []
    scanned = 0
    for tree_name in RUNTIME_TREES:
        root = REPO / tree_name
        if not root.is_dir():
            continue
        for f in sorted(root.rglob("*.py")):
            rel = f.relative_to(REPO).as_posix()
            if "/tests/" in f"/{rel}" or f.name.startswith("test_"):
                continue
            try:
                tree = ast.parse(f.read_text(encoding="utf-8"))
            except (SyntaxError, UnicodeDecodeError):
                continue
            scanned += 1
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                if _callee_name(node) not in _WRITERS:
                    continue
                arg_nodes = list(node.args) + [
                    kw.value for kw in node.keywords
                ]
                if any(
                    _is_json_dumps(sub)
                    for arg in arg_nodes
                    for sub in ast.walk(arg)
                ):
                    offenders.append(f"{rel}:{node.lineno}")
    return offenders, scanned


class TestSaveJsonBypassCensus:
    # This full-tree AST census runs in the nightly tier; focused controls stay fast.
    @pytest.mark.slow
    def test_no_inline_json_dumps_into_atomic_writers(self):
        hits, scanned = _offenders()
        offenders = [
            h for h in hits if h.rsplit(":", 1)[0] not in _EXEMPT
        ]
        assert offenders == [], (
            "json.dumps output handed straight to an atomic-write "
            "primitive — use core.json.save_json (same substrate, plus "
            "non-finite-float rejection and Path/datetime handling); "
            "byte-contract lanes use dumps_canonical:\n"
            + "\n".join(offenders)
        )
        # Non-vacuity: the walker really visited the runtime trees.
        assert scanned > 200, f"census scanned only {scanned} files"
        # Stale-exemption direction: every exempt file still carries
        # the adjudicated pattern — otherwise drop the entry.
        hit_files = {h.rsplit(":", 1)[0] for h in hits}
        stale = sorted(set(_EXEMPT) - hit_files)
        assert stale == [], f"stale census exemptions: {stale}"
