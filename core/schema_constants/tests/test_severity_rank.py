"""Tests for the shared severity ranking (:func:`severity_rank`) and
the drift census that keeps per-consumer severity-rank tables (which
drifted into a ``none``-above-``info`` inversion and per-table alias
folklore) from coming back.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from core.schema_constants import SEVERITY_RANKS, severity_rank

REPO = Path(__file__).resolve().parents[3]


# ── behavior ──────────────────────────────────────────────────────────


def test_ascending_order() -> None:
    labels = ["info", "low", "medium", "high", "critical"]
    ranks = [severity_rank(s) for s in labels]
    assert ranks == sorted(ranks)
    assert len(set(ranks)) == len(ranks)
    assert severity_rank("info") == 0  # 0 = weakest, ascending


def test_none_equals_info() -> None:
    """Adjudicated: ``none`` ranks EQUAL to ``info``, matching the SCA
    producer (both mean "no scoreable severity"). One consumer table
    ranked ``none`` ABOVE ``info``, flipping the producer's equality."""
    assert severity_rank("none") == severity_rank("info")


def test_aliases() -> None:
    assert severity_rank("informational") == severity_rank("info")
    assert severity_rank("moderate") == severity_rank("medium")


def test_case_and_whitespace_insensitive() -> None:
    assert severity_rank("Critical") == severity_rank("critical")
    assert severity_rank("HIGH") == severity_rank("high")
    assert severity_rank(" medium ") == severity_rank("medium")


def test_unknown_and_empty_rank_lowest() -> None:
    """Read-side severity values are untrusted row content: an
    unrecognised label must never outrank a real one."""
    assert severity_rank("") == 0
    assert severity_rank("unknown") == 0
    assert severity_rank("catastrophic") == 0
    assert all(severity_rank(s) >= 0 for s in SEVERITY_RANKS)


def test_sca_reexport_is_the_shared_function() -> None:
    """packages.sca.findings keeps ``severity_rank`` public (the
    threshold/report layer imports it there) but must not re-grow its
    own copy."""
    import packages.sca.findings as findings

    assert findings.severity_rank is severity_rank
    assert findings._SEVERITY_RANK is SEVERITY_RANKS


# ── drift census ──────────────────────────────────────────────────────

_RUNTIME_TREES = ("core", "packages", "libexec", "plugins", "engine")

#: The single home of the severity → rank table.
_ALLOWLIST = frozenset({
    "core/schema_constants/__init__.py",
})


def _iter_runtime_modules():
    for tree in _RUNTIME_TREES:
        root = REPO / tree
        if not root.exists():
            continue
        for path in sorted(root.rglob("*.py")):
            rel = path.relative_to(REPO).as_posix()
            if "/tests/" in f"/{rel}" or path.name.startswith("test_"):
                continue
            yield path, rel


def _is_severity_rank_dict(node: ast.Dict) -> bool:
    """A severity-ordering table: string keys covering at least
    ``critical`` and ``high``, every value a small int ordinal.

    The small-ordinal bound (< 10) keeps genuinely different tables —
    e.g. a 0-100 risk-SCORE map, which encodes magnitudes rather than
    an ordering — out of scope; a rank table that somehow grew 10+
    tiers would be a redesign of the shared ranking, not a drift copy.
    """
    keys = {
        k.value for k in node.keys
        if isinstance(k, ast.Constant) and isinstance(k.value, str)
    }
    if not {"critical", "high"} <= keys:
        return False
    if not node.values:
        return False
    return all(
        isinstance(v, ast.Constant)
        and isinstance(v.value, int)
        and not isinstance(v.value, bool)
        and 0 <= v.value < 10
        for v in node.values
    )


# This full-tree AST census runs in the nightly tier; focused controls stay fast.
@pytest.mark.slow
def test_no_severity_rank_tables_outside_the_single_home() -> None:
    offenders: list[str] = []
    scanned = 0
    for path, rel in _iter_runtime_modules():
        scanned += 1
        try:
            mod = ast.parse(path.read_text(encoding="utf-8"))
        except SyntaxError:
            continue
        for node in ast.walk(mod):
            if (isinstance(node, ast.Dict)
                    and _is_severity_rank_dict(node)
                    and rel not in _ALLOWLIST):
                offenders.append(f"{rel}:{node.lineno}")
    assert not offenders, (
        "severity-rank table copy — rank/sort via "
        f"core.schema_constants.severity_rank instead: {offenders}"
    )
    # Non-vacuity: the walk must actually cover the runtime trees, and
    # the detector must still recognise the single home's table.
    assert scanned > 200, f"census walked only {scanned} modules"
    home = (REPO / "core/schema_constants/__init__.py").read_text(
        encoding="utf-8")
    home_hits = [
        node for node in ast.walk(ast.parse(home))
        if isinstance(node, ast.Dict) and _is_severity_rank_dict(node)
    ]
    assert home_hits, "census detector no longer matches SEVERITY_RANKS"


#: Migrated consumers that must keep ranking through the shared helper.
_DELEGATED = (
    "core/project/cli.py",
    "core/project/report.py",
    "core/reporting/summary.py",
    "packages/sca/harden.py",
    "packages/sca/supply_chain/composite.py",
)


def test_migrated_consumers_use_the_shared_ranking() -> None:
    for rel in _DELEGATED:
        text = (REPO / rel).read_text(encoding="utf-8")
        assert "severity_rank(" in text, (
            f"{rel}: no longer calls core.schema_constants.severity_rank"
        )
