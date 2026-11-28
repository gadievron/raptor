"""``raptor-cve-diff localize --ghidra-diff`` consumes /ghidra diff output.

Regression: binary patch-diff -> CVE localization was prose-only — the
recorded ``version-diff.json`` had no programmatic reader on the
cve-diff side, so the operator eyeballed the JSON and hand-built the
candidates file. The flag turns the diff's added/changed functions
into localization candidates directly.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[5]
LIBEXEC = REPO_ROOT / "libexec" / "raptor-cve-diff"


@pytest.fixture
def shim(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("_RAPTOR_TRUSTED", "1")
    loader = SourceFileLoader("raptor_cve_diff_localize_gd", str(LIBEXEC))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    # Keep the shim's sys.path setup from leaking process-wide (same
    # rationale as test_libexec_parse._shim).
    path_before = list(sys.path)
    try:
        loader.exec_module(mod)
    finally:
        sys.path[:] = path_before
    return mod


@pytest.fixture
def localize_spy(monkeypatch: pytest.MonkeyPatch):
    """Replace the ranking engine; capture what the CLI feeds it."""
    import core.analysis.patch_localize as pl

    calls: list[dict] = []

    def _fake_localize(candidates, edges, advisory, model=None):
        calls.append({"candidates": candidates, "edges": edges,
                      "advisory": advisory})
        return {
            "stats": {"chains_total": len(candidates), "llm_calls": 0,
                      "cost_usd": 0.0, "chains_truncated": 0,
                      "dropped_batches": 0},
            "survivors": len(candidates),
            "clusters": [],
        }

    monkeypatch.setattr(pl, "localize", _fake_localize)
    return calls


def _write_inputs(tmp_path: Path) -> dict[str, Path]:
    diff = tmp_path / "version-diff.json"
    diff.write_text(json.dumps({
        "added": [{"name": "new_check", "size": 32}],
        "changed": [{"name": "parse_frame", "size_delta": 12,
                     "constants_changed": True}],
        "removed": [{"name": "dropped"}],
    }))
    edges = tmp_path / "edges.json"
    edges.write_text(json.dumps([["main", "parse_frame"]]))
    out = tmp_path / "report.json"
    return {"diff": diff, "edges": edges, "out": out}


def test_ghidra_diff_alone_builds_candidates(
        shim, localize_spy, tmp_path: Path) -> None:
    paths = _write_inputs(tmp_path)
    rc = shim.cmd_localize([
        "--ghidra-diff", str(paths["diff"]),
        "--edges", str(paths["edges"]),
        "--advisory", "heap overflow in frame parser",
        "--out", str(paths["out"]),
    ])
    assert rc == 0
    assert len(localize_spy) == 1
    names = {c["function"] for c in localize_spy[0]["candidates"]}
    assert names == {"new_check", "parse_frame"}
    assert paths["out"].is_file()


def test_merges_with_explicit_candidates(
        shim, localize_spy, tmp_path: Path) -> None:
    paths = _write_inputs(tmp_path)
    cand = tmp_path / "candidates.json"
    cand.write_text(json.dumps([
        {"function": "parse_frame", "text": "decompiled body here"},
        {"function": "helper", "text": "helper summary"},
    ]))
    rc = shim.cmd_localize([
        "--candidates", str(cand),
        "--ghidra-diff", str(paths["diff"]),
        "--edges", str(paths["edges"]),
        "--advisory", "x",
        "--out", str(paths["out"]),
    ])
    assert rc == 0
    sent = localize_spy[0]["candidates"]
    by_name = {c["function"]: c["text"] for c in sent}
    # Explicit candidate wins the collision; diff adds the rest.
    assert by_name["parse_frame"] == "decompiled body here"
    assert set(by_name) == {"parse_frame", "helper", "new_check"}


def test_neither_source_is_usage_error(
        shim, localize_spy, tmp_path: Path, capsys) -> None:
    paths = _write_inputs(tmp_path)
    rc = shim.cmd_localize([
        "--edges", str(paths["edges"]),
        "--advisory", "x",
        "--out", str(paths["out"]),
    ])
    assert rc == 1
    assert localize_spy == []
    assert "--candidates / --ghidra-diff" in capsys.readouterr().err


def test_empty_diff_without_candidates_is_input_error(
        shim, localize_spy, tmp_path: Path, capsys) -> None:
    paths = _write_inputs(tmp_path)
    empty = tmp_path / "empty-diff.json"
    empty.write_text(json.dumps({"added": [], "changed": []}))
    rc = shim.cmd_localize([
        "--ghidra-diff", str(empty),
        "--edges", str(paths["edges"]),
        "--advisory", "x",
        "--out", str(paths["out"]),
    ])
    assert rc == 1
    assert localize_spy == []
    assert "no added/changed functions" in capsys.readouterr().err
