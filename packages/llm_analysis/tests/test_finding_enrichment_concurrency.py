"""The concurrent per-finding context-enrichment pre-stage.

``_enrich_findings_concurrently`` fans ``_enrich_finding_context``
(checklist metadata + graph memory + AST view) over a thread pool
before the analysis loop. These tests pin the correctness contract:
identical output to the serial path regardless of scheduling, pool
size sourced from tuning (never hardcoded), and the serial path's
error surface (first failure in submission order).
"""

from __future__ import annotations

import copy
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from packages.llm_analysis import agent as agent_mod
from packages.llm_analysis.agent import (
    _enrich_finding_context,
    _enrich_findings_concurrently,
    _enrichment_workers,
)


def _repo(tmp_path: Path, n: int) -> tuple[Path, dict, list[dict]]:
    """A tiny repo + checklist + findings covering n distinct files."""
    files = []
    findings = []
    for i in range(n):
        rel = f"src/mod{i}.py"
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(
            f"def fn{i}(x):\n"
            f"    y = helper{i}(x)\n"
            f"    return y\n"
        )
        files.append({
            "path": rel,
            "items": [{
                "kind": "function", "name": f"fn{i}",
                "line_start": 1, "line_end": 3,
                "priority": "high", "priority_reason": f"reason-{i}",
                "metadata": {"name": f"fn{i}", "entry": bool(i % 2)},
            }],
        })
        findings.append({
            "finding_id": f"f-{i}",
            "rule_id": "test.rule",
            "file_path": rel,
            "start_line": 2,
        })
    return tmp_path, {"files": files}, findings


def test_concurrent_enrichment_matches_serial(tmp_path, monkeypatch):
    repo, checklist, findings = _repo(tmp_path, 12)
    serial = copy.deepcopy(findings)
    for finding in serial:
        _enrich_finding_context(finding, checklist, repo, None)

    monkeypatch.setattr(agent_mod, "_enrichment_workers", lambda: 4)
    _enrich_findings_concurrently(findings, checklist, repo, None)

    assert findings == serial
    # And the enrichment actually happened (not vacuously equal).
    for i, finding in enumerate(findings):
        assert finding["metadata"]["name"] == f"fn{i}"
        assert finding["metadata"]["priority"] == "high"
        assert finding.get("ast_view", {}).get("function") == f"fn{i}"


def test_concurrent_enrichment_actually_fans_out(tmp_path, monkeypatch):
    repo, checklist, findings = _repo(tmp_path, 8)
    monkeypatch.setattr(agent_mod, "_enrichment_workers", lambda: 4)
    seen_threads: set[str] = set()
    barrier = threading.Barrier(2, timeout=10)
    lock = threading.Lock()
    calls = {"n": 0}
    original = _enrich_finding_context

    def _tracking(finding, *args):
        with lock:
            calls["n"] += 1
            ordinal = calls["n"]
        seen_threads.add(threading.current_thread().name)
        # The first two calls must be live at once — a serial executor
        # would deadlock call 1 here and break the barrier (which then
        # raises out of the stage and fails the test).
        if ordinal <= 2:
            barrier.wait()
        return original(finding, *args)

    monkeypatch.setattr(agent_mod, "_enrich_finding_context", _tracking)
    _enrich_findings_concurrently(findings, checklist, repo, None)
    assert len(seen_threads) >= 2
    for finding in findings:
        assert "ast_view" in finding


def test_single_worker_runs_inline(tmp_path, monkeypatch):
    repo, checklist, findings = _repo(tmp_path, 3)
    monkeypatch.setattr(agent_mod, "_enrichment_workers", lambda: 1)

    def _boom(*args, **kwargs):
        raise AssertionError("workers<=1 must not build a pool")

    import concurrent.futures
    monkeypatch.setattr(concurrent.futures, "ThreadPoolExecutor", _boom)
    _enrich_findings_concurrently(findings, checklist, repo, None)
    assert all(f["metadata"]["name"] == f"fn{i}"
               for i, f in enumerate(findings))


def test_empty_findings_is_a_noop(tmp_path, monkeypatch):
    def _boom():
        raise AssertionError("no findings — no pool sizing needed")

    monkeypatch.setattr(agent_mod, "_enrichment_workers", _boom)
    _enrich_findings_concurrently([], {"files": []}, tmp_path, None)


def test_errors_reraise_in_submission_order(tmp_path, monkeypatch):
    repo, checklist, findings = _repo(tmp_path, 6)
    monkeypatch.setattr(agent_mod, "_enrichment_workers", lambda: 3)

    def _failing(finding, *args):
        idx = int(finding["finding_id"].split("-")[1])
        if idx in (1, 4):
            raise RuntimeError(f"enrich failed {idx}")

    monkeypatch.setattr(agent_mod, "_enrich_finding_context", _failing)
    # Same surface as the old serial loop: the FIRST failing finding's
    # error aborts the stage.
    with pytest.raises(RuntimeError, match="enrich failed 1"):
        _enrich_findings_concurrently(findings, checklist, repo, None)


def test_worker_count_sourced_from_tuning(monkeypatch):
    import core.tuning as tuning_mod
    monkeypatch.setattr(
        tuning_mod, "load_tuning",
        lambda path=None: SimpleNamespace(max_inventory_workers=5))
    assert _enrichment_workers() == 5
    # Degenerate tuning value still yields a working pool size.
    monkeypatch.setattr(
        tuning_mod, "load_tuning",
        lambda path=None: SimpleNamespace(max_inventory_workers=0))
    assert _enrichment_workers() == 1


def test_worker_count_fallback_when_tuning_unavailable(monkeypatch):
    import core.tuning as tuning_mod

    def _broken(path=None):
        raise OSError("no tuning store")

    monkeypatch.setattr(tuning_mod, "load_tuning", _broken)
    workers = _enrichment_workers()
    assert 1 <= workers <= 8


def test_pool_never_exceeds_finding_count(tmp_path, monkeypatch):
    repo, checklist, findings = _repo(tmp_path, 2)
    monkeypatch.setattr(agent_mod, "_enrichment_workers", lambda: 16)
    captured: dict = {}
    import concurrent.futures
    real_pool = concurrent.futures.ThreadPoolExecutor

    def _spy(*args, **kwargs):
        captured["max_workers"] = kwargs.get("max_workers")
        return real_pool(*args, **kwargs)

    monkeypatch.setattr(concurrent.futures, "ThreadPoolExecutor", _spy)
    _enrich_findings_concurrently(findings, checklist, repo, None)
    assert captured["max_workers"] == 2


def test_prestage_runs_before_the_analysis_loop():
    # Ordering contract in process_findings: the concurrent enrichment
    # pre-stage sits BEFORE the per-finding loop (enrich → chokepoints
    # → LLM per finding is preserved by hoisting the whole stage), and
    # the loop body no longer inlines the enrichment helpers.
    source = Path(agent_mod.__file__).read_text(encoding="utf-8")
    marker = source.index("# Status stamps for chokepoint-suppressed")
    prestage = source.index("_enrich_findings_concurrently(", marker)
    loop = source.index("with HackerProgress(", marker)
    assert prestage < loop
    loop_region = source[loop:source.index(
        "self._stop_guard_dominance_server()", loop)]
    assert "_enrich_finding_with_ast_view(" not in loop_region
    assert "prompt_context_for_location(" not in loop_region
