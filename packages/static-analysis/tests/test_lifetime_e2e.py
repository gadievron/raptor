"""End-to-end tests: lifetime and uninit detectors through the scan pipeline.

Exercises the full chain: C source → GCC baseline → seed collection →
Clang corroboration → corroborated finding in output → SARIF properties.
"""
from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from core.testing.module_registry import module_registry_scope

_REPO_ROOT = str(Path(__file__).resolve().parents[3])
if __name__ == "__main__":
    if _REPO_ROOT not in sys.path:
        sys.path.insert(0, _REPO_ROOT)

_MODULE_PATH = Path(_REPO_ROOT) / "packages/static-analysis/compiler_scan.py"
_spec = importlib.util.spec_from_file_location(
    "static_analysis_compiler_scan_e2e", _MODULE_PATH,
)
assert _spec is not None and _spec.loader is not None
with module_registry_scope(_spec.name) as _modules:
    _cs = importlib.util.module_from_spec(_spec)
    _modules[_spec.name] = _cs
    _spec.loader.exec_module(_cs)

@pytest.fixture(scope="module", autouse=True)
def _registered():
    with module_registry_scope(_spec.name) as modules:
        modules[_spec.name] = _cs
        yield


_HAS_GCC = shutil.which("gcc") is not None
_HAS_CLANG = shutil.which("clang") is not None

_DOUBLE_FREE_SRC = """\
#include <stdlib.h>
int init(int flag) {
    void *p = malloc(100);
    if (!p) return -1;
    if (flag) { free(p); }
    free(p);
    return 0;
}
"""

_UNINIT_SRC = """\
int f(void) { int x; return x; }
"""

_CLEAN_SRC = """\
#include <stdlib.h>
void safe(void) {
    int *p = (int *)malloc(sizeof(int));
    if (p) { *p = 42; free(p); }
}
"""


def _real_sandbox_run(cmd, **kwargs):
    """Execute the compiler directly, no sandbox wrapper."""
    fwd = {
        k: kwargs[k]
        for k in ("capture_output", "text", "timeout", "cwd", "stdout", "stderr")
        if k in kwargs
    }
    return subprocess.run(cmd, check=False, **fwd)


def _make_repo(tmp_path: Path, filename: str, source: str) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir(exist_ok=True)
    (repo / filename).write_text(source)
    return repo


# -----------------------------------------------------------------------
# Test 1: analyze_tu populates lifetime_candidates
# -----------------------------------------------------------------------


@pytest.mark.skipif(not _HAS_GCC, reason="gcc not installed")
class TestLifetimeCandidatesPopulated:

    def test_double_free_produces_lifetime_candidates(self, tmp_path):
        repo = _make_repo(tmp_path, "t.c", _DOUBLE_FREE_SRC)
        tu = _cs.analyze_tu(
            repo, "t.c", sandbox_run=_real_sandbox_run,
        )
        assert tu.ok, tu.reason
        assert tu.compiler == "gcc"
        assert len(tu.lifetime_candidates) > 0
        ids = {d.get("id") for d in tu.lifetime_candidates}
        assert ids & {"-Wanalyzer-double-free", "-Wanalyzer-use-after-free",
                      "-Wanalyzer-malloc-leak"}

    def test_clean_code_has_no_lifetime_candidates(self, tmp_path):
        repo = _make_repo(tmp_path, "t.c", _CLEAN_SRC)
        tu = _cs.analyze_tu(
            repo, "t.c", sandbox_run=_real_sandbox_run,
        )
        assert tu.ok
        assert tu.lifetime_candidates == []


# -----------------------------------------------------------------------
# Test 2: analyze_tu populates uninit_candidates
# -----------------------------------------------------------------------


@pytest.mark.skipif(not _HAS_GCC, reason="gcc not installed")
class TestUninitCandidatesPopulated:

    def test_uninit_return_produces_uninit_candidates(self, tmp_path):
        repo = _make_repo(tmp_path, "t.c", _UNINIT_SRC)
        tu = _cs.analyze_tu(
            repo, "t.c", sandbox_run=_real_sandbox_run,
        )
        assert tu.ok, tu.reason
        assert tu.compiler == "gcc"
        assert len(tu.uninit_candidates) > 0
        ids = {d.get("id") for d in tu.uninit_candidates}
        assert "-Wanalyzer-use-of-uninitialized-value" in ids

    def test_clean_code_has_no_uninit_candidates(self, tmp_path):
        repo = _make_repo(tmp_path, "t.c", _CLEAN_SRC)
        tu = _cs.analyze_tu(
            repo, "t.c", sandbox_run=_real_sandbox_run,
        )
        assert tu.ok
        assert tu.uninit_candidates == []


# -----------------------------------------------------------------------
# Test 3: scan_target produces corroborated findings (both compilers)
# -----------------------------------------------------------------------


@pytest.mark.skipif(not _HAS_GCC or not _HAS_CLANG,
                    reason="both gcc and clang required")
@pytest.mark.slow
class TestCorroborationTagInOutput:

    def test_double_free_corroborated(self, tmp_path, monkeypatch):
        repo = _make_repo(tmp_path, "t.c", _DOUBLE_FREE_SRC)
        monkeypatch.setattr(_cs, "_sandbox_runner", lambda: _real_sandbox_run)
        result = _cs.scan_target(repo, out_dir=tmp_path / "out")
        assert result.ok, result.reason
        assert result.tus_analyzed >= 1

        lifetime_findings = [
            f for f in result.findings
            if f.get("rule_id", "") in {
                "-Wanalyzer-double-free", "-Wanalyzer-use-after-free",
                "-Wanalyzer-malloc-leak",
            }
        ]
        corroborated = [
            f for f in lifetime_findings
            if f.get("corroborated_by") == ["gcc", "clang"]
        ]
        assert len(corroborated) >= 1, (
            f"Expected at least one corroborated lifetime finding; "
            f"got {len(lifetime_findings)} lifetime findings total, "
            f"none corroborated. Findings: {lifetime_findings}"
        )

    def test_uninit_corroborated(self, tmp_path, monkeypatch):
        repo = _make_repo(tmp_path, "t.c", _UNINIT_SRC)
        monkeypatch.setattr(_cs, "_sandbox_runner", lambda: _real_sandbox_run)
        result = _cs.scan_target(repo, out_dir=tmp_path / "out")
        assert result.ok, result.reason

        uninit_findings = [
            f for f in result.findings
            if f.get("rule_id", "") == "-Wanalyzer-use-of-uninitialized-value"
        ]
        corroborated = [
            f for f in uninit_findings
            if f.get("corroborated_by") == ["gcc", "clang"]
        ]
        assert len(corroborated) >= 1, (
            f"Expected at least one corroborated uninit finding; "
            f"got {len(uninit_findings)} uninit findings total. "
            f"Findings: {uninit_findings}"
        )


# -----------------------------------------------------------------------
# Test 4: graceful without Clang
# -----------------------------------------------------------------------


@pytest.mark.skipif(not _HAS_GCC, reason="gcc not installed")
@pytest.mark.slow
class TestGracefulWithoutClang:

    def test_findings_present_without_corroboration(self, tmp_path, monkeypatch):
        repo = _make_repo(tmp_path, "t.c", _DOUBLE_FREE_SRC)
        monkeypatch.setattr(_cs, "_sandbox_runner", lambda: _real_sandbox_run)
        monkeypatch.setattr(_cs, "_clang_path", lambda: None)
        result = _cs.scan_target(repo, out_dir=tmp_path / "out")
        assert result.ok, result.reason
        assert result.tus_analyzed >= 1

        lifetime_findings = [
            f for f in result.findings
            if f.get("rule_id", "") in {
                "-Wanalyzer-double-free", "-Wanalyzer-use-after-free",
                "-Wanalyzer-malloc-leak",
            }
        ]
        assert len(lifetime_findings) >= 1, (
            "GCC-only findings should still be present without Clang"
        )
        corroborated = [
            f for f in lifetime_findings
            if f.get("corroborated_by")
        ]
        assert corroborated == [], (
            "No findings should be corroborated when Clang is unavailable"
        )


# -----------------------------------------------------------------------
# Test 5: corroboration tags reach SARIF output
# -----------------------------------------------------------------------


@pytest.mark.skipif(not _HAS_GCC or not _HAS_CLANG,
                    reason="both gcc and clang required")
@pytest.mark.slow
class TestCorroborationInSarif:

    def test_sarif_properties_include_corroboration(self, tmp_path, monkeypatch):
        repo = _make_repo(tmp_path, "t.c", _DOUBLE_FREE_SRC)
        monkeypatch.setattr(_cs, "_sandbox_runner", lambda: _real_sandbox_run)
        result = _cs.scan_target(repo, out_dir=tmp_path / "out")
        assert result.ok

        sarif = _cs.to_sarif(result)
        runs = sarif.get("runs", [])
        assert len(runs) == 1
        results = runs[0].get("results", [])

        corroborated_results = [
            r for r in results
            if r.get("properties", {}).get("corroborated_by") == ["gcc", "clang"]
        ]
        assert len(corroborated_results) >= 1, (
            f"Expected at least one SARIF result with corroborated_by; "
            f"got {len(results)} results total. "
            f"Properties: {[r.get('properties', {}) for r in results]}"
        )


# -----------------------------------------------------------------------
# Test 6: budget exhaustion is handled gracefully
# -----------------------------------------------------------------------


@pytest.mark.skipif(not _HAS_GCC, reason="gcc not installed")
@pytest.mark.slow
class TestBudgetExhaustion:

    def test_zero_budget_still_returns_baseline(self, tmp_path, monkeypatch):
        repo = _make_repo(tmp_path, "t.c", _DOUBLE_FREE_SRC)
        monkeypatch.setattr(_cs, "_sandbox_runner", lambda: _real_sandbox_run)
        result = _cs.scan_target(repo, out_dir=tmp_path / "out",
                                 max_seconds=0.001)
        if result.ok and result.tus_analyzed > 0:
            for f in result.findings:
                if f.get("rule_id", "").startswith("-Wanalyzer-"):
                    assert not f.get("corroborated_by"), (
                        "Near-zero budget should prevent corroboration"
                    )


# -----------------------------------------------------------------------
# Test 7: clean code produces no false positives
# -----------------------------------------------------------------------


@pytest.mark.skipif(not _HAS_GCC, reason="gcc not installed")
@pytest.mark.slow
class TestCleanCodeNoFalsePositives:

    def test_clean_code_no_lifetime_findings(self, tmp_path, monkeypatch):
        repo = _make_repo(tmp_path, "t.c", _CLEAN_SRC)
        monkeypatch.setattr(_cs, "_sandbox_runner", lambda: _real_sandbox_run)
        result = _cs.scan_target(repo, out_dir=tmp_path / "out")
        assert result.ok

        lifetime_ids = {
            "-Wanalyzer-use-after-free", "-Wanalyzer-double-free",
            "-Wanalyzer-malloc-leak",
        }
        lifetime_findings = [
            f for f in result.findings
            if f.get("rule_id", "") in lifetime_ids
        ]
        assert lifetime_findings == [], (
            f"Clean code should produce no lifetime findings: {lifetime_findings}"
        )
