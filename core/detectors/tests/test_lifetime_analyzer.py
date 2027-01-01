"""Tests for the lifetime analyser detector."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from core.detectors.lifetime_analyzer import (
    CANDIDATE_IDS,
    LifetimeAnalysis,
    _GCC_ID_TO_CWE,
    _GCC_IDS,
    _clang_diagnostic_cwe,
    _select_candidates,
)


class TestGccIdCoverage:

    def test_all_lifetime_families_present(self):
        assert "-Wanalyzer-use-after-free" in _GCC_IDS
        assert "-Wanalyzer-double-free" in _GCC_IDS
        assert "-Wanalyzer-null-dereference" in _GCC_IDS
        assert "-Wanalyzer-possible-null-dereference" in _GCC_IDS
        assert "-Wanalyzer-malloc-leak" in _GCC_IDS

    def test_cwe_mapping(self):
        assert _GCC_ID_TO_CWE["-Wanalyzer-use-after-free"] == "CWE-416"
        assert _GCC_ID_TO_CWE["-Wanalyzer-double-free"] == "CWE-415"
        assert _GCC_ID_TO_CWE["-Wanalyzer-null-dereference"] == "CWE-476"
        assert _GCC_ID_TO_CWE["-Wanalyzer-possible-null-dereference"] == "CWE-476"
        assert _GCC_ID_TO_CWE["-Wanalyzer-malloc-leak"] == "CWE-401"

    def test_candidate_ids_matches_gcc_ids(self):
        assert CANDIDATE_IDS == _GCC_IDS


class TestClangCweMapping:

    def test_uaf(self):
        assert _clang_diagnostic_cwe(
            "unix.Malloc", "Use of memory after it is freed",
        ) == "CWE-416"

    def test_double_free(self):
        assert _clang_diagnostic_cwe(
            "unix.Malloc", "Attempt to free released memory",
        ) == "CWE-415"

    def test_leak(self):
        assert _clang_diagnostic_cwe(
            "unix.Malloc", "Potential memory leak",
        ) == "CWE-401"

    def test_null_deref(self):
        assert _clang_diagnostic_cwe(
            "core.NullDereference", "Dereference of null pointer",
        ) == "CWE-476"

    def test_null_via_call_and_message(self):
        assert _clang_diagnostic_cwe(
            "core.CallAndMessage", "Called function is null",
        ) == "CWE-476"

    def test_cpp_new_delete_uaf(self):
        assert _clang_diagnostic_cwe(
            "cplusplus.NewDelete", "Use of memory after it is freed",
        ) == "CWE-416"

    def test_cpp_new_delete_leak(self):
        assert _clang_diagnostic_cwe(
            "cplusplus.NewDeleteLeaks", "Potential leak of memory",
        ) == "CWE-401"

    def test_unrelated_checker(self):
        assert _clang_diagnostic_cwe(
            "deadcode.DeadStores", "Value stored is never read",
        ) is None

    def test_wrong_message_for_checker(self):
        assert _clang_diagnostic_cwe(
            "unix.Malloc", "Some unrelated message about arrays",
        ) is None


class TestCandidateSelection:

    @staticmethod
    def _make_state(
        seeds: dict[str, list[dict[str, Any]]],
    ) -> LifetimeAnalysis:
        def locate(diagnostic: dict[str, Any], tu: str):
            f = diagnostic.get("file", "")
            line = diagnostic.get("line", 0)
            if isinstance(line, int) and line > 0 and f:
                return (f, line)
            return None

        return LifetimeAnalysis(
            target=Path("/tmp/test"),
            seeds=seeds,
            request_for=lambda tu, src: None,  # type: ignore[arg-type, return-value]
            sandbox_run=lambda *a, **kw: None,
            locate=locate,
            prepare_view=lambda tu, scratch: None,  # type: ignore[arg-type, return-value]
        )

    def test_empty_seeds_skips(self):
        state = self._make_state({})
        result = _select_candidates(state)
        assert result.status == "skipped"
        assert not state.candidates

    def test_wrong_id_filtered(self):
        state = self._make_state({
            "test.c": [
                {"id": "-Wformat", "kind": "warning", "file": "test.c", "line": 10},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "skipped"

    def test_valid_uaf_seed(self):
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-use-after-free", "kind": "warning",
                 "file": "test.c", "line": 42},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "complete"
        assert ("test.c", 42) in state.candidates["test.c"]
        assert state.candidate_cwes["test.c"][("test.c", 42)] == "CWE-416"

    def test_multiple_families_same_tu(self):
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-use-after-free", "kind": "warning",
                 "file": "test.c", "line": 10},
                {"id": "-Wanalyzer-double-free", "kind": "warning",
                 "file": "test.c", "line": 20},
                {"id": "-Wanalyzer-null-dereference", "kind": "warning",
                 "file": "test.c", "line": 30},
                {"id": "-Wanalyzer-malloc-leak", "kind": "warning",
                 "file": "test.c", "line": 40},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "complete"
        assert len(state.candidates["test.c"]) == 4
        cwes = state.candidate_cwes["test.c"]
        assert cwes[("test.c", 10)] == "CWE-416"
        assert cwes[("test.c", 20)] == "CWE-415"
        assert cwes[("test.c", 30)] == "CWE-476"
        assert cwes[("test.c", 40)] == "CWE-401"

    def test_note_kind_ignored(self):
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-use-after-free", "kind": "note",
                 "file": "test.c", "line": 10},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "skipped"

    def test_no_clang_skips(self):
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-use-after-free", "kind": "warning",
                 "file": "test.c", "line": 42},
            ],
        })
        state.request_for = None
        result = _select_candidates(state)
        assert result.status == "skipped"
        assert any("Clang" in lim["reason"] for lim in state.limitations)
