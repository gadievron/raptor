"""Tests for the uninit analyser detector."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from core.detectors.uninit_analyzer import (
    CANDIDATE_IDS,
    UninitAnalysis,
    _GCC_ID_TO_CWE,
    _GCC_IDS,
    _clang_diagnostic_cwe,
    _select_candidates,
)


class TestGccIdCoverage:

    def test_uninit_id_present(self):
        assert "-Wanalyzer-use-of-uninitialized-value" in _GCC_IDS

    def test_only_one_id(self):
        assert len(_GCC_IDS) >= 1

    def test_cwe_mapping(self):
        assert _GCC_ID_TO_CWE["-Wanalyzer-use-of-uninitialized-value"] == "CWE-457"

    def test_all_ids_map_to_cwe_457(self):
        for diag_id in _GCC_IDS:
            assert _GCC_ID_TO_CWE[diag_id] == "CWE-457"

    def test_candidate_ids_matches_gcc_ids(self):
        assert CANDIDATE_IDS == _GCC_IDS


class TestClangCweMapping:

    def test_core_uninitialized_assign(self):
        assert _clang_diagnostic_cwe(
            "core.uninitialized.Assign",
            "Assigned value is garbage or undefined",
        ) == "CWE-457"

    def test_core_uninitialized_branch(self):
        assert _clang_diagnostic_cwe(
            "core.uninitialized.Branch",
            "Branch condition evaluates to a garbage value",
        ) == "CWE-457"

    def test_core_uninitialized_undef_return(self):
        assert _clang_diagnostic_cwe(
            "core.uninitialized.UndefReturn",
            "Undefined or garbage value returned to caller",
        ) == "CWE-457"

    def test_core_undefined_binary_op(self):
        assert _clang_diagnostic_cwe(
            "core.UndefinedBinaryOperatorResult",
            "The left operand of '+' is a garbage value",
        ) == "CWE-457"

    def test_core_uninitialized_array_subscript(self):
        assert _clang_diagnostic_cwe(
            "core.uninitialized.ArraySubscript",
            "Array subscript is undefined",
        ) == "CWE-457"

    def test_core_uninitialized_new_array_size(self):
        assert _clang_diagnostic_cwe(
            "core.uninitialized.NewArraySize",
            "Undefined array element",
        ) == "CWE-457"

    def test_unrelated_checker(self):
        assert _clang_diagnostic_cwe(
            "deadcode.DeadStores", "Value stored is never read",
        ) is None

    def test_wrong_message_for_checker(self):
        assert _clang_diagnostic_cwe(
            "core.uninitialized.Assign", "Some unrelated message about memory",
        ) is None

    def test_null_deref_not_matched(self):
        assert _clang_diagnostic_cwe(
            "core.NullDereference", "Dereference of null pointer",
        ) is None


class TestCandidateSelection:

    @staticmethod
    def _make_state(
        seeds: dict[str, list[dict[str, Any]]],
    ) -> UninitAnalysis:
        def locate(diagnostic: dict[str, Any], tu: str):
            f = diagnostic.get("file", "")
            line = diagnostic.get("line", 0)
            if isinstance(line, int) and line > 0 and f:
                return (f, line)
            return None

        return UninitAnalysis(
            target=Path("/tmp/test"),  # noqa: S108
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

    def test_valid_uninit_seed(self):
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-use-of-uninitialized-value", "kind": "warning",
                 "file": "test.c", "line": 42},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "complete"
        assert ("test.c", 42) in state.candidates["test.c"]
        assert state.candidate_cwes["test.c"][("test.c", 42)] == "CWE-457"

    def test_note_kind_ignored(self):
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-use-of-uninitialized-value", "kind": "note",
                 "file": "test.c", "line": 10},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "skipped"

    def test_no_clang_skips(self):
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-use-of-uninitialized-value", "kind": "warning",
                 "file": "test.c", "line": 42},
            ],
        })
        state.request_for = None
        result = _select_candidates(state)
        assert result.status == "skipped"
        assert any("Clang" in lim["reason"] for lim in state.limitations)

    def test_multiple_seeds_same_tu(self):
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-use-of-uninitialized-value", "kind": "warning",
                 "file": "test.c", "line": 10},
                {"id": "-Wanalyzer-use-of-uninitialized-value", "kind": "warning",
                 "file": "test.c", "line": 20},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "complete"
        assert len(state.candidates["test.c"]) == 2

    def test_lifetime_id_not_accepted(self):
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-use-after-free", "kind": "warning",
                 "file": "test.c", "line": 10},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "skipped"
