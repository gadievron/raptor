"""Tests for the resource lifecycle analyser detector."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from core.detectors.resource_analyzer import (
    CANDIDATE_IDS,
    ResourceAnalysis,
    _GCC_ID_TO_CWE,
    _GCC_IDS,
    _CLANG_IDS,
    _select_candidates,
)


class TestGccIdCoverage:

    def test_all_resource_families_present(self) -> None:
        assert "-Wanalyzer-free-of-non-heap" in _GCC_IDS
        assert "-Wanalyzer-mismatching-deallocation" in _GCC_IDS
        assert "-Wanalyzer-use-of-pointer-in-stale-stack-frame" in _GCC_IDS
        assert "-Wanalyzer-double-fclose" in _GCC_IDS
        assert "-Wanalyzer-file-leak" in _GCC_IDS
        assert "-Wanalyzer-undefined-behavior-ptrdiff" in _GCC_IDS
        assert "-Wanalyzer-putenv-of-auto-var" in _GCC_IDS

    def test_cwe_mapping(self) -> None:
        assert _GCC_ID_TO_CWE["-Wanalyzer-free-of-non-heap"] == "CWE-590"
        assert _GCC_ID_TO_CWE["-Wanalyzer-mismatching-deallocation"] == "CWE-762"
        assert _GCC_ID_TO_CWE["-Wanalyzer-use-of-pointer-in-stale-stack-frame"] == "CWE-562"
        assert _GCC_ID_TO_CWE["-Wanalyzer-double-fclose"] == "CWE-675"
        assert _GCC_ID_TO_CWE["-Wanalyzer-file-leak"] == "CWE-772"
        assert _GCC_ID_TO_CWE["-Wanalyzer-undefined-behavior-ptrdiff"] == "CWE-468"
        assert _GCC_ID_TO_CWE["-Wanalyzer-putenv-of-auto-var"] == "CWE-761"

    def test_candidate_ids_matches_gcc_ids(self) -> None:
        assert CANDIDATE_IDS == _GCC_IDS

    def test_clang_ids_present(self) -> None:
        assert "unix.Malloc" in _CLANG_IDS
        assert "unix.MismatchedDeallocator" in _CLANG_IDS
        assert "core.StackAddressEscape" in _CLANG_IDS
        assert "unix.Stream" in _CLANG_IDS
        assert "security.PointerSub" in _CLANG_IDS
        assert "security.PutenvStackArray" in _CLANG_IDS


class TestCandidateSelection:

    @staticmethod
    def _make_state(
        seeds: dict[str, list[dict[str, Any]]],
    ) -> ResourceAnalysis:
        def locate(diagnostic: dict[str, Any], tu: str) -> tuple[str, int] | None:
            f = diagnostic.get("file", "")
            line = diagnostic.get("line", 0)
            if isinstance(line, int) and line > 0 and f:
                return (f, line)
            return None

        return ResourceAnalysis(
            target=Path("/tmp/test"),
            seeds=seeds,
            request_for=lambda tu, src: None,  # type: ignore[arg-type, return-value]
            sandbox_run=lambda *a, **kw: None,
            locate=locate,
            prepare_view=lambda tu, scratch: None,  # type: ignore[arg-type, return-value]
        )

    def test_empty_seeds_skips(self) -> None:
        state = self._make_state({})
        result = _select_candidates(state)
        assert result.status == "skipped"
        assert not state.candidates

    def test_wrong_id_filtered(self) -> None:
        state = self._make_state({
            "test.c": [
                {"id": "-Wformat", "kind": "warning", "file": "test.c", "line": 10},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "skipped"

    def test_valid_free_non_heap(self) -> None:
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-free-of-non-heap", "kind": "warning",
                 "file": "test.c", "line": 42},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "complete"
        assert ("test.c", 42) in state.candidates["test.c"]
        assert state.candidate_cwes["test.c"][("test.c", 42)] == "CWE-590"

    def test_valid_mismatching_dealloc(self) -> None:
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-mismatching-deallocation", "kind": "warning",
                 "file": "test.c", "line": 15},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "complete"
        assert state.candidate_cwes["test.c"][("test.c", 15)] == "CWE-762"

    def test_valid_stale_stack_frame(self) -> None:
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-use-of-pointer-in-stale-stack-frame",
                 "kind": "warning", "file": "test.c", "line": 20},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "complete"
        assert state.candidate_cwes["test.c"][("test.c", 20)] == "CWE-562"

    def test_valid_double_fclose(self) -> None:
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-double-fclose", "kind": "warning",
                 "file": "test.c", "line": 30},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "complete"
        assert state.candidate_cwes["test.c"][("test.c", 30)] == "CWE-675"

    def test_valid_file_leak(self) -> None:
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-file-leak", "kind": "warning",
                 "file": "test.c", "line": 5},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "complete"
        assert state.candidate_cwes["test.c"][("test.c", 5)] == "CWE-772"

    def test_valid_ptrdiff_ub(self) -> None:
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-undefined-behavior-ptrdiff", "kind": "warning",
                 "file": "test.c", "line": 8},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "complete"
        assert state.candidate_cwes["test.c"][("test.c", 8)] == "CWE-468"

    def test_valid_putenv_auto(self) -> None:
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-putenv-of-auto-var", "kind": "warning",
                 "file": "test.c", "line": 12},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "complete"
        assert state.candidate_cwes["test.c"][("test.c", 12)] == "CWE-761"

    def test_multiple_families_same_tu(self) -> None:
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-free-of-non-heap", "kind": "warning",
                 "file": "test.c", "line": 10},
                {"id": "-Wanalyzer-double-fclose", "kind": "warning",
                 "file": "test.c", "line": 20},
                {"id": "-Wanalyzer-file-leak", "kind": "warning",
                 "file": "test.c", "line": 30},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "complete"
        assert len(state.candidates["test.c"]) == 3
        cwes = state.candidate_cwes["test.c"]
        assert cwes[("test.c", 10)] == "CWE-590"
        assert cwes[("test.c", 20)] == "CWE-675"
        assert cwes[("test.c", 30)] == "CWE-772"

    def test_note_kind_ignored(self) -> None:
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-free-of-non-heap", "kind": "note",
                 "file": "test.c", "line": 10},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "skipped"

    def test_no_clang_skips(self) -> None:
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-free-of-non-heap", "kind": "warning",
                 "file": "test.c", "line": 42},
            ],
        })
        state.request_for = None
        result = _select_candidates(state)
        assert result.status == "skipped"
        assert any("Clang" in lim["reason"] for lim in state.limitations)

    def test_lifetime_id_not_matched(self) -> None:
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-use-after-free", "kind": "warning",
                 "file": "test.c", "line": 10},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "skipped"

    def test_tu_cap_reports_limitation(self) -> None:
        seeds = {
            f"tu_{i}.c": [
                {"id": "-Wanalyzer-free-of-non-heap", "kind": "warning",
                 "file": f"tu_{i}.c", "line": 1},
            ]
            for i in range(55)
        }
        state = self._make_state(seeds)
        _select_candidates(state)
        assert any("cap skipped" in lim["reason"] for lim in state.limitations)
        assert len(state.candidates) <= 50
