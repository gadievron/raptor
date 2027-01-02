"""Tests for the shift overflow analyser detector."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from core.detectors.shift_analyzer import (
    CANDIDATE_IDS,
    ShiftAnalysis,
    _GCC_ID_TO_CWE,
    _GCC_IDS,
    _CLANG_IDS,
    _select_candidates,
)


class TestGccIdCoverage:

    def test_all_shift_families_present(self):
        assert "-Wanalyzer-shift-count-negative" in _GCC_IDS
        assert "-Wanalyzer-shift-count-overflow" in _GCC_IDS

    def test_cwe_mapping(self):
        assert _GCC_ID_TO_CWE["-Wanalyzer-shift-count-negative"] == "CWE-682"
        assert _GCC_ID_TO_CWE["-Wanalyzer-shift-count-overflow"] == "CWE-190"

    def test_candidate_ids_matches_gcc_ids(self):
        assert CANDIDATE_IDS == _GCC_IDS

    def test_clang_ids_present(self):
        assert "core.BitwiseShift" in _CLANG_IDS


class TestCandidateSelection:

    @staticmethod
    def _make_state(
        seeds: dict[str, list[dict[str, Any]]],
    ) -> ShiftAnalysis:
        def locate(diagnostic: dict[str, Any], tu: str):
            f = diagnostic.get("file", "")
            line = diagnostic.get("line", 0)
            if isinstance(line, int) and line > 0 and f:
                return (f, line)
            return None

        return ShiftAnalysis(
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

    def test_valid_shift_count_overflow(self):
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-shift-count-overflow", "kind": "warning",
                 "file": "test.c", "line": 42},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "complete"
        assert ("test.c", 42) in state.candidates["test.c"]
        assert state.candidate_cwes["test.c"][("test.c", 42)] == "CWE-190"

    def test_valid_shift_count_negative(self):
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-shift-count-negative", "kind": "warning",
                 "file": "test.c", "line": 15},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "complete"
        assert ("test.c", 15) in state.candidates["test.c"]
        assert state.candidate_cwes["test.c"][("test.c", 15)] == "CWE-682"

    def test_both_shift_families_same_tu(self):
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-shift-count-overflow", "kind": "warning",
                 "file": "test.c", "line": 10},
                {"id": "-Wanalyzer-shift-count-negative", "kind": "warning",
                 "file": "test.c", "line": 20},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "complete"
        assert len(state.candidates["test.c"]) == 2
        cwes = state.candidate_cwes["test.c"]
        assert cwes[("test.c", 10)] == "CWE-190"
        assert cwes[("test.c", 20)] == "CWE-682"

    def test_note_kind_ignored(self):
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-shift-count-overflow", "kind": "note",
                 "file": "test.c", "line": 10},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "skipped"

    def test_no_clang_skips(self):
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-shift-count-overflow", "kind": "warning",
                 "file": "test.c", "line": 42},
            ],
        })
        state.request_for = None
        result = _select_candidates(state)
        assert result.status == "skipped"
        assert any("Clang" in lim["reason"] for lim in state.limitations)

    def test_tu_cap_reports_limitation(self):
        seeds = {
            f"tu_{i}.c": [
                {"id": "-Wanalyzer-shift-count-overflow", "kind": "warning",
                 "file": f"tu_{i}.c", "line": 1},
            ]
            for i in range(55)
        }
        state = self._make_state(seeds)
        _select_candidates(state)
        assert any("cap skipped" in lim["reason"] for lim in state.limitations)
        assert len(state.candidates) <= 50

    def test_seed_cap_reports_limitation(self):
        seeds = {
            "big.c": [
                {"id": "-Wanalyzer-shift-count-overflow", "kind": "warning",
                 "file": "big.c", "line": i}
                for i in range(1, 260)
            ],
        }
        state = self._make_state(seeds)
        _select_candidates(state)
        assert any("budget exhausted" in lim["reason"] for lim in state.limitations)

    def test_lifetime_id_not_matched(self):
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-use-after-free", "kind": "warning",
                 "file": "test.c", "line": 10},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "skipped"

    def test_missing_line_filtered(self):
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-shift-count-overflow", "kind": "warning",
                 "file": "test.c"},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "skipped"

    def test_missing_file_filtered(self):
        state = self._make_state({
            "test.c": [
                {"id": "-Wanalyzer-shift-count-overflow", "kind": "warning",
                 "line": 10},
            ],
        })
        result = _select_candidates(state)
        assert result.status == "skipped"
