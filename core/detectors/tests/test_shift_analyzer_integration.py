"""Integration tests: GCC -fanalyzer against real C code for shift overflow.

Validates that the shift analyser's GCC diagnostic ID filter and CWE
classification agree with what a real compiler emits on known-vulnerable
snippets.  Skipped when gcc -fanalyzer is not available.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import textwrap
from pathlib import Path
from typing import Any

import pytest

from core.detectors.shift_analyzer import (
    ShiftAnalysis,
    _GCC_IDS,
    _select_candidates,
)

_GCC = shutil.which("gcc")
_HAS_ANALYZER = False
if _GCC:
    try:
        subprocess.run(
            [_GCC, "-fanalyzer", "-c", "-x", "c", os.devnull, "-o", os.devnull],
            capture_output=True, timeout=30,
        )
        _HAS_ANALYZER = True
    except (subprocess.SubprocessError, OSError):
        pass

needs_gcc_analyzer = pytest.mark.skipif(
    not _HAS_ANALYZER,
    reason="gcc with -fanalyzer not available",
)


def _run_analyzer(tmp_path: Path, source: str) -> list[dict[str, Any]]:
    """Compile source with gcc -fanalyzer, return normalised diagnostics."""
    assert _GCC is not None
    src = tmp_path / "test.c"
    src.write_text(textwrap.dedent(source), encoding="utf-8")
    proc = subprocess.run(
        [_GCC, "-fanalyzer", "-fdiagnostics-format=json",
         "-c", "-o", os.devnull, str(src)],
        capture_output=True, text=True, timeout=60,
    )
    raw: list[dict[str, Any]] = []
    try:
        raw = json.loads(proc.stderr)
    except (json.JSONDecodeError, TypeError):
        pass
    normalised: list[dict[str, Any]] = []
    for d in raw:
        loc = d.get("locations", [{}])[0].get("caret", {})
        normalised.append({
            "id": d.get("option", ""),
            "kind": d.get("kind", ""),
            "message": d.get("message", ""),
            "file": loc.get("file", ""),
            "line": loc.get("line", 0),
        })
    return normalised


def _shift_ids(diags: list[dict[str, Any]]) -> list[str]:
    """Return only the diagnostic IDs that belong to shift families."""
    return [d["id"] for d in diags if d["id"] in _GCC_IDS and d["kind"] == "warning"]


@needs_gcc_analyzer
class TestGccAnalyzerFires:
    """Verify GCC emits the expected diagnostic for each shift bug class."""

    def test_shift_count_overflow_constant_prop(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            int shift_too_far(void) {
                int n = 40;
                return 1 << n;
            }
        """)
        ids = _shift_ids(diags)
        assert "-Wanalyzer-shift-count-overflow" in ids

    def test_shift_count_negative_constant_prop(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            int shift_negative(void) {
                int n = -3;
                return 1 << n;
            }
        """)
        ids = _shift_ids(diags)
        assert "-Wanalyzer-shift-count-negative" in ids

    def test_safe_shift_no_warnings(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            int safe_shift(void) {
                int n = 4;
                return 1 << n;
            }
        """)
        ids = _shift_ids(diags)
        assert ids == []

    def test_right_shift_overflow_constant_prop(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            unsigned rshift(unsigned x) {
                int n = 33;
                return x >> n;
            }
        """)
        ids = _shift_ids(diags)
        assert "-Wanalyzer-shift-count-overflow" in ids


@needs_gcc_analyzer
class TestCandidateSelectionWithRealDiagnostics:
    """Feed real GCC output through _select_candidates."""

    @staticmethod
    def _make_state(
        diags: list[dict[str, Any]],
        tu: str = "test.c",
    ) -> ShiftAnalysis:
        def locate(diagnostic: dict[str, Any], _tu: str) -> tuple[str, int] | None:
            f = diagnostic.get("file", "")
            line = diagnostic.get("line", 0)
            if isinstance(line, int) and line > 0 and f:
                return (f, line)
            return None

        return ShiftAnalysis(
            target=Path("/tmp/test"),  # noqa: S108
            seeds={tu: diags},
            request_for=lambda _tu, _src: None,  # type: ignore[arg-type, return-value]
            sandbox_run=None,
            locate=locate,
            prepare_view=None,
        )

    def test_overflow_selected_as_cwe_190(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            int shift_too_far(void) {
                int n = 40;
                return 1 << n;
            }
        """)
        state = self._make_state(diags)
        result = _select_candidates(state)
        assert result.status == "complete"
        cwes = state.candidate_cwes.get("test.c", {})
        assert "CWE-190" in set(cwes.values())

    def test_negative_selected_as_cwe_682(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            int shift_negative(void) {
                int n = -3;
                return 1 << n;
            }
        """)
        state = self._make_state(diags)
        result = _select_candidates(state)
        assert result.status == "complete"
        cwes = state.candidate_cwes.get("test.c", {})
        assert "CWE-682" in set(cwes.values())

    def test_safe_shift_skipped(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            int safe_shift(void) {
                int n = 4;
                return 1 << n;
            }
        """)
        state = self._make_state(diags)
        result = _select_candidates(state)
        assert result.status == "skipped"
        assert not state.candidates
