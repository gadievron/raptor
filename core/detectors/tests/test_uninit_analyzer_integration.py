"""Integration tests: GCC -fanalyzer against real C code for uninit values.

Validates that the uninit analyser's GCC diagnostic ID filter and CWE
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

from core.detectors.uninit_analyzer import (
    UninitAnalysis,
    _GCC_ID_TO_CWE,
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


def _uninit_ids(diags: list[dict[str, Any]]) -> list[str]:
    """Return only the diagnostic IDs that belong to uninit families."""
    return [d["id"] for d in diags if d["id"] in _GCC_IDS and d["kind"] == "warning"]


@needs_gcc_analyzer
class TestGccAnalyzerFires:
    """Verify GCC emits the expected diagnostic for uninit cases."""

    def test_uninit_local_in_conditional(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            int check(void) {
                int x;
                if (x) return 1;
                return 0;
            }
        """)
        ids = _uninit_ids(diags)
        assert "-Wanalyzer-use-of-uninitialized-value" in ids

    def test_uninit_local_return(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            int get(void) {
                int x;
                return x;
            }
        """)
        ids = _uninit_ids(diags)
        assert "-Wanalyzer-use-of-uninitialized-value" in ids

    def test_uninit_struct_member(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            struct pair { int a; int b; };
            int read_pair(void) {
                struct pair p;
                return p.a;
            }
        """)
        ids = _uninit_ids(diags)
        assert "-Wanalyzer-use-of-uninitialized-value" in ids

    def test_properly_initialised_no_warning(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            int get(void) {
                int x = 0;
                return x;
            }
        """)
        ids = _uninit_ids(diags)
        assert ids == []

    def test_memset_initialised_no_warning(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            #include <string.h>
            struct pair { int a; int b; };
            int read_pair(void) {
                struct pair p;
                memset(&p, 0, sizeof(p));
                return p.a;
            }
        """)
        ids = _uninit_ids(diags)
        assert ids == []


@needs_gcc_analyzer
class TestCandidateSelectionWithRealDiagnostics:
    """Feed real GCC output through _select_candidates."""

    @staticmethod
    def _make_state(
        diags: list[dict[str, Any]],
        tu: str = "test.c",
    ) -> UninitAnalysis:
        def locate(diagnostic: dict[str, Any], _tu: str) -> tuple[str, int] | None:
            f = diagnostic.get("file", "")
            line = diagnostic.get("line", 0)
            if isinstance(line, int) and line > 0 and f:
                return (f, line)
            return None

        return UninitAnalysis(
            target=Path("/tmp/test"),  # noqa: S108
            seeds={tu: diags},
            request_for=lambda _tu, _src: None,  # type: ignore[arg-type, return-value]
            sandbox_run=None,
            locate=locate,
            prepare_view=None,
        )

    def test_uninit_selected_as_cwe_457(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            int get(void) {
                int x;
                return x;
            }
        """)
        state = self._make_state(diags)
        result = _select_candidates(state)
        assert result.status == "complete"
        cwes = state.candidate_cwes.get("test.c", {})
        assert "CWE-457" in set(cwes.values())

    def test_initialised_code_skipped(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            int get(void) {
                int x = 0;
                return x;
            }
        """)
        state = self._make_state(diags)
        result = _select_candidates(state)
        assert result.status == "skipped"
        assert not state.candidates

    def test_cwe_mapping_agrees_with_compiler_families(self) -> None:
        """Ensure our _GCC_ID_TO_CWE matches COMPILER_CWE_MAP."""
        from core.detectors.compiler_families import COMPILER_CWE_MAP
        for diag_id, cwe in _GCC_ID_TO_CWE.items():
            spec = COMPILER_CWE_MAP.get(cwe)
            assert spec is not None, f"{diag_id} maps to {cwe} but it's not in COMPILER_CWE_MAP"
            assert diag_id in spec.gcc_ids, (
                f"{diag_id} maps to {cwe} but is not in COMPILER_CWE_MAP[{cwe}].gcc_ids"
            )
