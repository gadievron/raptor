"""Integration tests: GCC -fanalyzer against real C code.

Validates that the lifetime analyser's GCC diagnostic ID filter and CWE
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

from core.detectors.lifetime_analyzer import (
    LifetimeAnalysis,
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


def _lifetime_ids(diags: list[dict[str, Any]]) -> list[str]:
    """Return only the diagnostic IDs that belong to lifetime families."""
    return [d["id"] for d in diags if d["id"] in _GCC_IDS and d["kind"] == "warning"]


@needs_gcc_analyzer
class TestGccAnalyzerFires:
    """Verify GCC emits the expected diagnostic for each bug class."""

    def test_use_after_free(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            #include <stdlib.h>
            void uaf(void) {
                int *p = malloc(sizeof(int));
                *p = 42;
                free(p);
                *p = 0;
            }
        """)
        ids = _lifetime_ids(diags)
        assert "-Wanalyzer-use-after-free" in ids

    def test_double_free(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            #include <stdlib.h>
            void double_free(void) {
                void *p = malloc(10);
                free(p);
                free(p);
            }
        """)
        ids = _lifetime_ids(diags)
        assert "-Wanalyzer-double-free" in ids

    def test_null_dereference(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            #include <stdlib.h>
            void null_deref(void) {
                int *p = NULL;
                *p = 42;
            }
        """)
        ids = _lifetime_ids(diags)
        assert "-Wanalyzer-null-dereference" in ids

    def test_memory_leak(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            #include <stdlib.h>
            void leak(void) {
                void *p = malloc(100);
            }
        """)
        ids = _lifetime_ids(diags)
        assert "-Wanalyzer-malloc-leak" in ids

    def test_safe_code_no_lifetime_warnings(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            #include <stdlib.h>
            void safe(void) {
                int *p = malloc(sizeof(int));
                if (p) {
                    *p = 42;
                    free(p);
                }
            }
        """)
        ids = _lifetime_ids(diags)
        assert ids == []


@needs_gcc_analyzer
class TestCandidateSelectionWithRealDiagnostics:
    """Feed real GCC output through _select_candidates."""

    @staticmethod
    def _make_state(
        diags: list[dict[str, Any]],
        tu: str = "test.c",
    ) -> LifetimeAnalysis:
        def locate(diagnostic: dict[str, Any], _tu: str) -> tuple[str, int] | None:
            f = diagnostic.get("file", "")
            line = diagnostic.get("line", 0)
            if isinstance(line, int) and line > 0 and f:
                return (f, line)
            return None

        return LifetimeAnalysis(
            target=Path("/tmp/test"),  # noqa: S108
            seeds={tu: diags},
            request_for=lambda _tu, _src: None,  # type: ignore[arg-type, return-value]
            sandbox_run=None,
            locate=locate,
            prepare_view=None,
        )

    def test_uaf_selected_as_cwe_416(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            #include <stdlib.h>
            void uaf(void) {
                int *p = malloc(sizeof(int));
                *p = 42;
                free(p);
                *p = 0;
            }
        """)
        state = self._make_state(diags)
        result = _select_candidates(state)
        assert result.status == "complete"
        cwes = state.candidate_cwes.get("test.c", {})
        cwe_values = set(cwes.values())
        assert "CWE-416" in cwe_values

    def test_double_free_selected_as_cwe_415(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            #include <stdlib.h>
            void double_free(void) {
                void *p = malloc(10);
                free(p);
                free(p);
            }
        """)
        state = self._make_state(diags)
        result = _select_candidates(state)
        assert result.status == "complete"
        cwes = state.candidate_cwes.get("test.c", {})
        assert "CWE-415" in set(cwes.values())

    def test_null_deref_selected_as_cwe_476(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            #include <stdlib.h>
            void null_deref(void) {
                int *p = NULL;
                *p = 42;
            }
        """)
        state = self._make_state(diags)
        result = _select_candidates(state)
        assert result.status == "complete"
        cwes = state.candidate_cwes.get("test.c", {})
        assert "CWE-476" in set(cwes.values())

    def test_leak_selected_as_cwe_401(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            #include <stdlib.h>
            void leak(void) {
                void *p = malloc(100);
            }
        """)
        state = self._make_state(diags)
        result = _select_candidates(state)
        assert result.status == "complete"
        cwes = state.candidate_cwes.get("test.c", {})
        assert "CWE-401" in set(cwes.values())

    def test_safe_code_skipped(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            #include <stdlib.h>
            void safe(void) {
                int *p = malloc(sizeof(int));
                if (p) {
                    *p = 42;
                    free(p);
                }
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
