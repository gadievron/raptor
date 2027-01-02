"""Integration tests: verify GCC -fanalyzer fires the new diagnostic families.

Skipped when gcc -fanalyzer is not available.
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

from core.detectors.compiler_families import COMPILER_CWE_MAP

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


def _has_warning(diags: list[dict[str, Any]], diag_id: str) -> bool:
    return any(d["id"] == diag_id and d["kind"] == "warning" for d in diags)


@needs_gcc_analyzer
class TestFreeOfNonHeap:

    def test_free_stack(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            #include <stdlib.h>
            void bad(void) {
                int x = 42;
                free(&x);
            }
        """)
        assert _has_warning(diags, "-Wanalyzer-free-of-non-heap")

    def test_cwe_590_mapped(self) -> None:
        assert "-Wanalyzer-free-of-non-heap" in COMPILER_CWE_MAP["CWE-590"].gcc_ids


@needs_gcc_analyzer
class TestMismatchedDealloc:

    def test_malloc_delete(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            #include <stdlib.h>
            #include <stdio.h>
            void bad(void) {
                FILE *f = fopen("/dev/null", "r");
                if (f) free(f);
            }
        """)
        assert _has_warning(diags, "-Wanalyzer-mismatching-deallocation")


@needs_gcc_analyzer
class TestStackAddressEscape:

    def test_return_local_addr(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            int *bad(void) {
                int x = 42;
                return &x;
            }
        """)
        found = any(
            d["kind"] == "warning" and (
                d["id"] == "-Wanalyzer-use-of-pointer-in-stale-stack-frame"
                or d["id"] == "-Wreturn-local-addr"
            )
            for d in diags
        )
        assert found


@needs_gcc_analyzer
class TestDoubleFclose:

    def test_double_fclose(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            #include <stdio.h>
            void bad(void) {
                FILE *f = fopen("/dev/null", "r");
                if (f) {
                    fclose(f);
                    fclose(f);
                }
            }
        """)
        assert _has_warning(diags, "-Wanalyzer-double-fclose")


@needs_gcc_analyzer
class TestFileLeak:

    def test_file_leak(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            #include <stdio.h>
            void bad(void) {
                FILE *f = fopen("/dev/null", "r");
            }
        """)
        assert _has_warning(diags, "-Wanalyzer-file-leak")


@needs_gcc_analyzer
class TestFdLifecycle:

    def test_fd_leak(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            #include <fcntl.h>
            void bad(void) {
                int fd = open("/dev/null", O_RDONLY);
            }
        """)
        assert _has_warning(diags, "-Wanalyzer-fd-leak")

    def test_fd_use_after_close(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            #include <fcntl.h>
            #include <unistd.h>
            void bad(void) {
                int fd = open("/dev/null", O_RDONLY);
                if (fd >= 0) {
                    close(fd);
                    read(fd, (char[1]){0}, 1);
                }
            }
        """)
        assert _has_warning(diags, "-Wanalyzer-fd-use-after-close")


@needs_gcc_analyzer
class TestUnsafeSignalHandler:

    def test_printf_in_handler(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            #include <signal.h>
            #include <stdio.h>
            void handler(int sig) {
                printf("caught %d\\n", sig);
            }
            void setup(void) {
                signal(SIGINT, handler);
            }
        """)
        assert _has_warning(diags, "-Wanalyzer-unsafe-call-within-signal-handler")


@needs_gcc_analyzer
class TestAllocationSize:

    def test_wrong_alloc_size(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            #include <stdlib.h>
            void bad(void) {
                int *p = malloc(3);
                if (p) {
                    *p = 42;
                    free(p);
                }
            }
        """)
        assert _has_warning(diags, "-Wanalyzer-allocation-size")


@needs_gcc_analyzer
class TestDerefBeforeCheck:

    def test_deref_then_check(self, tmp_path: Path) -> None:
        diags = _run_analyzer(tmp_path, """\
            int bad(int *p) {
                int x = *p;
                if (p)
                    return x;
                return 0;
            }
        """)
        assert _has_warning(diags, "-Wanalyzer-deref-before-check")
