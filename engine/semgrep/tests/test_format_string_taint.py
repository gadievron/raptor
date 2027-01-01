"""Tests for the format-string-taint Semgrep rule (CWE-134)."""
from __future__ import annotations

import json
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

RULE = Path(__file__).resolve().parents[1] / "rules" / "c" / "format-string-taint.yaml"

_SEMGREP = shutil.which("semgrep")
pytestmark = pytest.mark.skipif(not _SEMGREP, reason="semgrep not installed")


def _run(tmp_path: Path, source: str) -> list[dict]:
    src = tmp_path / "target.c"
    src.write_text(textwrap.dedent(source), encoding="utf-8")
    proc = subprocess.run(
        ["semgrep", "scan", "--config", str(RULE), "--metrics", "off",
         "--disable-version-check", "--jobs", "1", "--json", str(src)],
        capture_output=True, text=True, timeout=60,
    )
    data = json.loads(proc.stdout)
    return data.get("results", [])


class TestFormatStringTaint:

    def test_getenv_to_printf_flagged(self, tmp_path: Path) -> None:
        results = _run(tmp_path, """\
            #include <stdio.h>
            #include <stdlib.h>
            void f(void) {
                char *user = getenv("USER");
                printf(user);
            }
        """)
        assert len(results) == 1

    def test_argv_to_printf_flagged(self, tmp_path: Path) -> None:
        results = _run(tmp_path, """\
            #include <stdio.h>
            void f(int argc, char **argv) {
                if (argc > 1)
                    printf(argv[1]);
            }
        """)
        assert len(results) == 1

    def test_fgets_buffer_to_syslog_known_fn(self, tmp_path: Path) -> None:
        """Known FN: fgets taints buffer via out-parameter, not return value."""
        results = _run(tmp_path, """\
            #include <stdio.h>
            #include <syslog.h>
            void f(FILE *fp) {
                char buf[256];
                fgets(buf, sizeof(buf), fp);
                syslog(LOG_ERR, buf);
            }
        """)
        # Buffer-parameter taint is a known FN for Semgrep C taint mode.
        # The Coccinelle format_string rule covers this case structurally.
        assert len(results) == 0

    def test_fgets_return_to_printf_flagged(self, tmp_path: Path) -> None:
        """fgets return value (buffer pointer) IS tracked as tainted."""
        results = _run(tmp_path, """\
            #include <stdio.h>
            void f(FILE *fp) {
                char buf[256];
                char *line = fgets(buf, sizeof(buf), fp);
                if (line) printf(line);
            }
        """)
        assert len(results) == 1

    def test_recv_buffer_to_sprintf_known_fn(self, tmp_path: Path) -> None:
        """Known FN: recv taints buffer via out-parameter."""
        results = _run(tmp_path, """\
            #include <stdio.h>
            #include <sys/socket.h>
            void f(int sock) {
                char buf[256];
                char out[512];
                recv(sock, buf, sizeof(buf), 0);
                sprintf(out, buf);
            }
        """)
        assert len(results) == 0

    def test_literal_format_not_flagged(self, tmp_path: Path) -> None:
        results = _run(tmp_path, """\
            #include <stdio.h>
            #include <stdlib.h>
            void f(void) {
                char *user = getenv("USER");
                printf("Hello %s\\n", user);
            }
        """)
        assert len(results) == 0

    def test_snprintf_literal_format_not_flagged(self, tmp_path: Path) -> None:
        results = _run(tmp_path, """\
            #include <stdio.h>
            #include <stdlib.h>
            void f(void) {
                char buf[256];
                char *name = getenv("USER");
                snprintf(buf, sizeof(buf), "user=%s", name);
            }
        """)
        assert len(results) == 0

    def test_local_string_no_taint(self, tmp_path: Path) -> None:
        """A locally-constructed string (no external source) is not tainted."""
        results = _run(tmp_path, """\
            #include <stdio.h>
            void f(void) {
                char fmt[] = "hello %d";
                printf(fmt, 42);
            }
        """)
        assert len(results) == 0

    def test_argv_to_snprintf_format_flagged(self, tmp_path: Path) -> None:
        results = _run(tmp_path, """\
            #include <stdio.h>
            void f(int argc, char **argv) {
                char buf[256];
                if (argc > 1)
                    snprintf(buf, sizeof(buf), argv[1], 42);
            }
        """)
        assert len(results) == 1
