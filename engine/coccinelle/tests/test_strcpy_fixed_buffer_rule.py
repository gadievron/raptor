"""Tests for the strcpy_fixed_buffer Coccinelle rule."""

import shutil
from pathlib import Path

import pytest

from engine.coccinelle.tests._rule_runner import run_rule

RULE = Path(__file__).resolve().parents[1] / "rules" / "strcpy_fixed_buffer.cocci"

pytestmark = pytest.mark.skipif(
    shutil.which("spatch") is None, reason="coccinelle not installed",
)


class TestStrcpyFixedBuffer:

    def test_strcpy_into_stack_array(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <string.h>
            void f(char *src) {
                char buf[64];
                strcpy(buf, src);
            }
        """, RULE)
        assert len(results) == 1
        assert results[0]["rule"] == "strcpy_fixed_buffer"

    def test_strcat_into_stack_array(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <string.h>
            void f(char *src) {
                char buf[128];
                buf[0] = '\\0';
                strcat(buf, src);
            }
        """, RULE)
        assert len(results) == 1

    def test_sprintf_into_stack_array(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <stdio.h>
            void f(char *name) {
                char msg[80];
                sprintf(msg, "hello %s", name);
            }
        """, RULE)
        assert len(results) == 1

    def test_gets_always_flagged(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <stdio.h>
            void f(void) {
                char *p = 0;
                gets(p);
            }
        """, RULE)
        assert len(results) == 1
        assert "gets()" in results[0]["message"]

    def test_literal_source_is_safe(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <string.h>
            void f(void) {
                char buf[64];
                strcpy(buf, "short");
            }
        """, RULE)
        assert len(results) == 0

    def test_heap_destination_not_flagged(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <string.h>
            #include <stdlib.h>
            void f(char *src) {
                char *buf = malloc(256);
                strcpy(buf, src);
            }
        """, RULE)
        assert len(results) == 0

    def test_strncpy_not_flagged(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <string.h>
            void f(char *src) {
                char buf[64];
                strncpy(buf, src, sizeof(buf) - 1);
                buf[63] = '\\0';
            }
        """, RULE)
        assert len(results) == 0

    def test_sprintf_precision_bounded_not_flagged(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <stdio.h>
            void f(char *name) {
                char buf[64];
                sprintf(buf, "%.50s", name);
            }
        """, RULE)
        assert len(results) == 0

    def test_sprintf_precision_with_flags_not_flagged(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <stdio.h>
            void f(char *name) {
                char buf[64];
                sprintf(buf, "%-10.50s", name);
            }
        """, RULE)
        assert len(results) == 0

    def test_sprintf_width_only_is_flagged(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <stdio.h>
            void f(char *name) {
                char buf[64];
                sprintf(buf, "%10s", name);
            }
        """, RULE)
        assert len(results) == 1

    def test_sprintf_mixed_bounded_and_nonstring(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <stdio.h>
            void f(char *name, int id) {
                char buf[80];
                sprintf(buf, "hello %.10s, id=%d", name, id);
            }
        """, RULE)
        assert len(results) == 0

    def test_sprintf_dynamic_format_flagged(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <stdio.h>
            void f(char *fmt, char *name) {
                char buf[64];
                sprintf(buf, fmt, name);
            }
        """, RULE)
        assert len(results) == 1

    def test_global_array_not_flagged(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <string.h>
            char g_buf[256];
            void f(char *src) {
                strcpy(g_buf, src);
            }
        """, RULE)
        assert len(results) == 0

    def test_struct_member_not_flagged(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <string.h>
            struct S { char name[64]; };
            void f(struct S *s, char *src) {
                strcpy(s->name, src);
            }
        """, RULE)
        assert len(results) == 0

    def test_alloca_not_flagged(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <string.h>
            #include <alloca.h>
            void f(char *src, int n) {
                char *buf = alloca(n);
                strcpy(buf, src);
            }
        """, RULE)
        assert len(results) == 0

    def test_strcpy_from_argv(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <string.h>
            int main(int argc, char **argv) {
                char buf[256];
                strcpy(buf, argv[1]);
            }
        """, RULE)
        assert len(results) == 1

    def test_strcat_in_loop(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <string.h>
            void f(char **items, int n) {
                char buf[1024];
                buf[0] = 0;
                for (int i = 0; i < n; i++)
                    strcat(buf, items[i]);
            }
        """, RULE)
        assert len(results) == 1
