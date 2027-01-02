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
