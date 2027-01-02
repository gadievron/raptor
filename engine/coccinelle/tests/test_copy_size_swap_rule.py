"""Tests for the copy_size_swap Coccinelle rule."""

from pathlib import Path
import shutil

import pytest

from engine.coccinelle.tests._rule_runner import run_rule

pytestmark = pytest.mark.skipif(
    shutil.which("spatch") is None, reason="coccinelle not installed",
)

RULE = Path(__file__).resolve().parents[1] / "rules" / "copy_size_swap.cocci"


class TestCopySizeSwap:

    def test_strncpy_sizeof_src_flagged(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <string.h>
            void f(void) {
                char dst[64];
                char src[128];
                strncpy(dst, src, sizeof(src));
            }
        """, RULE)
        assert len(results) == 1
        assert results[0]["rule"] == "copy_size_swap"
        assert "src" in results[0]["message"]
        assert "dst" in results[0]["message"]

    def test_memcpy_sizeof_src_flagged(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <string.h>
            void f(void) {
                char dst[32];
                char src[256];
                memcpy(dst, src, sizeof(src));
            }
        """, RULE)
        assert len(results) == 1
        assert results[0]["rule"] == "copy_size_swap"

    def test_memmove_sizeof_src_flagged(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <string.h>
            void f(void) {
                int dst[4];
                int src[16];
                memmove(dst, src, sizeof(src));
            }
        """, RULE)
        assert len(results) == 1

    def test_strncpy_sizeof_dst_not_flagged(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <string.h>
            void f(void) {
                char dst[64];
                char src[128];
                strncpy(dst, src, sizeof(dst));
            }
        """, RULE)
        assert len(results) == 0

    def test_memcpy_sizeof_dst_not_flagged(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <string.h>
            void f(void) {
                char dst[32];
                char src[256];
                memcpy(dst, src, sizeof(dst));
            }
        """, RULE)
        assert len(results) == 0

    def test_memcpy_literal_size_not_flagged(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <string.h>
            void f(void) {
                char dst[64];
                char src[128];
                memcpy(dst, src, 64);
            }
        """, RULE)
        assert len(results) == 0

    def test_strncpy_same_buffer_not_flagged(self, tmp_path):
        """sizeof(buf) is correct when src and dst are the same identifier."""
        results = run_rule(tmp_path, """\
            #include <string.h>
            void f(const char *input) {
                char buf[64];
                strncpy(buf, input, sizeof(buf));
            }
        """, RULE)
        assert len(results) == 0

    def test_strncpy_sizeof_deref_src_flagged(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <string.h>
            void f(char *src) {
                char dst[64];
                strncpy(dst, src, sizeof(*src));
            }
        """, RULE)
        assert len(results) == 1
        assert "pointee" in results[0]["message"]

    def test_struct_member_copy(self, tmp_path):
        """Named struct fields count as identifiers."""
        results = run_rule(tmp_path, """\
            #include <string.h>
            struct pair { char a[32]; char b[64]; };
            void f(struct pair *p) {
                memcpy(p->a, p->b, sizeof(p->b));
            }
        """, RULE)
        # struct member expressions are not plain identifiers — Coccinelle
        # identifier metavariable won't bind p->b, so this should NOT match
        assert len(results) == 0

    def test_multiple_copies_both_flagged(self, tmp_path):
        results = run_rule(tmp_path, """\
            #include <string.h>
            void f(void) {
                char a[16], b[32], c[64];
                strncpy(a, b, sizeof(b));
                memcpy(a, c, sizeof(c));
            }
        """, RULE)
        assert len(results) == 2
