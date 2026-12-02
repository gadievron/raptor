"""Outer include whitespace preserves captured names, not regex match spans."""
import re

import pytest

from core.audit.member_copy_observation import MemberCopyLayout, member_copy_layout


@pytest.mark.parametrize("raw, expected", [
    (b'#include "message.h"', [b"message.h"]),
    (b'\r\n\v\f\t #include\t"message.h"\v\f\r\n\n', [b"message.h"]),
    (b'#include\n\v\f"message.h"\r\n', [b"message.h"]),
    (b'#include "message.h"\n\n#include "other.h"\n', [b"message.h", b"other.h"]),
    (b'#include "message.h"\r\n \t\r\n#include "message.h"\n', [b"message.h", b"message.h"]),
    (b'#include "../message.h"\n', []),
    (b'#include "message.h" // comment\n', []),
    (b'x #include "message.h"\n', []),
    (b'#include "message.h\n', []),
])
def test_real_layout_keeps_original_include_capture_list(tmp_path, raw, expected):
    old = re.findall(rb'^\s*#include\s+"([A-Za-z_][A-Za-z0-9_]*\.h)"\s*$', raw, re.MULTILINE)
    assert old == expected
    (tmp_path / "caller.c").write_bytes(raw)
    layout = member_copy_layout(tmp_path, file="caller.c", function="read", line=1)
    if len(expected) != 1:
        assert layout is None
    else:
        header = expected[0].decode("ascii")
        assert layout == MemberCopyLayout("caller.c", header[:-2] + ".c", header, "read")


def test_outer_whitespace_preserves_capture_order_across_short_combinations(tmp_path):
    whitespace = (b"", b" ", b"\t", b"\r", b"\n", b"\v", b"\f", b"\r\n", b" \n\t\v\f")
    old = re.compile(rb'^\s*#include\s+"([A-Za-z_][A-Za-z0-9_]*\.h)"\s*$', re.MULTILINE)
    new = re.compile(rb'^[^\S\n]*#include\s+"([A-Za-z_][A-Za-z0-9_]*\.h)"[^\S\n]*$', re.MULTILINE)
    for before in whitespace:
        for after in whitespace:
            for middle in (b" ", b"\t", b"\n\v\f"):
                raw = before + b"#include" + middle + b'"message.h"' + after
                assert old.findall(raw) == new.findall(raw) == [b"message.h"]
                multiple = raw + b'\n#include "other.h"\n'
                assert old.findall(multiple) == new.findall(multiple) == [b"message.h", b"other.h"]
    (tmp_path / "caller.c").write_bytes(b'\n\v\f#include "message.h"\r\n')
    assert member_copy_layout(tmp_path, file="caller.c", function="read", line=1) == MemberCopyLayout(
        "caller.c", "message.c", "message.h", "read")


def test_layout_rejects_multiple_and_maximum_bounded_blank_input(tmp_path):
    path = tmp_path / "caller.c"
    path.write_bytes(b"\n" * 32768)
    assert member_copy_layout(tmp_path, file="caller.c", function="read", line=1) is None
    path.write_bytes(b"\n" * 32769)
    assert member_copy_layout(tmp_path, file="caller.c", function="read", line=1) is None
    path.write_bytes(b'#include "message.h"\n#include "message.h"\n')
    assert member_copy_layout(tmp_path, file="caller.c", function="read", line=1) is None
