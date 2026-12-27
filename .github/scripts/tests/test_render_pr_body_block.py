"""Behavior tests for the PR-body block renderer.

The renderer's job is to make upstream-derived text INERT inside an
auto-PR body: no embedded line may close the fence early, no control
or bidi character may survive raw, and the block is length-bounded
with an explicit elision marker.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

_SCRIPT = Path(__file__).resolve().parents[1] / "render_pr_body_block.py"


@pytest.fixture(scope="module")
def mod():
    with patch.object(sys, "path", [str(_SCRIPT.parent), *sys.path]):
        import render_pr_body_block as module
    if module.__file__ is None or Path(module.__file__).resolve() != _SCRIPT:
        raise ImportError("renderer belongs to a different source tree")
    return module


def _longest_backtick_run(text: str) -> int:
    return max((len(m) for m in re.findall(r"`+", text)), default=0)


class TestFenceEscape:
    def test_fence_outruns_embedded_backtick_runs(self, mod):
        content = "benign line\n```\nfence-breaker\n`````\nlonger run\n"
        block = mod.render_block(content)
        first, *body, last = block.splitlines()
        # The opening line is <fence>text, the closing line the bare
        # fence; both must be strictly longer than any run inside, or
        # an embedded line closes the fence early and everything after
        # it renders as active markup.
        n = len(last)
        assert last == "`" * n
        assert first == "`" * n + "text"
        assert _longest_backtick_run("\n".join(body)) < n

    def test_backtick_free_content_still_gets_a_fence(self, mod):
        lines = mod.render_block("plain text\n").splitlines()
        first, last = lines[0], lines[-1]
        # CommonMark minimum fence is 3; the renderer floors at
        # MIN_FENCE so the wrapper is always a valid fence.
        assert first == "`" * mod.MIN_FENCE + "text"
        assert last == "`" * mod.MIN_FENCE


class TestNonPrintableEscaping:
    def test_ansi_and_bidi_become_visible_escapes(self, mod):
        content = "name\x1b[8m hidden ‮evil‬\n"
        block = mod.render_block(content)
        assert "\x1b" not in block and "‮" not in block
        assert "\\x1b" in block and "\\u202e" in block

    def test_newlines_survive_as_structure(self, mod):
        block = mod.render_block("line one\nline two\n")
        assert "line one\nline two" in block
        assert "\\n" not in block


class TestTruncation:
    def test_oversized_content_is_elided_with_marker(self, mod):
        block = mod.render_block("x" * 50 + "\ny" * 10, max_chars=50)
        assert "elided" in block
        assert "truncated at 50 characters" in block

    def test_content_under_the_bound_is_untouched(self, mod):
        # Two-direction pin for the bound: under the cap, no marker.
        block = mod.render_block("x" * 49, max_chars=50)
        assert "elided" not in block
        assert "x" * 49 in block

    def test_fence_is_computed_after_truncation(self, mod):
        # A long backtick run that is CUT by truncation must not
        # inflate the fence; one that SURVIVES must still be outrun.
        content = "``````````" + "z" * 100
        block = mod.render_block(content, max_chars=12)
        first = block.splitlines()[0]
        assert first == "`" * 11 + "text"


class TestMainEntry:
    def test_renders_file_to_stdout(self, mod, tmp_path, capsys):
        f = tmp_path / "in.txt"
        f.write_text("hello ``` world\n", encoding="utf-8")
        assert mod.main(["--file", str(f)]) == 0
        out = capsys.readouterr().out
        assert "hello ``` world" in out
        assert out.startswith("`" * 4)

    def test_missing_file_renders_fallback(self, mod, tmp_path, capsys):
        ghost = tmp_path / "ghost.txt"
        assert mod.main(
            ["--file", str(ghost), "--fallback", "(status unavailable)"]
        ) == 0
        out = capsys.readouterr().out
        assert "(status unavailable)" in out

    def test_empty_file_renders_fallback(self, mod, tmp_path, capsys):
        f = tmp_path / "empty.txt"
        f.write_text("  \n\n", encoding="utf-8")
        assert mod.main(
            ["--file", str(f), "--fallback", "(nothing captured)"]
        ) == 0
        assert "(nothing captured)" in capsys.readouterr().out

    def test_max_chars_flag_reaches_the_renderer(self, mod, tmp_path,
                                                 capsys):
        f = tmp_path / "big.txt"
        f.write_text("a" * 100, encoding="utf-8")
        assert mod.main(["--file", str(f), "--max-chars", "10"]) == 0
        assert "elided" in capsys.readouterr().out
