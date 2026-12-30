"""A compiler answer that the sandbox cut short never refutes anything."""

from __future__ import annotations

import subprocess

import pytest

from core.audit import compiler_sweep
from core.audit.run_memo import BoundedMemo
from core.sandbox._capture import record_truncation

CLANG = "/nonexistent/clang"
SOURCE = "void f(char *p) {\n    p[0] = 1;\n}\n"


@pytest.fixture
def sweep(tmp_path, monkeypatch):
    """Check the file with a stand-in Clang that prints the given text."""
    target = tmp_path / "project"
    target.mkdir()
    source = target / "f.c"
    source.write_text(SOURCE, encoding="utf-8")
    monkeypatch.setattr(compiler_sweep, "_gcc_analyzer", lambda: None)
    monkeypatch.setattr(compiler_sweep, "_clang_path", lambda: CLANG)

    def run(*, diagnostics="", preprocessed="", cut=""):
        def answer(cmd, **_options):
            if "-E" in cmd:
                done = subprocess.CompletedProcess(
                    cmd, 0, f'# 1 "{source}"\n{SOURCE}{preprocessed}', "")
                if cut == "preprocessed":
                    record_truncation(done, stdout=True)
                return done
            done = subprocess.CompletedProcess(
                cmd, 0, "", diagnostics.format(file=source))
            if cut == "diagnostics":
                record_truncation(done, stderr=True)
            return done

        monkeypatch.setattr("core.sandbox.context.run", answer)
        return compiler_sweep.run_compiler_analyzer_sweep(
            target_path=target, file_path="f.c", function_name="f",
            hypothesis="use of `p` after free", cwe="CWE-416",
            line_start=1, line_end=3, tu_cache=BoundedMemo(8),
        )

    return run


def test_silence_in_a_complete_answer_still_refutes(sweep):
    assert sweep(preprocessed="// \u4f60\u597d\n").outcome == "refuted"


def test_cut_preprocessed_text_does_not_refute(sweep):
    result = sweep(preprocessed="// \u4f60\u597d\n", cut="preprocessed")
    assert result.outcome == "inconclusive"
    assert compiler_sweep.PP_TEXT_CUT in result.errors[0]


def test_silence_in_cut_diagnostics_does_not_refute(sweep):
    result = sweep(cut="diagnostics")
    assert result.outcome == "error"
    assert result.errors == [compiler_sweep.DIAGNOSTICS_CUT]


@pytest.mark.parametrize("cut", ["", "diagnostics"])
def test_a_match_counts_whether_or_not_more_followed(sweep, cut):
    result = sweep(cut=cut, diagnostics=(
        "{file}:2:5: warning: Use of memory after it is freed [unix.Malloc]\n"
        "    p[0] = 1;\n"))
    assert result.outcome == "confirmed"
    assert [match["line"] for match in result.matches] == [2]
