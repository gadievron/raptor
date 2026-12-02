"""Same-file WUR visibility and view-construction policy controls."""
import ast
import builtins
from collections import deque
from pathlib import Path
import re
from types import SimpleNamespace
from typing import cast

import pytest


@pytest.fixture
def load():
    def build(view_text, *, ambiguous=False, refusal=None, import_refusal=False, splitter_adapter=False, regex_adapter=False):
        calls = []
        def view(source, file_path):
            calls.append((source, file_path))
            if refusal is not None:
                raise refusal
            return SimpleNamespace(text=view_text, ambiguous=ambiguous)
        def imports(name, globals=None, locals=None, fromlist=(), level=0):
            if name == "packages.source_intel.aliases":
                return SimpleNamespace(wur_alias_in=lambda text: "__must_check" in text)
            if name == "core.audit.source_view":
                if import_refusal:
                    raise ImportError("owned import refusal")
                return SimpleNamespace(sanitized_view_with_status=view)
            raise AssertionError("unexpected production import: " + name)
        text = (Path(__file__).resolve().parents[1] / "fail_open_verify.py").read_text()
        node = next(n for n in ast.parse(text).body if isinstance(n, ast.FunctionDef) and n.name == "_same_file_wur")
        # Consumer-local import binding; no production package import or actual lexer.
        own_builtins = dict(vars(builtins), __import__=imports)
        def split(text):
            rows = [row.removesuffix("\r") for row in text.split("\n")]
            if rows and not rows[-1]:
                rows.pop()
            return rows
        trace = {"split": 0, "iter": 0, "compile": 0, "escape": 0}
        def adapted_split(text):
            trace["split"] += 1
            return split(text)
        def source_iter(text):
            trace["iter"] += 1
            return iter(split(text))
        def adapted_compile(pattern):
            trace["compile"] += 1
            return re.compile(pattern)
        def adapted_escape(text):
            trace["escape"] += 1
            return re.escape(text)
        regex = SimpleNamespace(compile=adapted_compile, escape=adapted_escape) if regex_adapter else re
        ns = {"__builtins__": own_builtins, "re": regex, "deque": deque, "cast": cast,
              "_SEGMENT_TYPE_IMPL": type, "split_lines": adapted_split if splitter_adapter else split,
              "_SEGMENT_LINES_IMPL": split, "iter_source_lines": source_iter,
              "_WUR_COMPILE_IMPL": re.compile, "_WUR_ESCAPE_IMPL": re.escape}
        exec(compile(ast.Module(body=[node], type_ignores=[]), "selected-same-file-wur", "exec"), ns)
        ns["_same_file_wur"].policy_trace = trace
        return ns["_same_file_wur"], calls
    return build


def blank(source):
    return "".join("\n" if c == "\n" else " " for c in source)


def padded(source, size):
    return " " * max(0, size - len(source)) + source


@pytest.mark.parametrize("size", [0, 16383, 16384, 17000])
@pytest.mark.parametrize("kind", ["comment", "string", "code"])
def test_candidate_visibility(load, size, kind):
    code = "__must_check int f();"
    raw = {"comment": "/* " + code + " */", "string": '\"' + code + '\"', "code": code}[kind]
    source = padded(raw, size)
    visible = source if kind == "code" else blank(source)
    check, calls = load(visible)
    assert check(source, "f") is (kind == "code")
    assert calls == [(source, "same-file.c")]
    assert calls[0][0] is source


def test_long_opener_uses_whole_admitted_source(load):
    source = "/*" + "x" * 17000 + "\n__must_check\nint f();\n*/"
    check, calls = load(blank(source))
    assert check(source, "f") is False
    assert calls == [(source, "same-file.c")]
    assert calls[0][0] is source


@pytest.mark.parametrize("size", [0, 16383, 16384, 17000])
@pytest.mark.parametrize("raw", ["int unrelated();", "int f();"])
def test_no_raw_witness_never_builds_view(load, size, raw):
    source = padded(raw, size)
    check, calls = load("__must_check int f();")
    assert check(source, "f") is False
    assert calls == []


@pytest.mark.parametrize("size", [0, 16384])
@pytest.mark.parametrize("separator", ["\n", "\r\n"])
@pytest.mark.parametrize("distance,expected,views", [(2, True, 1), (3, False, 0)])
def test_window_boundary(load, size, separator, distance, expected, views):
    source = padded(separator.join(["__must_check"] + ["int x;"] * (distance - 1) + ["int f();"]), size)
    check, calls = load(source)
    assert check(source, "f") is expected
    assert len(calls) == views


@pytest.mark.parametrize("separator", ["\r", "\v", "\f", "\x85", "\u2028", "\u2029"])
@pytest.mark.parametrize("size", [0, 16384])
def test_non_lf_separators_do_not_expand_window(load, separator, size):
    source = padded(separator.join(["__must_check", "int x;", "int y;", "int f();"]), size)
    check, calls = load(source)
    assert check(source, "f") is True
    assert calls == [(source, "same-file.c")]
    assert calls[0][0] is source


def test_ambiguous_view_withholds(load):
    source = "__must_check int f();"
    check, calls = load(source, ambiguous=True)
    assert check(source, "f") is False
    assert calls == [(source, "same-file.c")]
    assert calls[0][0] is source


@pytest.mark.parametrize("error", [OSError("owned refusal"), ValueError("owned refusal"), ImportError("owned refusal")])
def test_expected_view_refusal_withholds(load, error):
    check, calls = load("", refusal=error)
    assert check("__must_check int f();", "f") is False
    assert len(calls) == 1


def test_view_import_refusal_withholds(load):
    check, calls = load("", import_refusal=True)
    assert check("__must_check int f();", "f") is False
    assert calls == []


@pytest.mark.parametrize("size", [0, 16384])
def test_multiple_candidates_build_one_view(load, size):
    decoy = "/* __must_check int f(); */"
    suffix = "\nint x;\nint y;\n__must_check int f();"
    source = padded(decoy + suffix, size)
    visible = " " * (len(source) - len(decoy + suffix)) + blank(decoy) + suffix
    check, calls = load(visible)
    assert check(source, "f") is True
    assert calls == [(source, "same-file.c")]
    assert calls[0][0] is source


def test_no_cross_invocation_cache(load):
    source = "__must_check int f();"
    check, calls = load(source)
    assert check(source, "f") is True
    assert check(source, "f") is True
    assert calls == [(source, "same-file.c"), (source, "same-file.c")]
    assert all(received is source for received, _ in calls)


def test_unexpected_view_error_propagates(load):
    check, calls = load("", refusal=RuntimeError("owned unexpected"))
    with pytest.raises(RuntimeError, match="owned unexpected"):
        check("__must_check int f();", "f")
    assert len(calls) == 1


@pytest.mark.parametrize("adapter", ["splitter", "regex", "source_subclass", "tail_subclass"])
def test_adapter_eligibility_follows_supplied_text_types(load, adapter):
    class Text(str):
        pass
    source = padded("__must_check int f();", 17000)
    tail = Text("f") if adapter == "tail_subclass" else "f"
    if adapter == "source_subclass":
        source = Text(source)
    check, calls = load(source, splitter_adapter=adapter == "splitter", regex_adapter=adapter == "regex")
    assert check(source, tail) is True
    assert calls == [(source, "same-file.c")]
    assert calls[0][0] is source
    if adapter == "splitter":
        assert check.policy_trace["split"] == 2
        assert check.policy_trace["iter"] == 0
    elif adapter == "regex":
        assert check.policy_trace["compile"] == 2
        assert check.policy_trace["escape"] == 2
        assert check.policy_trace["iter"] == 2
    else:
        assert check.policy_trace["iter"] == 0


@pytest.mark.parametrize("adapter", ["splitter", "regex", "source_subclass", "tail_subclass"])
def test_adapter_without_raw_witness_still_builds_zero_views(load, adapter):
    class Text(str):
        pass
    source = padded("int unrelated();", 17000)
    tail = Text("f") if adapter == "tail_subclass" else "f"
    if adapter == "source_subclass":
        source = Text(source)
    check, calls = load(source, splitter_adapter=adapter == "splitter", regex_adapter=adapter == "regex")
    assert check(source, tail) is False
    assert calls == []

def test_source_subclass_normalised_to_plain_view_uses_streaming_recheck(load):
    class Text(str):
        pass
    source = Text(padded("__must_check int f();", 17000))
    visible = str(source)
    assert type(visible) is str
    check, calls = load(visible)
    assert check(source, "f") is True
    assert calls == [(source, "same-file.c")]
    assert calls[0][0] is source
    assert check.policy_trace["iter"] == 1
