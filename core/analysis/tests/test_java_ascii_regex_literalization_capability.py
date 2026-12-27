"""Regex literalization is known String content, never regex execution."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder


@pytest.fixture(autouse=True)
def _original_origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / "core/analysis/const_fold_java.py"
    pins = tuple(os.environ.get(key) for key in ("ANALYSIS_REGEX_QUOTE_ROOT", "ANALYSIS_REGEX_QUOTE_SHA256"))
    if any(value is not None for value in pins):
        assert all(pins), "partial regex-quote diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _index(expression, *, imports="import java.util.regex.Pattern; import java.util.regex.Matcher;", parameters="String unknown", members="", owner="class C", java=None, root=None):
    prefix = imports + "\n" + owner + " { " + members + " void m(" + parameters + ") {\n"
    source = prefix + "Object result = " + expression + ";\n} }\n"
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1), java_file_path=java, repo_root=root)
    line = prefix.count("\n") + 1
    if not index.ok:
        from core.source.java_unicode import java_unicode_unverified
        assert java_unicode_unverified(source, language="java"), "unexpected source admission failure"
        assert folder._parser() is not None, "original retained Java grammar required"
        assert index.rhs_at(line, "result") is None
        return index, None
    rhs = index.rhs_at(line, "result")
    assert rhs is not None and rhs.text == expression.encode("utf-8")
    assert rhs.start_point[0] == line - 1
    return index, rhs


def _fold(expression, *, allow=False, **context):
    index, rhs = _index(expression, **context)
    return folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=allow)


@pytest.mark.parametrize("expression,expected", [
    ('Pattern.quote("")', r"\Q\E"),
    ('Pattern.quote("a.*$[x]")', r"\Qa.*$[x]\E"),
    ('Matcher.quoteReplacement("plain")', "plain"),
    ('Matcher.quoteReplacement("$1")', r"\$1"),
    (r'Matcher.quoteReplacement("a\\b$")', r"a\\b\$"),
    ('Matcher.quoteReplacement("")', ""),
])
@pytest.mark.parametrize("allow", [False, True])
def test_original_indexed_literalization_has_exact_manual_content(expression, expected, allow):
    actual = _fold(expression, allow=allow)
    assert type(actual) is str and actual == expected, ascii(actual)


def test_original_content_consumers_and_reference_boundary():
    assert _fold('Pattern.quote("a.*").length()') == 7
    assert _fold('Matcher.quoteReplacement("$1").substring(1)') == '$1'
    assert _fold(r'Matcher.quoteReplacement("$1").equals("\\$1")') is True
    assert _fold(r'Pattern.quote("x") == "\\Qx\\E"') is folder.REFUSE
    assert _fold('Matcher.quoteReplacement("x") == "x"') is folder.REFUSE


@pytest.mark.parametrize("expression", [
    r'Pattern.quote("a\\b")', 'Pattern.quote(unknown)', 'Matcher.quoteReplacement(unknown)',
    'Pattern.quote("a" + "b")', 'Matcher.quoteReplacement(null)',
    "Matcher.quoteReplacement('x')", 'Pattern.quote()', 'Pattern.quote("x", "y")',
    'Matcher.quoteReplacement("é")', 'Pattern.compile("x")', 'Pattern.matches("x", "x")',
])
@pytest.mark.parametrize("allow", [False, True])
def test_unknown_overloads_regex_execution_and_unmodeled_content_refuse(expression, allow):
    assert _fold(expression, allow=allow) is folder.REFUSE


@pytest.mark.parametrize("context", [
    {"imports": ""}, {"imports": "import project.Pattern;"},
    {"parameters": "Object Pattern"}, {"owner": "class C extends Object"},
    {"owner": "class C<T>"}, {"imports": "import java.util.regex.Pattern; import static project.Names.*;"},
    {"members": "// raw \\u0061\n"}, {"members": "// é\n"},
])
def test_authentic_target_and_source_guards_remain_required(context):
    assert _fold('Pattern.quote("x")', **context) is folder.REFUSE


def test_output_growth_and_source_caps_precede_materialization():
    assert _fold('Pattern.quote("' + 'x' * 4092 + '")') == '\\Q' + 'x' * 4092 + '\\E'
    assert _fold('Pattern.quote("' + 'x' * 4093 + '")') is folder.REFUSE
    assert _fold('Matcher.quoteReplacement("' + '$' * 2048 + '")') == '\\$' * 2048
    assert _fold('Matcher.quoteReplacement("' + '$' * 2049 + '")') is folder.REFUSE
    assert _fold('Matcher.quoteReplacement("x")', members=' ' * 65537) is folder.REFUSE
    index, rhs = _index('Pattern.quote("x")')
    assert folder.fold_expr(rhs, lambda _name, _depth: 'x') is folder.REFUSE


def test_old_byte_constructor_and_bigdecimal_adapters_stay():
    assert _fold('new String(new byte[]{65,66},"US-ASCII")', imports='import java.lang.String;') == 'AB'
    assert _fold('new BigDecimal("1.20").compareTo(new BigDecimal("1.2"))', imports='import java.math.BigDecimal;') == 0


@pytest.mark.parametrize("target,method", [("Pattern", "quote"), ("Matcher", "quoteReplacement")])
def test_original_owned_custom_target_summary_priority_is_preserved(target, method, tmp_path):
    owner_dir = tmp_path / "project"
    owner_dir.mkdir()
    (owner_dir / (target + ".java")).write_text(
        "package project; public class " + target + " { public static String " + method + "(String ignored) { return \"custom\"; } }\n")
    caller_dir = tmp_path / "app"
    caller_dir.mkdir()
    caller = caller_dir / "C.java"
    imports = "package app;\nimport project." + target + ";"
    expression = target + "." + method + '("x")'
    source = imports + "\nclass C {  void m(String unknown) {\nObject result = " + expression + ";\n} }\n"
    caller.write_text(source)
    actual = _fold(expression, imports=imports, java=str(caller), root=str(tmp_path))
    assert type(actual) is str and actual == "custom"


@pytest.mark.parametrize("context", [
    {"parameters": "Object Matcher"},
    {"imports": "import project.Matcher;"},
    {"imports": "import java.util.regex.Matcher; import static project.Names.*;"},
])
def test_matcher_target_guard_cannot_borrow_pattern_authority(context):
    assert _fold('Matcher.quoteReplacement("$1")', **context) is folder.REFUSE
