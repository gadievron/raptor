"""Exercise suffix dispatch through the maintained source-view public API."""

import pytest

from core.audit.source_view import sanitized_view, sanitized_view_with_status


def _same_positions(source, view):
    assert len(view) == len(source)
    assert [i for i, ch in enumerate(view) if ch == "\n"] == [
        i for i, ch in enumerate(source) if ch == "\n"
    ]


@pytest.mark.parametrize("suffix", [".pyw", ".PYW"])
def test_gui_python_hash_and_multiline_strings(suffix):
    source = '# inert_comment\ntext = """inert_triple\n/* literal only */\n"""\nlive_call(value)\n'
    result = sanitized_view_with_status(source, "application" + suffix)
    _same_positions(source, result.text)
    assert "inert_comment" not in result.text
    assert "inert_triple" not in result.text
    assert "literal only" not in result.text
    assert "live_call(value)" in result.text
    assert not result.ambiguous
    assert result.text == sanitized_view(source, language="python")


@pytest.mark.parametrize("suffix", [".pyw", ".PYW"])
def test_gui_python_keep_strings_still_removes_comments(suffix):
    source = '# inert_comment\ntext = """kept_literal\n# string data\n"""\nlive_call(value)\n'
    view = sanitized_view(source, "application" + suffix, keep_strings=True)
    _same_positions(source, view)
    assert "inert_comment" not in view
    assert "kept_literal" in view and "# string data" in view
    assert "live_call(value)" in view


@pytest.mark.parametrize("suffix", [".pm", ".PM"])
def test_perl_module_pod_hash_and_sigil_remain_distinct(suffix):
    source = '=pod\ninert_documentation\n=cut\n# inert_comment\nmy $last = $#items;\nlive_call($last);\n'
    result = sanitized_view_with_status(source, "Module" + suffix)
    _same_positions(source, result.text)
    assert "inert_documentation" not in result.text
    assert "inert_comment" not in result.text
    assert "$#items" in result.text
    assert "live_call($last)" in result.text
    assert not result.ambiguous
    assert result.text == sanitized_view(source, language="perl")


@pytest.mark.parametrize("suffix", [".mts", ".cts", ".MTS", ".CTS"])
def test_typescript_module_template_text_and_executable_interpolation(suffix):
    source = 'const q = `inert_literal\n/* string data ${live_call(value)} more_data`;\nafter_call(); // inert_comment\n'
    result = sanitized_view_with_status(source, "module" + suffix)
    _same_positions(source, result.text)
    assert "inert_literal" not in result.text and "more_data" not in result.text
    assert "inert_comment" not in result.text
    assert "live_call(value)" in result.text and "after_call()" in result.text
    assert not result.ambiguous
    assert result.text == sanitized_view(source, language="typescript")


@pytest.mark.parametrize("suffix", [".mts", ".cts"])
def test_typescript_module_keep_strings_does_not_eat_following_code(suffix):
    source = 'const q = `kept_literal\n/* string data */`;\nafter_call(); // inert_comment\n'
    view = sanitized_view(source, "module" + suffix, keep_strings=True)
    _same_positions(source, view)
    assert "kept_literal" in view and "/* string data */" in view
    assert "after_call()" in view and "inert_comment" not in view


def test_explicit_language_override_precedes_new_suffixes():
    source = '# hash_data\nlive_call();\n'
    assert "hash_data" not in sanitized_view(source, "application.pyw")
    assert "hash_data" in sanitized_view(source, "application.pyw", language="c")
    assert sanitized_view(source, "module.mts", language="python") == sanitized_view(
        source, language="python"
    )


def test_existing_c_uppercase_and_unknown_fallback_are_unchanged():
    source = 'const char *q = R"tag(inert_literal)tag"; live_call(); // inert_comment\n'
    assert sanitized_view(source, "unit.C") == sanitized_view(source, "unit.cpp")
    assert sanitized_view(source, "unit.unknown") == sanitized_view(source)
    assert "live_call()" in sanitized_view(source, "unit.C")
