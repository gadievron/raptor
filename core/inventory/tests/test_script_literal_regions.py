"""Bounded script extraction improves literal ownership, not full semantics."""
import pytest

from core.inventory.extractors import AsmExtractor, ObjCExtractor, ShellExtractor, extract_items
from core.inventory.shell_lexical import literal_shell_view, _shell_brace_ends


@pytest.mark.parametrize("opener", ["<<'TEXT'", '<<"TEXT"', r"<<\TEXT", "<<-'TEXT'"])
def test_quoted_heredoc_never_mints_payload_function(opener):
    indent = "\t" if "<<-" in opener else ""
    source = f"cat {opener}\n{indent}phantom() {{ :; }}\n{indent}TEXT\nreal() {{ :; }}\n"
    functions = ShellExtractor().extract("script.sh", source)
    assert [(f.name, f.line_start, f.line_end) for f in functions] == [("real", 4, 4)]
    view = literal_shell_view(source)
    assert len(view.text) == len(source)
    assert view.text.count("\n") == source.count("\n")
    assert not view.reasons


def test_heredoc_brace_cannot_truncate_real_function():
    source = "real() {\n  cat <<'TEXT'\n}\nphantom() { :; }\nTEXT\n  :\n}\n"
    functions = ShellExtractor().extract("script.sh", source)
    assert [(f.name, f.line_start, f.line_end) for f in functions] == [("real", 1, 7)]


def test_multiline_quotes_preserve_following_code_and_positions():
    source = "payload='\nphantom() { :; }\n'\nreal() {\n  printf '%s' '}'\n}\n"
    functions = ShellExtractor().extract("script.sh", source)
    assert [(f.name, f.line_start, f.line_end) for f in functions] == [("real", 4, 6)]


def test_posix_and_bash_forms_preserve_original_lines():
    source = "posix()\n{\n :\n}\nfunction bash_one { :; }\nfunction bash_two() { :; }\n"
    functions = ShellExtractor().extract("script.sh", source)
    assert [(f.name, f.line_start, f.line_end, f.signature) for f in functions] == [
        ("posix", 1, 4, "posix()"),
        ("bash_one", 5, 5, "bash_one()"),
        ("bash_two", 6, 6, "bash_two()"),
    ]


def test_multiple_quoted_heredocs_are_queued_in_source_order():
    source = "cat <<'A' <<'B'\nphantom_a() { :; }\nA\nphantom_b() { :; }\nB\nreal() { :; }\n"
    assert [f.name for f in ShellExtractor().extract("script.sh", source)] == ["real"]


@pytest.mark.parametrize("source,reason", [
    ("cat <<TEXT\n$(real() { :; }; real)\nTEXT\n", "shell-interpolating-heredoc-unmodelled"),
    ('payload="$(real() { :; }; real)"\n', "shell-command-substitution-unmodelled"),
    ("cat <<<'payload'\n", "shell-here-string-unmodelled"),
    (r"payload=$'quoted\'text'" + "\n", "shell-ansi-c-quote-unmodelled"),
])
def test_unsupported_forms_are_visible_and_explicitly_incomplete(source, reason):
    view = literal_shell_view(source)
    assert view.text == source
    assert view.reasons == (reason,)
    cache = {}
    extract_items("script.sh", "shell", source, _tree_cache=cache)
    assert cache["source_limitations"] == ["shell-regex-only", reason]


def test_raw_fallback_still_ignores_ordinary_quoted_and_comment_braces():
    source = "real() {\n  printf '%s' '}' # }\n  cat <<TEXT\npayload\nTEXT\n  :\n}\n"
    assert literal_shell_view(source).reasons == ("shell-interpolating-heredoc-unmodelled",)
    functions = ShellExtractor().extract("script.sh", source)
    assert [(f.name, f.line_start, f.line_end) for f in functions] == [("real", 1, 7)]


def test_large_unterminated_literal_has_one_bounded_view_and_no_phantoms():
    source = "real() {\n  cat <<'TEXT'\n" + "phantom() { }\n" * 20000
    view = literal_shell_view(source)
    assert view.reasons == ("shell-unterminated-heredoc",)
    assert [(f.name, f.line_end) for f in ShellExtractor().extract("script.sh", source)] == [("real", None)]
    # Each header's brace lookup reads one shared event index, not a suffix scan.
    starts = list(range(20000))
    assert len(_shell_brace_ends("f() {\n" * 20000, starts)) == len(starts)


def test_unicode_line_separators_are_payload_not_shell_line_boundaries():
    source = "value='a\u2028phantom() { }'\nreal() { :; }\n"
    assert [(f.name, f.line_start) for f in ShellExtractor().extract("script.sh", source)] == [("real", 2)]


def test_objc_comment_methods_are_not_definitions_and_raw_signature_survives():
    source = '/*\n- (void)phantom { }\n*/\n- (void)real { NSLog(@"}"); }\n'
    functions = ObjCExtractor().extract("object.m", source)
    assert [(f.name, f.line_start, f.line_end) for f in functions] == [("real", 4, 4)]
    assert functions[0].signature == '- (void)real { NSLog(@"}"); }'


def test_objc_plain_c_phantoms_are_filtered_with_the_same_view():
    source = "/*\nvoid phantom(void) {}\n*/\nvoid real(void) {}\n"
    assert [f.name for f in ObjCExtractor().extract("object.m", source)] == ["real"]


@pytest.mark.parametrize("directive", [".globl", ".global", "global"])
def test_all_explicit_assembly_export_operands_receive_visibility(directive):
    source = f"{directive} first, second # comment_name\nfirst:\n nop\nsecond:\n nop\nlocal:\n nop\n"
    functions = AsmExtractor().extract("routine.s", source)
    assert [(f.name, f.metadata.visibility) for f in functions] == [
        ("first", "exported"), ("second", "exported"), ("local", None)]


def test_assembly_symbol_type_suffix_preserves_existing_export():
    source = "global first:function, second:function\nfirst:\n ret\nsecond:\n ret\n"
    functions = AsmExtractor().extract("routine.asm", source)
    assert [(f.name, f.metadata.visibility) for f in functions] == [
        ("first", "exported"), ("second", "exported")]
