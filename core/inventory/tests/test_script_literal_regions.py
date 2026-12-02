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




def test_multiple_quoted_heredocs_are_queued_in_source_order():
    source = "cat <<'A' <<'B'\nphantom_a() { :; }\nA\nphantom_b() { :; }\nB\nreal() { :; }\n"
    assert [f.name for f in ShellExtractor().extract("script.sh", source)] == ["real"]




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
    assert len(shell_brace_ends("f() {\n" * 20000, starts)) == len(starts)










