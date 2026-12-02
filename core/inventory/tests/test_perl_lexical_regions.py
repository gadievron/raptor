"""Finite Perl lexical evidence never hides executable interpolation."""
import pytest

from core.inventory.perl_literal import PerlLexicalLimits, lexical_perl_view


@pytest.mark.parametrize("literal", [
    "'\nsub phantom {}\n'", "q{\nsub phantom {}\n}",
    "q(\nsub phantom {}\n)", "q!\nsub phantom {}\n!",
    "qw{\nsub phantom {}\n}", "q{nested {\nsub phantom {}\n}}",
])
def test_proven_noninterpolating_regions_preserve_physical_coordinates(literal):
    source = "my $value = " + literal + ";\nsub real {}\n"
    view = lexical_perl_view(source)
    assert view.reasons == ()
    assert "phantom" not in view.text and "sub real {}" in view.text
    assert len(view.text) == len(source)
    assert [i for i, char in enumerate(view.text) if char in "\r\n"] == [
        i for i, char in enumerate(source) if char in "\r\n"]


def test_later_pod_and_data_are_admitted_only_outside_literals():
    source = "my $value = q{\n__END__\n};\n=pod\nsub prose {}\n=cut\nsub real {}\n__DATA__\nsub payload {}\n"
    view = lexical_perl_view(source)
    assert view.reasons == ()
    assert "sub real {}" in view.text
    assert not any(name in view.text for name in ("prose", "payload", "__END__"))


@pytest.mark.parametrize(("suffix", "reason"), [
    ('"${\\do { sub executable {} }}";\nsub later {}\n', "perl-interpolating-quote-unmodelled"),
    ('`command`;\nsub later {}\n', "perl-interpolating-quote-unmodelled"),
    ("qr{(?{ sub executable {} })};\n", "perl-executable-quote-operator-unmodelled"),
    ("<<'END';\nsub uncertain {}\nEND\n", "perl-heredoc-or-shift-unmodelled"),
    ("1 / 2;\nsub later {}\n", "perl-regex-or-division-unmodelled"),
])
def test_ambiguous_suffix_is_preserved_and_proven_prefix_survives(suffix, reason):
    prefix = "my $data = q{\nsub phantom {}\n};\n"
    source = prefix + "my $next = " + suffix
    view = lexical_perl_view(source)
    assert view.reasons == (reason,)
    assert "phantom" not in view.text
    assert view.text.endswith(suffix)


def test_function_named_q_cannot_be_masked_as_literal_operator():
    source = "sub q {\nsub nested {}\n}\n"
    view = lexical_perl_view(source)
    assert view.text == source
    assert view.reasons == ("perl-quote-operator-context-unmodelled",)


def test_legacy_package_separator_does_not_consume_later_code():
    source = "Foo'bar();\nsub real {}\n"
    view = lexical_perl_view(source)
    assert view.text == source and view.reasons == ()


@pytest.mark.parametrize(("source", "limits", "reason"), [
    ("q{abc}", PerlLexicalLimits(source_chars=3), "perl-lexical-source-budget"),
    ("q{{{}}}", PerlLexicalLimits(nesting=2), "perl-lexical-nesting-budget"),
    ("q{one}; q{two};", PerlLexicalLimits(regions=1), "perl-lexical-region-budget"),
    ("q{unclosed", PerlLexicalLimits(), "perl-lexical-unterminated-quote"),
])
def test_work_limits_are_explicit(source, limits, reason):
    view = lexical_perl_view(source, limits=limits)
    assert view.reasons == (reason,)
    assert len(view.text) == len(source)


def test_crlf_escaped_delimiter_and_comment_preserve_following_definition():
    source = "my $v = q{escaped \\} still data\r\nsub phantom {}\r\n}; # q{unterminated\r\nsub real {}\r\n"
    view = lexical_perl_view(source)
    assert view.reasons == ()
    assert "phantom" not in view.text and "sub real {}" in view.text
    assert view.text.count("\r\n") == source.count("\r\n")


@pytest.mark.parametrize("source", ["my $v = {q};\nsub real {}\n",
                                    "my $v = q;\nsub real {}\n",
                                    "my $v = q #comment\nsub real {}\n"])
def test_ambiguous_bareword_or_comment_delimiter_cannot_hide_code(source):
    view = lexical_perl_view(source)
    assert view.text == source
    assert view.reasons == ("perl-quote-delimiter-unmodelled",)
