"""Leading Perl prose is data, while ambiguous later text stays heuristic."""
import pytest

from core.inventory import build_inventory
from core.inventory.extractors import PerlExtractor, extract_items
from core.inventory.perl_literal import _leading_perl_view


@pytest.mark.parametrize("command", ["=pod", "=head1 NAME", "=begin text", "=encoding utf8"])
def test_leading_pod_cannot_mint_phantom_subroutine(command):
    source = command + "\n\nsub phantom { }\n\n=cut\n\nsub real { return 1; }\n"
    functions = PerlExtractor().extract("module.pm", source)
    assert [(f.name, f.line_start, f.line_end) for f in functions] == [("real", 7, 7)]


def test_multiple_prologue_pod_blocks_preserve_code_positions():
    source = "#!/usr/bin/perl\n# comment\n=pod\nsub fake1 {}\n=cut\n\n=head1 NAME\nsub fake2 {}\n=cut\nsub real {}\n"
    assert [(f.name, f.line_start) for f in PerlExtractor().extract("script.pl", source)] == [("real", 10)]


@pytest.mark.parametrize("marker", ["__DATA__", "__END__"])
def test_leading_data_marker_cannot_mint_payload_functions(marker):
    source = marker + "\nsub phantom {}\n"
    assert PerlExtractor().extract("payload.pl", source) == []


def test_later_quote_like_documentation_marker_is_never_hidden():
    source = "my $text = '\n=pod\n';\nsub real {}\n"
    assert _leading_perl_view(source).text == source
    assert [f.name for f in PerlExtractor().extract("module.pm", source)] == ["real"]


def test_later_data_marker_inside_literal_is_not_interpreted():
    source = "my $text = q{\n__END__\n};\nsub real {}\n"
    assert _leading_perl_view(source).text == source
    assert [f.name for f in PerlExtractor().extract("module.pm", source)] == ["real"]


def test_ambiguous_cut_spelling_refuses_masking():
    source = "=pod\nsub uncertain {}\n=cut#suffix\nsub real {}\n"
    view = _leading_perl_view(source)
    assert view.text == source and view.reasons == ("perl-pod-cut-spelling-unmodelled",)
    cache = {}
    extract_items("module.pm", "perl", source, _tree_cache=cache)
    assert cache["source_limitations"] == ["perl-regex-only", "perl-pod-cut-spelling-unmodelled"]


def test_large_doc_to_eof_is_linear_and_explicitly_limited():
    source = "=pod\n" + "sub phantom {}\n" * 20000
    assert PerlExtractor().extract("module.pm", source) == []
    view = _leading_perl_view(source)
    assert view.reasons == ("perl-leading-pod-to-eof",)
    assert len(view.text) == len(source) and view.text.count("\n") == source.count("\n")


def test_crlf_unicode_documentation_retains_physical_lines():
    source = "=pod\r\nCafé\r\nsub phantom {}\r\n=cut\r\nsub real {}\r\n"
    assert [(f.name, f.line_start) for f in PerlExtractor().extract("module.pm", source)] == [("real", 5)]


def test_inventory_persists_perl_limitation(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "module.pm").write_text("=pod\nsub phantom {}\n")
    inv = build_inventory(str(source), str(tmp_path / "out"), parallel=False)
    record, = inv["files"]
    assert record["source_limitations"] == ["perl-regex-only", "perl-leading-pod-to-eof"]
    assert not any(item["kind"] == "function" for item in record["items"])


@pytest.mark.parametrize("package", ["package Example;", "package Example::Nested;", "  package Example;  "])
def test_package_prologue_pod_cannot_mint_phantom_subroutine(package):
    source = package + "\n=pod\n\nsub phantom {}\n\n=cut\nsub real {}\n"
    assert [(f.name, f.line_start, f.line_end) for f in PerlExtractor().extract("module.pm", source)] == [("real", 7, 7)]
    view = _leading_perl_view(source)
    assert view.text.split("\n")[0] == package
    assert len(view.text) == len(source)


@pytest.mark.parametrize("marker", ["__DATA__", "__END__"])
def test_package_prologue_data_cannot_mint_payload(marker):
    assert PerlExtractor().extract("module.pm", "package Example;\n" + marker + "\nsub phantom {}\n") == []


@pytest.mark.parametrize("statement", ["package Example {", "package Example 1.0;", "package Example; print 1;", "package Example; # comment", "my $text = q{", 'my $text = "'])
def test_ambiguous_package_context_does_not_hide_later_text(statement):
    source = statement + "\npackage Nested;\n=pod\nsub uncertain {}\n=cut\n"
    assert _leading_perl_view(source).text == source


def test_multiple_package_prologues_keep_crlf_positions():
    source = "package A;\r\n=pod\r\nCafé\r\n=cut\r\npackage A::B;\r\n=pod\r\nsub phantom {}\r\n=cut\r\nsub real {}\r\n"
    assert [(f.name, f.line_start, f.line_end) for f in PerlExtractor().extract("module.pm", source)] == [("real", 9, 9)]


def test_package_pod_inventory_retains_regex_uncertainty(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "module.pm").write_text("package Example;\n=pod\nsub phantom {}\n=cut\nsub real {}\n")
    first = build_inventory(str(source), str(tmp_path / "out"), parallel=False)
    second = build_inventory(str(source), str(tmp_path / "out"), parallel=False)
    for inventory in (first, second):
        record, = inventory["files"]
        assert record["source_limitations"] == ["perl-regex-only"]
        functions = [item for item in record["items"] if item["kind"] == "function"]
        assert [(item["name"], item["line_start"]) for item in functions] == [("real", 5)]
