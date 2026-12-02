"""Prose in an ambiguous header must not choose a different grammar."""
import pytest

from core.inventory import header_probe
from core.inventory.languages import refine_language


@pytest.fixture(autouse=True)
def grammar():
    pytest.importorskip("tree_sitter_cpp")


@pytest.mark.parametrize("prose", [
    '/*\nnamespace Phantom { }\n*/',
    '// std::vector is documentation',
    'const char *message = "std::vector";',
    "const int tag = 'std::';",
])
def test_header_prose_does_not_select_cpp(prose):
    source = prose + "\nint real(int x){ return _Generic(x, int: 1); }\n"
    assert refine_language("c", "api.h", source) == "c"


@pytest.mark.parametrize("source", [
    "namespace Owned { int real(); }",
    "template<class T> class Owned {};",
    'extern "C++" { int real(); }',
    "std::vector<int> values;",
])
def test_real_cpp_tokens_still_select_cpp(source):
    assert refine_language("c", "api.h", source) == "cpp"


def test_fragment_comment_does_not_select_assembly():
    source = "/*\n.text\n.globl phantom\n*/\nint real(void) { return 1; }\n"
    assert refine_language("inc", "api.inc", source) == "c"


def test_fragment_string_cannot_mint_a_c_signature():
    source = 'const char *text = R"payload(\nint phantom(void) {\n)payload";\n'
    assert refine_language("inc", "api.inc", source) == "inc"


def test_absent_grammar_retains_disclosed_routing_heuristic(monkeypatch):
    from core.inventory import extractors
    monkeypatch.setattr(extractors, "_ts_language", lambda language: None)
    assert refine_language("c", "api.h", "// std::vector\nint real();") == "cpp"


def test_probe_keeps_positions_and_newlines():
    source = '/* café\r\nstd::vector */\nint real();'
    view = header_probe.code_probe_view(source)
    assert view is not None
    assert len(view.encode()) == len(source.encode())
    assert view.count("\n") == source.count("\n")
    assert "int real();" in view and "std::vector" not in view


def test_changed_cached_parser_does_not_choose_header_grammar():
    ts = pytest.importorskip("tree_sitter")
    python = pytest.importorskip("tree_sitter_python")
    from core.inventory.extractors import _ts_parser_for
    cached = _ts_parser_for("cpp")
    assert cached is not None
    parser = cached._parser
    original = parser.language
    try:
        parser.language = ts.Language(python.language())
        assert refine_language("c", "api.h", "// std::vector\nint real();") == "c"
        assert refine_language("c", "api.h", "namespace Owned { int real(); }") == "cpp"
    finally:
        parser.language = original
