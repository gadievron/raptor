"""Admit integer suffixes only when their syntax is recognized.

Unknown tokens receive no range-guard credit, whether parsing fails or succeeds.
Queries without a function name retain lexical fallback on parser failure.
User-defined C++ literal semantics remain outside this model.
"""
import pytest
from core.audit import condition_smt
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def source(suffix, bound=8):
    return ("void Read(unsigned int n) {\n"
            f"  if(n < {bound}{suffix}) {{\n"
            "    unsigned char out=n;\n"
            "  }\n}\n")


def inspect_query(text, language):
    parser = _get_parser(language)
    assert parser is not None, f"required {language} parser unavailable"
    root = parser.parse(text.encode()).root_node
    result = condition_smt.check_integer_narrowing(text, language=language)
    return root.has_error, result


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("suffix", [
    pytest.param("", id="unsuffixed"),
    pytest.param("u", id="lower-u"), pytest.param("U", id="upper-U"),
    pytest.param("l", id="lower-l"), pytest.param("L", id="upper-L"),
    pytest.param("ll", id="lower-ll"), pytest.param("LL", id="upper-LL"),
    pytest.param("uL", id="unsigned-then-long"), pytest.param("Ul", id="unsigned-then-lower-long"),
    pytest.param("lU", id="long-then-unsigned"), pytest.param("Lu", id="upper-long-then-unsigned"),
    pytest.param("ULL", id="unsigned-then-longlong"), pytest.param("uLL", id="lower-unsigned-then-longlong"),
    pytest.param("llU", id="longlong-then-unsigned"), pytest.param("LLu", id="upper-longlong-then-unsigned"),
])
def test_legal_builtin_suffixes_keep_the_same_fitting_guard(suffix, language):
    text = source(suffix)
    parse_error, result = inspect_query(text, language)
    assert not parse_error, (language, suffix, text)
    # Unsigned input and a valid nonnegative bound8 imply0<=n<=7.
    assert 8 - 1 <= 255
    assert not result.narrowing_found, (language, suffix, result)


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("suffix", [
    pytest.param("UU", id="duplicate-unsigned"),
    pytest.param("uU", id="mixedcase-duplicate-unsigned"),
    pytest.param("LLL", id="triple-long"),
    pytest.param("lL", id="mixedcase-longlong-lL"),
    pytest.param("Ll", id="mixedcase-longlong-Ll"),
    pytest.param("ULU", id="unsigned-long-unsigned"),
    pytest.param("LUL", id="long-unsigned-long"),
    pytest.param("uLu", id="lower-interleaved-unsigned"),
    pytest.param("ULl", id="unsigned-mixedcase-longlong"),
    pytest.param("lUl", id="lower-interleaved-long"),
    pytest.param("UULL", id="duplicate-unsigned-before-longlong"),
    pytest.param("LLUU", id="duplicate-unsigned-after-longlong"),
])
def test_unknown_builtin_suffixes_never_earn_guard_credit(suffix, language):
    text = source(suffix)
    parse_error, result = inspect_query(text, language)
    # No parse-clean assumption. Rejected syntax must retain original lexical
    # diagnostic; accepted token syntax must still pass closed suffix checking.
    # The source is not a well-typed C/CPP execution witness.
    assert result.narrowing_found, (language, suffix, parse_error, text, result)


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("suffix", [
    pytest.param("", id="unsuffixed"), pytest.param("U", id="unsigned"),
    pytest.param("LL", id="longlong"), pytest.param("uLL", id="unsigned-longlong"),
])
def test_valid_suffix_does_not_hide_an_unsafe_bound(suffix, language):
    text = source(suffix, bound=257)
    parse_error, result = inspect_query(text, language)
    assert not parse_error, (language, suffix, text)
    # n256 satisfies n<257 but is outside unsignedchar0..255.
    assert 256 < 257 and 256 > 255
    assert result.narrowing_found, result


@pytest.mark.parametrize("language", ["c", "cpp"])
def test_unguarded_builtin_source_keeps_the_original_diagnostic(language):
    parse_error, result = inspect_query("void Read(unsigned int n) {\n  unsigned char out=n;\n}\n", language)
    assert not parse_error
    assert result.narrowing_found, result


@pytest.mark.parametrize("text", [
    pytest.param("void Read(unsigned int n) { if(((n < 8U))) { unsigned char out=n; } }", id="ordinary-parenthesized-value"),
    pytest.param("void Read(unsigned int n) { if /* ordinary */ (n < 8U) { unsigned char out=n; } }", id="ordinary-comment-before-clause"),
    pytest.param("void Read(unsigned int n) { if(n >= 8U) return; unsigned char out=n; }", id="ordinary-early-return"),
    pytest.param("void Read(unsigned int n) { if(n >= 8U) {} else { unsigned char out=n; } }", id="ordinary-else-bound"),
    pytest.param("void Read(unsigned int n) { if(n < 1000U) { if(n < 8U) { unsigned char out=n; } } }", id="ordinary-nested-bounds"),
])
def test_plain_cpp_if_expression_wrappers_reuse_existing_ranges(text):
    parse_error, result = inspect_query(text, "cpp")
    assert not parse_error, text
    assert not result.narrowing_found, result


@pytest.mark.parametrize("text", [
    pytest.param("void Read(unsigned int n) { if(unsigned int ignored=0; n < 8U) { unsigned char out=n; } }", id="if-initializer"),
    pytest.param("void Read(unsigned int n) { if(unsigned int flag=n) { unsigned char out=n; } }", id="condition-declaration"),
    pytest.param("void Read(unsigned int n) { if constexpr(n < 8U) { unsigned char out=n; } }", id="constexpr-parent-token"),
    pytest.param("void Read(unsigned int n) { if consteval { unsigned char out=n; } }", id="consteval-missing-condition"),
    pytest.param("void Read(unsigned int n) { if !consteval { unsigned char out=n; } }", id="negated-consteval"),
])
def test_nonordinary_cpp_if_clauses_never_gain_new_guard_credit(text):
    # Grammar/admission controls only; constexpr/consteval forms do not claim
    # well-typed source execution. Unknown grammar also retains lexical leads.
    parse_error, result = inspect_query(text, "cpp")
    assert result.narrowing_found, (parse_error, text, result)
