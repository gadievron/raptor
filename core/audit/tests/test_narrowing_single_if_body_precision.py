"""Recognized nested-if bounds should survive either statement-body form.

Self-authored builtin scalar examples compare braced and unbraced paths using
independent integer ranges. Fitting bounds preserve values; unsafe and
unrelated guards must retain the narrowing diagnostic.
"""

import pytest
from core.audit import condition_smt
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def function_source(body):
    return ("void Read(unsigned int n, unsigned int m) {\n"
            + body + "\n}\n")


# Each independent exclusive n ceiling is the intersection of the explicit
# ordinary guards on the path to out. m=0 satisfies any unrelated m guard.
# Full unsigned32 ceiling is 2**32, distinct from an exclusive < bound.
@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("body,n_ceiling,expect_narrowing", [
    pytest.param("  if(n < 1000U)\n    if(n < 8U) { unsigned char out=n; }", 8, False,
                 id="unbraced-inner-fitting"),
    pytest.param("  if(n < 1000U) {\n    if(n < 8U) { unsigned char out=n; }\n  }", 8, False,
                 id="braced-inner-fitting"),
    pytest.param("  if(n < 1000U)\n    if(n < 257U) { unsigned char out=n; }", 257, True,
                 id="unbraced-inner-one-past"),
    pytest.param("  if(n < 1000U) {\n    if(n < 257U) { unsigned char out=n; }\n  }", 257, True,
                 id="braced-inner-one-past"),
    pytest.param("  if(m < 1000U)\n    if(n < 8U) { unsigned char out=n; }", 8, False,
                 id="unbraced-unrelated-outer"),
    pytest.param("  if(m < 1000U) {\n    if(n < 8U) { unsigned char out=n; }\n  }", 8, False,
                 id="braced-unrelated-outer"),
    pytest.param("  if(n < 8U)\n    if(m < 1000U) { unsigned char out=n; }", 8, False,
                 id="unbraced-fitting-outer"),
    pytest.param("  if(n < 8U) {\n    if(m < 1000U) { unsigned char out=n; }\n  }", 8, False,
                 id="braced-fitting-outer"),
    pytest.param("  if(n < 1000U)\n    if(n < 256U) { unsigned char out=n; }", 256, False,
                 id="unbraced-inner-exact-byte-range"),
    pytest.param("  if(n < 1000U) {\n    if(n < 256U) { unsigned char out=n; }\n  }", 256, False,
                 id="braced-inner-exact-byte-range"),
    pytest.param("  if(n < 1000U)\n    if(m < 8U) { unsigned char out=n; }", 1000, True,
                 id="unbraced-unrelated-inner-cannot-protect"),
    pytest.param("  unsigned char out=n;", 4294967296, True,
                 id="bare-source-width-control"),
])
def test_ordinary_nested_if_range_reaches_direct_initializer(
    body, n_ceiling, expect_narrowing, language,
):
    text = function_source(body)
    parser = _get_parser(language)
    assert parser is not None, f"required {language} parser unavailable"
    root = parser.parse(text.encode()).root_node
    assert not root.has_error, (language, text)

    # Independent range expectation, never computed through guard-context code.
    maximum = n_ceiling - 1
    assert 0 <= maximum <= 4294967295
    assert expect_narrowing is (maximum > 255)
    if expect_narrowing:
        # n=256,m=0 reaches every unsafe table site and loses unsigned8 value.
        assert 0 <= 256 < n_ceiling and 256 > 255
    else:
        # The complete path range fits, not merely one sampled input.
        assert 0 <= maximum <= 255

    result = condition_smt.check_integer_narrowing(
        text, function_name="Read", language=language,
    )
    assert result.narrowing_found is expect_narrowing, (
        language, body, n_ceiling, result,
    )


# An inner builtin truth test preserves the fitting outer range.
@pytest.mark.parametrize("language", ["c", "cpp"])
def test_fitting_outer_bound_survives_identifier_inner_body(language):
    text = function_source(
        "  if(n < 8U)\n    if(m) { unsigned char out=n; }",
    )
    parser = _get_parser(language)
    assert parser is not None, f"required {language} parser unavailable"
    root = parser.parse(text.encode()).root_node
    assert not root.has_error, (language, text)
    # Complete n range0..7 fits unsigned8; builtin m=1 makes the inner path real.
    assert 0 <= 8 - 1 <= 255
    assert 1 != 0
    result = condition_smt.check_integer_narrowing(
        text, function_name="Read", language=language,
    )
    assert not result.narrowing_found, (language, result)
