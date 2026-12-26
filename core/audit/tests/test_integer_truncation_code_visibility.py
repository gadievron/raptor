"""Public truncation matching requires executable code at every chain site."""

import pytest

from core.audit.integer_truncation_checker import (
    check_integer_truncation,
    narrowing_sites_present,
)


NONCODE_CHAINS = [
    pytest.param(
        "/* uint16_t n = wide_len; p = malloc(n); memcpy(p, src, wide_len); */",
        id="block-comment",
    ),
    pytest.param(
        "// uint16_t n = wide_len;\n// p = malloc(n);\n// memcpy(p, src, wide_len);\n",
        id="line-comments",
    ),
    pytest.param(
        'const char *text = "uint16_t n = wide_len; p = malloc(n); memcpy(p, src, wide_len);";',
        id="ordinary-string",
    ),
    pytest.param(
        'const char *text = R"tag(uint16_t n = wide_len; p = malloc(n); memcpy(p, src, wide_len);)tag";',
        id="raw-string",
    ),
]


@pytest.mark.parametrize("noncode", NONCODE_CHAINS)
def test_noncode_complete_chain_is_not_a_narrowing_site(noncode):
    source = "void f(uint32_t wide_len) {\n" + noncode + "\n}\n"
    assert narrowing_sites_present(source) is False
    assert check_integer_truncation("f", source) == []


NONCODE_USES = [
    pytest.param("/* p = malloc(n); memcpy(p, src, wide_len); */", id="block-comment"),
    pytest.param("// p = malloc(n);\n// memcpy(p, src, wide_len);\n", id="line-comments"),
    pytest.param(
        'const char *text = "p = malloc(n); memcpy(p, src, wide_len);";',
        id="ordinary-string",
    ),
    pytest.param(
        'const char *text = R"tag(p = malloc(n); memcpy(p, src, wide_len);)tag";',
        id="raw-string",
    ),
]


@pytest.mark.parametrize("noncode", NONCODE_USES)
def test_executable_narrowing_cannot_use_noncode_allocation_and_copy(noncode):
    source = "void f(uint32_t wide_len) {\nuint16_t n = wide_len;\n" + noncode + "\n}\n"
    assert narrowing_sites_present(source) is True
    assert check_integer_truncation("f", source) == []


def test_executable_chain_retains_character_and_newline_location():
    source = (
        "void f(uint32_t wide_len) {\n"
        "  /* π🙂\n"
        "     comment ends here */\n"
        "  uint16_t n = wide_len;\n"
        "  char *p = malloc(n);\n"
        "  memcpy(p, src, wide_len);\n"
        "}\n"
    )
    assert narrowing_sites_present(source) is True
    findings = check_integer_truncation("f", source)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.function == "f"
    assert finding.narrow_var == "n"
    assert finding.wide_var == "wide_len"
    assert finding.line == 4


# Additional visibility controls; the original nine cases above are unchanged.
_CHAIN = (
    "uint16_t n = wide_len;\n"
    "char *p = malloc(n);\n"
    "memcpy(p, src, wide_len);\n"
)


def _function_with_body(body):
    return "void f(uint32_t wide_len) {\n" + body + "\n}\n"


DECLINED_TAILS = [
    pytest.param("/* unfinished", id="unclosed-block-comment"),
    pytest.param('const char *s = "unfinished', id="unclosed-string"),
    pytest.param('R"tag(unfinished', id="unclosed-raw-string"),
    pytest.param("\\\n", id="line-splice"),
    pytest.param("??/", id="translation-trigraph"),
]


@pytest.mark.parametrize("tail", DECLINED_TAILS)
def test_declined_lexical_input_does_not_establish_narrowing_absence(tail):
    source = _function_with_body("") + tail
    assert narrowing_sites_present(source) is True
    assert check_integer_truncation("f", source) == []


@pytest.mark.parametrize("tail", DECLINED_TAILS)
def test_declined_lexical_input_does_not_use_a_partial_chain(tail):
    source = _function_with_body(_CHAIN) + tail
    assert narrowing_sites_present(source) is True
    assert check_integer_truncation("f", source) == []


@pytest.mark.parametrize("body,sites", [
    pytest.param(
        "/* uint16_t n = wide_len; */\nchar *p = malloc(n);\nmemcpy(p, src, wide_len);",
        False,
        id="only-narrowing-is-commented",
    ),
    pytest.param(
        "uint16_t n = wide_len;\nchar *p; /* p = malloc(n); */\nmemcpy(p, src, wide_len);",
        True,
        id="only-allocation-is-commented",
    ),
    pytest.param(
        "uint16_t n = wide_len;\nchar *p = malloc(n);\n/* memcpy(p, src, wide_len); */",
        True,
        id="only-copy-is-commented",
    ),
])
def test_each_chain_stage_requires_visible_code(body, sites):
    source = _function_with_body(body)
    assert narrowing_sites_present(source) is sites
    assert check_integer_truncation("f", source) == []


def test_noncode_decoy_does_not_add_to_an_actual_chain():
    source = _function_with_body(
        "/* uint16_t decoy = other_len; bad = malloc(decoy); memcpy(bad, src, other_len); */\n"
        + _CHAIN
    )
    assert narrowing_sites_present(source) is True
    findings = check_integer_truncation("f", source)
    assert len(findings) == 1
    assert findings[0].narrow_var == "n"
    assert findings[0].wide_var == "wide_len"
    assert findings[0].line == 3


def test_existing_cross_function_code_chain_remains_observable():
    primary = _function_with_body("uint16_t n = wide_len;")
    xref = "void g(void) { char *p = malloc(n); memcpy(p, src, wide_len); }"
    assert narrowing_sites_present(primary, xref_source=xref) is True
    findings = check_integer_truncation("f", primary, xref_source=xref)
    assert len(findings) == 1
    assert findings[0].narrow_var == "n"
    assert findings[0].wide_var == "wide_len"
    assert findings[0].line == 2


def test_xref_noncode_does_not_complete_a_primary_chain():
    primary = _function_with_body("uint16_t n = wide_len;")
    xref = "void g(void) { /* p = malloc(n); memcpy(p, src, wide_len); */ }"
    assert narrowing_sites_present(primary, xref_source=xref) is True
    assert check_integer_truncation("f", primary, xref_source=xref) == []


def test_xref_cannot_close_a_primary_lexical_span():
    primary = _function_with_body(_CHAIN) + "/*"
    xref = "*/"
    assert narrowing_sites_present(primary, xref_source=xref) is True
    assert check_integer_truncation("f", primary, xref_source=xref) == []


def test_declined_xref_does_not_allow_partial_primary_findings():
    primary = _function_with_body(_CHAIN)
    xref = "/* unfinished"
    assert narrowing_sites_present(primary, xref_source=xref) is True
    assert check_integer_truncation("f", primary, xref_source=xref) == []


def test_crlf_and_unicode_prefix_preserve_original_line_authority():
    source = (
        "void f(uint32_t wide_len) {\r\n"
        "  /* π🙂\r\n"
        "     comment ends here */\r\n"
        "  uint16_t n = wide_len;\r\n"
        "  char *p = malloc(n);\r\n"
        "  memcpy(p, src, wide_len);\r\n"
        "}\r\n"
    )
    assert narrowing_sites_present(source) is True
    findings = check_integer_truncation("f", source)
    assert len(findings) == 1
    assert findings[0].narrow_var == "n"
    assert findings[0].wide_var == "wide_len"
    assert findings[0].line == 4
