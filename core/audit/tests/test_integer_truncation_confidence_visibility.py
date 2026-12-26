"""Public confidence uses visible primary-source spelling, not semantic taint.

The source strings are detector inputs; tests never compile or execute them.
"""

import pytest

from core.audit.integer_truncation_checker import check_integer_truncation


def _primary_source(*, primary_marker=False, tail="", complete_chain=True):
    source = (
        "void f(uint32_t raw, const char *src) {\n"
        "  uint32_t Wide = 1;\n"
    )
    if primary_marker:
        source += "  Wide = ntohl(raw);\n"
    source += "  uint16_t Small = Wide;\n"
    if complete_chain:
        source += "  char *Buffer = malloc(Small);\n  memcpy(Buffer, src, Wide);\n"
    if tail:
        source += "  " + tail + "\n"
    return source + "}\n"


def _finding(source, *, line, wide="Wide", xref_source=None):
    findings = check_integer_truncation("f", source, xref_source=xref_source)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.function == "f"
    assert finding.wide_var == wide
    assert finding.narrow_var == "Small"
    assert finding.line == line
    return finding


NONCODE_MARKERS = [
    pytest.param("/* Wide = ntohl(raw); */", id="block-comment"),
    pytest.param("// Wide = ntohl(raw);", id="line-comment"),
    pytest.param('const char *Note = "Wide = ntohl(raw);";', id="ordinary-string"),
    pytest.param('const char *Note = R"tag(Wide = ntohl(raw);)tag";', id="raw-string"),
]


@pytest.mark.parametrize("marker", NONCODE_MARKERS)
def test_noncode_primary_markers_do_not_raise_chain_confidence(marker):
    finding = _finding(_primary_source(tail=marker), line=3)
    assert finding.confidence == "medium"


def test_local_chain_without_source_marker_stays_medium():
    finding = _finding(_primary_source(), line=3)
    assert finding.confidence == "medium"


def test_code_visible_primary_byte_order_spelling_is_high():
    finding = _finding(_primary_source(primary_marker=True), line=4)
    assert finding.confidence == "high"


@pytest.mark.parametrize("xref", [
    pytest.param(
        "void g(uint32_t Wide, uint32_t raw) { Wide = ntohl(raw); }",
        id="code-visible-xref",
    ),
    pytest.param("void g(void) { /* Wide = ntohl(raw); */ }", id="comment-only-xref"),
])
def test_xref_only_marker_does_not_raise_local_chain_confidence(xref):
    finding = _finding(_primary_source(), xref_source=xref, line=3)
    assert finding.confidence == "medium"


@pytest.mark.parametrize("primary_marker,line", [
    pytest.param(False, 3, id="local-primary"),
    pytest.param(True, 4, id="network-spelling-primary"),
])
def test_cross_function_chain_keeps_medium_confidence(primary_marker, line):
    primary = _primary_source(primary_marker=primary_marker, complete_chain=False)
    xref = (
        "void g(uint16_t Small, uint32_t Wide, const char *src) {\n"
        "  char *Buffer = malloc(Small);\n"
        "  memcpy(Buffer, src, Wide);\n"
        "}\n"
    )
    finding = _finding(primary, xref_source=xref, line=line)
    assert finding.confidence == "medium"


def test_real_parameter_spelling_retains_high_confidence():
    source = (
        "void f(uint32_t wide, const char *src) {\n"
        "  uint16_t Small = wide;\n"
        "  char *Buffer = malloc(Small);\n"
        "  memcpy(Buffer, src, wide);\n"
        "}\n"
    )
    finding = _finding(source, line=2, wide="wide")
    assert finding.confidence == "high"
