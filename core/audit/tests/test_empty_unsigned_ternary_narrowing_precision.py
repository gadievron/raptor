"""Empty unsigned true-arm result diagnostics, not source proofs.

Uses the original real SMT/JSON fixture; its confinement substitution is not
native ABI or source-program execution qualification. Unsupported expression
forms retain diagnostic policy, not a C execution or reachability claim.
"""
import pytest
from core.audit import condition_smt, evidence_grade, sweep
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def code(expression, parameter="unsigned", destination="unsigned char", before=""):
    return f"void Read({parameter} n) {{\n{before}  {destination} out={expression};\n}}\n"


def query(source, language="c", named=True):
    parser=_get_parser(language)
    assert parser is not None, f"required {language} parser unavailable"
    assert not parser.parse(source.encode()).root_node.has_error,source
    return condition_smt.check_integer_narrowing(source,
        function_name="Read" if named else None,language=language)


@pytest.mark.parametrize("language",["c","cpp"])
@pytest.mark.parametrize("expression,parameter,destination",[
    ("n < 0 ? n : 7","unsigned","unsigned char"),
    ("n < 0 ? n : 0","unsigned","unsigned char"),
    ("n < 0 ? n : 255","unsigned","unsigned char"),
    ("n < 0 ? n : 127","unsigned","signed char"),
    ("n < 0 ? n : 7","unsigned short","unsigned char"),
    ("n < 0 ? n : 7","unsigned long long","unsigned char"),
    ("n < 0 ? n : 7","const unsigned","unsigned char"),
    ("n < 0 ? n : 7","unsigned","const unsigned char"),
    ("n < 0 ? n : 7","unsigned","volatile unsigned char"),
    ("n <= 0 ? n : 7","unsigned","unsigned char"),
    ("n < 1 ? n : 7","unsigned","unsigned char"),
])
def test_original_api_bounded_result(expression,parameter,destination,language):
    assert query(code(expression,parameter,destination),language).narrowing_found is False


@pytest.mark.parametrize("expression,parameter,destination",[
    ("n < 0 ? n : 300","unsigned","unsigned char"),
    ("n < 0 ? n : 128","unsigned","signed char"),
    ("n < 0 ? n : 32768","unsigned","unsigned char"),
    ("n < 0 ? n : 7","int","unsigned char"),
    ("n <= 0 ? n : 7","int","unsigned char"),
    ("n < 0 ? n : 7","volatile unsigned","unsigned char"),
    ("(n < 0 ? n : 7)","unsigned","unsigned char"),
    ("n < 0 ? n + 0 : 7","unsigned","unsigned char"),
    ("n < 0 ? n : 7 + 0","unsigned","unsigned char"),
    ("n < 0 ? n : -1","unsigned","unsigned char"),
    ("n","unsigned","unsigned char"),
])
def test_unsafe_signed_and_unadmitted_forms_retain_diagnostic(expression,parameter,destination):
    assert query(code(expression,parameter,destination)).narrowing_found


def test_later_bare_conversion_is_retained():
    source=code("n < 0 ? n : 7").replace("}\n","  unsigned char later=n;\n}\n")
    result=query(source)
    assert result.narrowing_found and result.assign_line==3


def test_earlier_statement_prevents_new_suppression():
    assert query(code("n < 0 ? n : 7",before="  int previous=0;\n")).narrowing_found


def test_multiple_initializers_prevent_new_suppression():
    assert query("void Read(unsigned n){unsigned char out=n<0?n:7,other=n;}").narrowing_found


def test_unnamed_original_api():
    assert not query(code("n < 0 ? n : 7"),named=False).narrowing_found


@pytest.mark.parametrize("expression,parameter,expected",[
    ("n < 0 ? n : 7","unsigned","inconclusive"),
    ("n <= 0 ? n : 7","unsigned","inconclusive"),
    ("n < 1 ? n : 7","unsigned","inconclusive"),
    ("n < 0 ? n : 300","unsigned","confirmed"),
    ("n < 0 ? n : 7","int","confirmed"),
])
def test_actual_sweep_consumer_diagnostic_scope(expression,parameter,expected):
    result=sweep._run_smt_verb_inner(file_path="numeric.c",function_name="Read",
        verb="check-integer-narrowing",source=code(expression,parameter),
        hypothesis="empty unsigned ternary consequent conversion")
    assert result.outcome==expected,result
    assert result.details["oracle_scope"]=="type-width-only",result
    assert not evidence_grade.is_verification_evidence(result.rule_id)
