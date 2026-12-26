"""Finite signed remainder initializer ranges in diagnostic builtin models.

Uses the original real SMT/JSON fixture; its confinement substitution is not
native ABI or source-program execution qualification. Refusal controls retain
legacy diagnostics without claiming defined execution or precise witnesses.
"""
import pytest
from core.audit import condition_smt,evidence_grade,sweep
from core.audit.condition_extraction import _get_parser
pytestmark=pytest.mark.usefixtures("owned_smt_subprocess")


def code(expression,parameter="int",destination="signed char",before=""):
    return f"void Read({parameter} n) {{\n{before}  {destination} out={expression};\n}}\n"


def query(source,language="c",named=True):
    parser=_get_parser(language)
    assert parser is not None,f"required {language} parser unavailable"
    assert not parser.parse(source.encode()).root_node.has_error,source
    return condition_smt.check_integer_narrowing(source,function_name="Read" if named else None,language=language)


@pytest.mark.parametrize("language",["c","cpp"])
@pytest.mark.parametrize("expression,parameter,destination",[
    ("n % 1","int","unsigned char"),
    ("n % 1","int","signed char"),
    ("n % 10","int","signed char"),
    ("n % 128","int","signed char"),
    ("n % 128","short","signed char"),
    ("n % 10","long long","signed char"),
    ("n % 32767","int","short"),
    ("n % 10U","int","signed char"),
    ("n % 128UL","int","signed char"),
    ("n % 10LL","int","signed char"),
    ("n % 1ULL","int","unsigned char"),
    ("n % 10","const int","signed char"),
    ("n % 10","int","const signed char"),
    ("n % 10","int","volatile signed char"),
    ("n % 128","unsigned short","unsigned char"),
])
def test_original_api_whole_envelope_fits(expression,parameter,destination,language):
    assert query(code(expression,parameter,destination),language).narrowing_found is False


@pytest.mark.parametrize("expression,parameter,destination",[
    ("n % 129","int","signed char"),
    ("n % 10","int","unsigned char"),
    ("n % 0","int","signed char"),
    ("n % -1","int","signed char"),
    ("n % -10","int","signed char"),
    ("n / 1","int","signed char"),
    ("n / 1000","int","signed char"),
    ("n % 32768","int","short"),
    ("n % 10","volatile int","signed char"),
    ("(n % 10)","int","signed char"),
    ("n % 10 + 0","int","signed char"),
    ("n","int","signed char"),
])
def test_unsafe_or_unadmitted_forms_retain_diagnostic(expression,parameter,destination):
    assert query(code(expression,parameter,destination)).narrowing_found


def test_unsigned_literal_large_remainder_retains_diagnostic():
    # Short source max32767 and divisor32767U exercise a large remainder
    # beyond the byte destination, not expansion beyond the source range.
    assert query(code("n % 32767U","short","signed char")).narrowing_found


def test_later_bare_conversion_is_retained():
    source=code("n % 10").replace("}\n","  signed char later=n;\n}\n")
    result=query(source)
    assert result.narrowing_found and result.assign_line==3


def test_earlier_statement_prevents_new_suppression():
    assert query(code("n % 10",before="  int previous=0;\n")).narrowing_found


def test_multiple_initializers_prevent_new_suppression():
    assert query("void Read(int n){signed char out=n%10,other=n;}").narrowing_found


def test_unnamed_original_api():
    assert not query(code("n % 10"),named=False).narrowing_found


@pytest.mark.parametrize("expression,destination,expected",[
    ("n % 1","unsigned char","inconclusive"),
    ("n % 10","signed char","inconclusive"),
    ("n % 128U","signed char","inconclusive"),
    ("n % 129","signed char","confirmed"),
    ("n % 10","unsigned char","confirmed"),
])
def test_actual_sweep_consumer_diagnostic_scope(expression,destination,expected):
    result=sweep._run_smt_verb_inner(file_path="numeric.c",function_name="Read",
        verb="check-integer-narrowing",source=code(expression,destination=destination),
        hypothesis="signed remainder initializer conversion")
    assert result.outcome==expected,result
    assert result.details["oracle_scope"]=="type-width-only",result
    assert not evidence_grade.is_verification_evidence(result.rule_id)
