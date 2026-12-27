"""Finite signed-byte to uint32 remainder model, not solver/source proof."""
import pytest
from core.audit import condition_smt,evidence_grade,sweep
from core.audit.condition_extraction import _get_parser
pytestmark=pytest.mark.usefixtures("owned_smt_subprocess")


def code(expression,parameter="signed char",destination="signed char",before=""):
    return f"void Read({parameter} n) {{\n{before}  {destination} out={expression};\n}}\n"


def query(source,language="c"):
    parser=_get_parser(language)
    assert parser is not None,f"required {language} parser unavailable"
    assert not parser.parse(source.encode()).root_node.has_error,source
    return condition_smt.check_integer_narrowing(source,function_name="Read",language=language)


@pytest.mark.parametrize("language",["c","cpp"])
@pytest.mark.parametrize("divisor,destination",[(32767,"signed char"),(129,"signed char"),
                                               (32767,"unsigned char"),(257,"unsigned char")])
def test_original_api_finite_loss_witness(divisor,destination,language):
    result=query(code(f"n % {divisor}U",destination=destination),language)
    assert result.narrowing_found and result.solver_status is None,result
    assert "finite LP64 expression model" in result.reasoning,result
    assert "not a solver SAT or source proof" in result.reasoning,result
    n=result.witness["n"]
    assert -128<=n<=127
    # Independent numeric replay of the returned signed storage value.
    converted=n if n>=0 else (1<<32)+n
    remainder=converted-divisor*(converted//divisor)
    low,high=(-128,127) if destination=="signed char" else (0,255)
    assert not low<=remainder<=high
    assert f"remainder {remainder} modulo {divisor}" in result.reasoning,result
    assert result.source_width==32 and result.dest_width==8


@pytest.mark.parametrize("language",["c","cpp"])
@pytest.mark.parametrize("expression,destination",[
    ("n % 32767","signed char"),("n % 1","signed char"),
    ("n % 1U","signed char"),("n % 128","signed char"),
    ("n % 128U","signed char"),("n % 256U","unsigned char"),
    ("n","signed char"),
])
def test_fitting_or_bare_neighbors_have_no_new_loss(expression,destination,language):
    assert not query(code(expression,destination=destination),language).narrowing_found


@pytest.mark.parametrize("expression,parameter",[
    ("n % 32767UL","signed char"),("n % 32767ULL","signed char"),
    ("n % 32767uL","signed char"),("n % 32768U","signed char"),
    ("n % 0U","signed char"),("n % -1U","signed char"),
    ("(n % 32767U)","signed char"),("n % 32767U + 0","signed char"),
    ("n % 32767U","volatile signed char"),
])
def test_unsupported_same_width_forms_gain_no_new_authority(expression,parameter):
    # Existing storage-width fallback can miss these. No diagnostic absence
    # here is interpreted as a safe expression or source execution proof.
    result=query(code(expression,parameter))
    assert result.narrowing_found is False and result.witness is None
    assert result.solver_status is None


def test_earlier_statement_prevents_new_finite_witness():
    result=query(code("n % 32767U",before="  int previous=0;\n"))
    assert not result.narrowing_found and result.witness is None


def test_later_same_width_conversion_retains_existing_scope():
    source=code("n % 128U").replace("}\n","  signed char later=n%32767U;\n}\n")
    result=query(source)
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("expression,destination,expected",[
    ("n % 32767U","signed char","confirmed"),
    ("n % 129U","signed char","confirmed"),
    ("n % 257U","unsigned char","confirmed"),
    ("n % 128U","signed char","inconclusive"),
    ("n % 256U","unsigned char","inconclusive"),
])
def test_actual_sweep_consumer_is_diagnostic(expression,destination,expected):
    result=sweep._run_smt_verb_inner(file_path="numeric.c",function_name="Read",
        verb="check-integer-narrowing",source=code(expression,destination=destination),
        hypothesis="promoted unsigned remainder assigned to byte")
    assert result.outcome==expected,result
    assert result.details["oracle_scope"]=="type-width-only",result
    assert not evidence_grade.is_verification_evidence(result.rule_id)
    if expected=="confirmed":
        assert "solver_status" not in result.details,result
        assert "finite LP64 expression model" in result.details["reasoning"],result
