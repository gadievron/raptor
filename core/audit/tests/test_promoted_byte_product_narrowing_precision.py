"""Finite promoted byte products; no solver SAT or source execution proof."""
import pytest
from core.audit import condition_smt,evidence_grade,sweep
from core.audit.condition_extraction import _get_parser
pytestmark=pytest.mark.usefixtures("owned_smt_subprocess")


def code(expression,parameter="signed char",destination="short",before=""):
    return f"void Read({parameter} n) {{\n{before}  {destination} out={expression};\n}}\n"


def query(source,language="c"):
    parser=_get_parser(language)
    assert parser is not None,f"required {language} parser unavailable"
    assert not parser.parse(source.encode()).root_node.has_error,source
    return condition_smt.check_integer_narrowing(source,function_name="Read",language=language)


@pytest.mark.parametrize("language",["c","cpp"])
@pytest.mark.parametrize("parameter,factor,reverse",[
    ("signed char",257,False),("signed char",300,False),
    ("signed char",300,True),("unsigned char",129,False),
    ("unsigned char",300,False),("unsigned char",300,True),
])
def test_original_api_finite_product_loss(parameter,factor,reverse,language):
    expression=f"{factor} * n" if reverse else f"n * {factor}"
    result=query(code(expression,parameter),language)
    assert result.narrowing_found and result.solver_status is None,result
    assert result.source_type=="int" and result.source_width==32 and result.dest_width==16
    assert "finite LP64 expression model" in result.reasoning,result
    assert "not a solver SAT or source proof" in result.reasoning,result
    n=result.witness["n"]
    low,high=(-128,127) if parameter=="signed char" else (0,255)
    assert low<=n<=high
    product=sum(n for _ in range(factor))
    assert -(1<<31)<=product<(1<<31)
    assert not -32768<=product<=32767
    assert f"int product {product}" in result.reasoning,result


@pytest.mark.parametrize("language",["c","cpp"])
@pytest.mark.parametrize("parameter,expression",[
    ("signed char","n * 256"),("signed char","256 * n"),
    ("unsigned char","n * 128"),("unsigned char","128 * n"),
    ("signed char","n * 0"),("unsigned char","0 * n"),
    ("signed char","n * 1"),("unsigned char","1 * n"),
    ("signed char","n"),("unsigned char","n"),
])
def test_fitting_zero_one_and_copy_neighbors(parameter,expression,language):
    assert query(code(expression,parameter),language).narrowing_found is False


@pytest.mark.parametrize("parameter,expression",[
    ("volatile signed char","n * 300"),("signed char","n * 300U"),
    ("signed char","n * 300L"),("unsigned char","n * 300ULL"),
    ("signed char","(n * 300)"),("signed char","n * (300)"),
    ("signed char","n * 32768"),("signed char","n * -300"),
    ("signed char","n * 300 + 0"),
])
def test_unsupported_forms_gain_no_new_finite_authority(parameter,expression):
    # Existing storage-width fallback can miss these. Absence is not a
    # safe expression, defined execution or verification observation.
    result=query(code(expression,parameter))
    assert not result.narrowing_found and result.witness is None and result.solver_status is None


def test_earlier_statement_prevents_new_witness():
    result=query(code("n * 300",before="  int previous=0;\n"))
    assert not result.narrowing_found and result.witness is None


def test_later_product_keeps_existing_first_initializer_scope():
    source=code("n * 256").replace("}\n","  short later=n*300;\n}\n")
    result=query(source)
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("parameter,expression,expected",[
    ("signed char","n * 257","confirmed"),
    ("signed char","300 * n","confirmed"),
    ("unsigned char","n * 129","confirmed"),
    ("signed char","n * 256","inconclusive"),
    ("unsigned char","n * 128","inconclusive"),
])
def test_actual_sweep_consumer_is_diagnostic(parameter,expression,expected):
    result=sweep._run_smt_verb_inner(file_path="numeric.c",function_name="Read",
        verb="check-integer-narrowing",source=code(expression,parameter),
        hypothesis="promoted byte product assigned to short")
    assert result.outcome==expected,result
    assert result.details["oracle_scope"]=="type-width-only",result
    assert not evidence_grade.is_verification_evidence(result.rule_id)
    if expected=="confirmed":
        assert "solver_status" not in result.details,result
        assert "finite LP64 expression model" in result.details["reasoning"],result


@pytest.mark.parametrize("language",["c","cpp"])
@pytest.mark.parametrize("parameter,factor,found",[
    ("unsigned char",257,False),("unsigned char",258,True),
    ("signed char",1,True),("signed char",300,True),
])
def test_original_api_unsigned_short_destination(parameter,factor,found,language):
    result=query(code(f"n * {factor}",parameter,"unsigned short"),language)
    assert result.narrowing_found is found,result
    assert result.solver_status is None,result
    if found:
        assert result.source_type=="int" and result.source_width==32 and result.dest_width==16
        assert "finite LP64 expression model" in result.reasoning,result
        assert "not a solver SAT or source proof" in result.reasoning,result
        n=result.witness["n"]
        low,high=(-128,127) if parameter=="signed char" else (0,255)
        assert low<=n<=high
        product=sum(n for _ in range(factor))
        assert -(1<<31)<=product<(1<<31)
        assert not 0<=product<=65535
        assert f"int product {product}" in result.reasoning,result
    else:
        assert result.witness is None


@pytest.mark.parametrize("factor,expected",[(257,"inconclusive"),(258,"confirmed")])
def test_actual_sweep_unsigned_short_destination(factor,expected):
    result=sweep._run_smt_verb_inner(file_path="numeric.c",function_name="Read",
        verb="check-integer-narrowing",source=code(f"n * {factor}","unsigned char","unsigned short"),
        hypothesis="promoted byte product assigned to unsigned short")
    assert result.outcome==expected,result
    assert result.details["oracle_scope"]=="type-width-only",result
    assert not evidence_grade.is_verification_evidence(result.rule_id)
    if expected=="confirmed":
        assert "solver_status" not in result.details,result
        assert "finite LP64 expression model" in result.details["reasoning"],result
