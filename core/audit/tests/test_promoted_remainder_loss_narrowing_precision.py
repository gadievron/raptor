"""Finite signed-short remainder loss; no solver SAT or source proof."""
from fractions import Fraction
import pytest
from core.audit import condition_smt,evidence_grade,sweep
from core.audit.condition_extraction import _get_parser
pytestmark=pytest.mark.usefixtures("owned_smt_subprocess")


def code(expression,parameter="short",destination="unsigned short",before=""):
    return f"void Read({parameter} n) {{\n{before}  {destination} out={expression};\n}}\n"


def query(source,language="c"):
    parser=_get_parser(language)
    assert parser is not None,f"required {language} parser unavailable"
    assert not parser.parse(source.encode()).root_node.has_error,source
    return condition_smt.check_integer_narrowing(source,function_name="Read",language=language)


@pytest.mark.parametrize("language",["c","cpp"])
@pytest.mark.parametrize("parameter,divisor,destination",[
    ("short",2,"unsigned short"),("short",256,"unsigned short"),
    ("short",32767,"unsigned short"),("signed short int",256,"unsigned short"),
    ("const short",256,"unsigned short"),
    ("short",256,"const unsigned short"),("short",256,"volatile unsigned short"),
])
def test_original_api_finite_remainder_loss(parameter,divisor,destination,language):
    result=query(code(f"n % {divisor}",parameter,destination),language)
    assert result.narrowing_found and result.solver_status is None,result
    assert result.source_type=="int" and result.source_width==32 and result.dest_width==16
    assert "finite LP64 expression model" in result.reasoning,result
    assert "not a solver SAT or source proof" in result.reasoning,result
    n=result.witness["n"]
    assert -32768<=n<=32767
    remainder=n-int(Fraction(n,divisor))*divisor
    assert remainder==-1 and not 0<=remainder<=65535


@pytest.mark.parametrize("language",["c","cpp"])
@pytest.mark.parametrize("expression,parameter,destination",[
    ("n % 1","short","unsigned short"),
    ("n % 256U","short","unsigned short"),
    ("n % 32767U","short","unsigned short"),
    ("n % 256","unsigned short","unsigned short"),
    ("n % 256","short","short"),
    ("n % 128","short","signed char"),
])
def test_existing_fits_and_unsigned_frames_unchanged(expression,parameter,destination,language):
    assert not query(code(expression,parameter,destination),language).narrowing_found


@pytest.mark.parametrize("expression,parameter",[
    ("n % 0","short"),("n % -1","short"),("n % -256","short"),
    ("n % 32768","short"),("n % 256L","short"),("n % 256ULL","short"),
    ("(n % 256)","short"),("n % 256 + 0","short"),
    ("n % 256","volatile short"),("n","short"),
])
def test_unadmitted_same_width_context_has_no_new_authority(expression,parameter):
    # Absence here is original coverage policy, not source safety.
    result=query(code(expression,parameter))
    assert not result.narrowing_found and result.witness is None and result.solver_status is None


def test_nonnegative_earlier_guard_declines_new_witness():
    source="void Read(short n){if(n<0)return;unsigned short out=n%256;}"
    result=query(source)
    assert not result.narrowing_found and result.witness is None


def test_multiple_initializers_decline_new_witness():
    result=query("void Read(short n){unsigned short out=n%256,other=n;}")
    assert not result.narrowing_found and result.witness is None


def test_later_initializer_keeps_existing_scope():
    source=code("n % 1").replace("}\n","  unsigned short later=n%256;\n}\n")
    result=query(source)
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("expression,parameter,destination",[
    ("n % 256","short","unsigned char"),
    ("n % 256","int","unsigned short"),
    ("n % 256","long long","unsigned short"),
])
def test_existing_wide_source_diagnostics_remain(expression,parameter,destination):
    assert query(code(expression,parameter,destination)).narrowing_found


@pytest.mark.parametrize("expression,expected",[("n % 256","confirmed"),("n % 32767","confirmed"),
                                                ("n % 1","inconclusive"),("n % 256U","inconclusive")])
def test_actual_sweep_consumer_is_diagnostic(expression,expected):
    result=sweep._run_smt_verb_inner(file_path="numeric.c",function_name="Read",
        verb="check-integer-narrowing",source=code(expression),hypothesis="promoted signed remainder loss")
    assert result.outcome==expected,result
    assert result.details["oracle_scope"]=="type-width-only",result
    assert not evidence_grade.is_verification_evidence(result.rule_id)
    if expected=="confirmed":
        assert "solver_status" not in result.details,result
        assert "finite LP64 expression model" in result.details["reasoning"],result


@pytest.mark.parametrize("language",["c","cpp"])
@pytest.mark.parametrize("prefix,parameter,declaration",[
    ("typedef short Half;\n","Half n","unsigned short out=EXPR;"),
    ("typedef unsigned short UHalf;\n","short n","UHalf out=EXPR;"),
    ("","short n __attribute__((mode(QI)))","unsigned short out=EXPR;"),
    ("","short n __attribute__((mode(SI)))","unsigned short out=EXPR;"),
    ("","short n __attribute__((aligned(8)))","unsigned short out=EXPR;"),
    ("","short n","unsigned short __attribute__((mode(QI))) out=EXPR;"),
    ("","short n","unsigned short __attribute__((mode(SI))) out=EXPR;"),
    ("","short n","unsigned short __attribute__((aligned(8))) out=EXPR;"),
])
def test_alias_and_width_modifier_no_new_finite_witness(prefix,parameter,declaration,language):
    # Grammar-valid attribute spellings may change widths or just alignment.
    # We promise no new finite model authority, not clean/valid C execution.
    source=prefix+f"void Read({parameter}) {{"+declaration.replace("EXPR","n % 256")+"}"
    neighbor=prefix+f"void Read({parameter}) {{"+declaration.replace("EXPR","n")+"}"
    result= query(source,language)
    old_scope_neighbor=query(neighbor,language)
    assert result.narrowing_found is old_scope_neighbor.narrowing_found
    assert result.witness is None and result.solver_status is None
    assert "finite LP64 expression model" not in result.reasoning
    assert not evidence_grade.is_verification_evidence("smt:check-integer-narrowing")
