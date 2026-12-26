"""Finite promoted unsigned-byte shifts using existing product-model gates.

Only short16 destinations and the existing positive-factor cap are admitted.
Unknown/invalid/context controls assert no new authority, not source safety.
Original owned_smt_subprocess retains real JSON/SMT but substitutes confinement.
"""
import pytest
from core.audit import condition_smt, evidence_grade, sweep
from core.audit.condition_extraction import _get_parser

pytestmark = pytest.mark.usefixtures("owned_smt_subprocess")


def code(expression, parameter="unsigned char", destination="unsigned short", before=""):
    return f"void Read({parameter} n) {{\n{before}  {destination} out={expression};\n}}\n"


def query(source, language="c"):
    parser = _get_parser(language)
    assert parser is not None, f"required {language} parser unavailable"
    assert not parser.parse(source.encode()).root_node.has_error, source
    return condition_smt.check_integer_narrowing(source, function_name="Read", language=language)


def doubled(value, count):
    # Independent unbounded addition recurrence; no production factor/shift helper.
    for _ in range(count):
        value += value
    return value


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("operation", ["shift", "product"])
@pytest.mark.parametrize("count,destination,found", [
    pytest.param(0, "unsigned short", False, id="zero-count-fits"),
    pytest.param(7, "short", False, id="signed-short-last-fitting-power"),
    pytest.param(8, "unsigned short", False, id="unsigned-short-last-fitting-power"),
    pytest.param(8, "short", True, id="signed-short-first-loss"),
    pytest.param(9, "unsigned short", True, id="unsigned-short-first-loss"),
    pytest.param(14, "unsigned short", True, id="existing-factor-cap-last-count"),
])
def test_original_api_shift_and_existing_product_neighbors(count, destination, found, operation, language):
    expression = f"n << {count}" if operation == "shift" else f"n * {2 ** count}"
    result = query(code(expression, destination=destination), language)
    assert result.narrowing_found is found, result
    assert result.solver_status is None
    low, high = (0, 65535) if destination == "unsigned short" else (-32768, 32767)
    # Entire incoming byte domain remains nonnegative and defined in int32.
    assert 0 <= count < 32 and 0 <= doubled(255, count) < 2 ** 31
    if found:
        assert result.source_type == "int" and result.source_width == 32 and result.dest_width == 16
        value = result.witness["n"]
        assert 0 <= value <= 255
        numeric = doubled(value, count)
        assert not low <= numeric <= high
        assert "finite LP64 expression model" in result.reasoning
        assert "not a solver SAT or source proof" in result.reasoning
        description = f"left shift {count} gives int result" if operation == "shift" else "int product"
        assert f"{description} {numeric}" in result.reasoning
    else:
        assert result.witness is None
        assert all(low <= doubled(value, count) <= high for value in range(256))


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("expression", ["n << 1", "n * 2"])
def test_prior_byte_destination_noncoverage_is_not_expanded(expression, language):
    # Both were unmodeled, despite the defined 0..510 int result. This proposal
    # deliberately retains destination16 gates; absence is not source safety.
    result = query(code(expression, destination="unsigned char"), language)
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("expression", [
    "n << 15", "n << 32", "n << -1", "n << 9U", "(n << 9)", "n << (9)",
])
def test_unadmitted_counts_and_shapes_have_no_new_finite_authority(expression):
    # Count15 is a model cap (factor32768), count32/-1 invalid C operations;
    # none is claimed safe or replayed as a defined whole C execution.
    result = query(code(expression))
    assert not result.narrowing_found and result.witness is None and result.solver_status is None


@pytest.mark.parametrize("parameter", ["signed char", "volatile unsigned char", "unsigned short"])
def test_other_source_frames_gain_no_shift_model(parameter):
    # Signed-byte negatives have separate shift-definedness obligations.
    result = query(code("n << 9", parameter=parameter))
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("source", [
    code("n << 9", before="  int previous=0;\n"),
    code("n << 9", before="  if(n>=128)return;\n"),
    "void Read(unsigned char n){unsigned short out=n<<9,other=n;}\n",
    "void Read(unsigned char n){unsigned short first=n;unsigned short later=n<<9;}\n",
    "#define short long\nvoid Read(unsigned char n){unsigned short out=n<<9;}\n",
    "typedef unsigned char Byte;void Read(Byte n){unsigned short out=n<<9;}\n",
    "void Read(unsigned char n __attribute__((mode(SI)))){unsigned short out=n<<9;}\n",
    "void Read(unsigned char n){unsigned short __attribute__((mode(QI))) out=n<<9;}\n",
])
def test_existing_first_initializer_type_and_context_gates_remain(source):
    # Macro control is C-only, matching the existing context-check contract.
    result = query(source)
    assert not result.narrowing_found and result.witness is None


@pytest.mark.parametrize("language", ["c", "cpp"])
@pytest.mark.parametrize("expression,destination,expected", [
    ("n << 9", "unsigned short", "confirmed"),
    ("n * 512", "unsigned short", "confirmed"),
    ("n << 8", "unsigned short", "inconclusive"),
    ("n << 8", "short", "confirmed"),
    ("n << 1", "unsigned char", "inconclusive"),
    ("n << 15", "unsigned short", "inconclusive"),
])
def test_actual_sweep_consumer_is_type_width_diagnostic(expression, destination, expected, language):
    source = code(expression, destination=destination)
    # Parse via the same original language seam before the actual consumer call.
    parser = _get_parser(language)
    assert parser is not None and not parser.parse(source.encode()).root_node.has_error
    result = sweep._run_smt_verb_inner(file_path="numeric.c" if language == "c" else "numeric.cpp",
        function_name="Read", verb="check-integer-narrowing", source=source,
        hypothesis="promoted unsigned-byte left shift assigned to short")
    assert result.outcome == expected, result
    assert result.details["oracle_scope"] == "type-width-only"
    assert not evidence_grade.is_verification_evidence(result.rule_id)
    if expected == "confirmed":
        assert "solver_status" not in result.details
        assert "finite LP64 expression model" in result.details["reasoning"]
