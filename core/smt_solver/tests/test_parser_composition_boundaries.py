"""Raw BV parser composition at fixed widths; no C execution/UB/ABI claim.

Expected integers below are manually derived constants, not a second parser.
Every row checks both its equality and the contradiction of that equality.
Ordinary collection has no task diagnostic environment or checksum pins.
"""
import pytest

pytest.importorskip("z3")

from core.smt_solver import BVProfile  # noqa: E402
from core.smt_solver.path_feasibility import PathCondition, check_path_feasibility  # noqa: E402


@pytest.mark.parametrize("width,signed,expression,expected", [
    # 100+60 wraps to raw160, signed-96; arithmetic shift gives-48.
    # Grouping only60>>1 instead gives100+30=raw130, signed-126.
    pytest.param(8, True, "(100 + 60) >> 1", -48, id="signed8-grouped-wrap-before-shift"),
    pytest.param(8, True, "100 + 60 >> 1", -48, id="signed8-add-binds-before-shift"),
    pytest.param(8, True, "100 + (60 >> 1)", -126, id="signed8-grouped-shift-before-add"),
    # 200+100 wraps300 to44; logical shift gives22.
    # With the shift first:200+50=250, without intermediate sum wrap.
    pytest.param(8, False, "(200 + 100) >> 1", 22, id="unsigned8-grouped-wrap-before-shift"),
    pytest.param(8, False, "200 + 100 >> 1", 22, id="unsigned8-add-binds-before-shift"),
    pytest.param(8, False, "200 + (100 >> 1)", 250, id="unsigned8-grouped-shift-before-add"),
    # Signed max+1 is the signed minimum raw word; arithmetic shift halves it.
    # Shifting the literal1 first gives0, so addition leaves signed max.
    pytest.param(64, True, "(9223372036854775807 + 1) >> 1", -4611686018427387904,
                 id="signed64-grouped-wrap-before-shift"),
    pytest.param(64, True, "9223372036854775807 + 1 >> 1", -4611686018427387904,
                 id="signed64-add-binds-before-shift"),
    pytest.param(64, True, "9223372036854775807 + (1 >> 1)", 9223372036854775807,
                 id="signed64-grouped-shift-before-add"),
    # Unsigned max+1 wraps to0 before logical shift; shifting1 first leaves max.
    pytest.param(64, False, "(18446744073709551615 + 1) >> 1", 0,
                 id="unsigned64-grouped-wrap-before-shift"),
    pytest.param(64, False, "18446744073709551615 + 1 >> 1", 0,
                 id="unsigned64-add-binds-before-shift"),
    pytest.param(64, False, "18446744073709551615 + (1 >> 1)", 18446744073709551615,
                 id="unsigned64-grouped-shift-before-add"),
])
def test_original_public_parser_composes_wrap_precedence_and_shift(width, signed, expression, expected):
    profile = BVProfile(width, signed)
    for relation, feasible in [("==", True), ("!=", False)]:
        condition = f"{expression} {relation} {expected}"
        result = check_path_feasibility(
            [PathCondition(condition, 0)], profile=profile,
            reduce_constraints=False, use_call_summaries=False,
        )
        assert result.smt_available is True, result
        assert result.unknown == [] and result.unknown_reasons == [], result
        assert result.summary_axioms == [], result
        assert result.feasible is feasible, (width, signed, condition, result)


@pytest.mark.parametrize("text", [
    pytest.param("(100 + 60) / 2 == -48", id="division-not-added-to-grammar"),
    pytest.param("(100 + 60 >> 1 == -48", id="unclosed-group-not-partially-accepted"),
])
def test_adjacent_unsupported_syntax_does_not_become_a_refutation(text):
    result = check_path_feasibility(
        [PathCondition(text, 0)], profile=BVProfile(8, True),
        reduce_constraints=False, use_call_summaries=False,
    )
    assert result.smt_available is True, result
    assert result.feasible is None, result
    assert result.unknown == [text], result
    assert len(result.unknown_reasons) == 1 and result.unknown_reasons[0].text == text
