"""Builtin Boolean values do not reference similarly named legacy markers."""

import pytest

from core.smt_solver import core_names, track
from core.smt_solver.availability import z3


def _legacy_marker_for_literal(value):
    ctx = z3.Context()
    literal = z3.BoolVal(value, ctx=ctx)
    symbol = str(literal.decl().name())
    marker = z3.Bool(symbol, ctx=ctx)
    assert literal.decl().kind() in {z3.Z3_OP_TRUE, z3.Z3_OP_FALSE}
    assert marker.decl().kind() == z3.Z3_OP_UNINTERPRETED
    assert str(marker.decl().name()) == symbol
    assert not marker.eq(literal)
    solver = z3.Solver(ctx=ctx)
    solver.assert_and_track(z3.BoolVal(True, ctx=ctx), marker)
    return solver, literal, marker, {symbol: "legacy source"}


@pytest.mark.parametrize(
    "value,incoming_kind",
    [(True, "python"), (False, "python"), (True, "native"), (False, "native")],
    ids=["python-true", "python-false", "native-true", "native-false"],
)
def test_builtin_literal_does_not_reference_legacy_marker(value, incoming_kind):
    solver, literal, _marker, reverse = _legacy_marker_for_literal(value)
    before = tuple(solver.assertions())
    incoming = value if incoming_kind == "python" else literal
    result = track(solver, [("literal", incoming)], reverse)
    assert result is reverse
    assert len(reverse) == 2
    assert list(reverse.values()) == ["legacy source", "literal"]
    after = tuple(solver.assertions())
    assert len(after) == len(before) + 1 and after[0].eq(before[0])
    assert solver.check() == (z3.sat if value else z3.unsat)


@pytest.mark.parametrize("value", [True, False], ids=["true-name", "false-name"])
def test_real_builtin_named_marker_reference_is_still_refused(value):
    solver, _literal, marker, reverse = _legacy_marker_for_literal(value)
    before = tuple(solver.assertions())
    prior_reverse = dict(reverse)
    with pytest.raises(ValueError, match="active tracking label"):
        track(solver, [("forbidden", z3.Not(marker))], reverse)
    after = tuple(solver.assertions())
    assert len(after) == len(before)
    assert all(left.eq(right) for left, right in zip(before, after, strict=True))
    assert reverse == prior_reverse
    assert solver.check() == z3.sat


@pytest.mark.parametrize("value", [True, False], ids=["true-name", "false-name"])
def test_real_builtin_named_source_keeps_boolean_meaning(value):
    ctx = z3.Context()
    literal = z3.BoolVal(value, ctx=ctx)
    source = z3.Bool(str(literal.decl().name()), ctx=ctx)
    assert source.decl().kind() == z3.Z3_OP_UNINTERPRETED
    assert not source.eq(literal)
    solver = z3.Solver(ctx=ctx)
    reverse = track(solver, [("positive", source), ("negative", z3.Not(source))])
    assert len(reverse) == 2
    assert list(reverse.values()) == ["positive", "negative"]
    assert solver.check() == z3.unsat
    assert set(core_names(solver, reverse)) == {"positive", "negative"}
