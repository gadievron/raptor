"""Tracking marker identity is independent of supported display settings."""

import pytest
from z3 import z3printer

from core.smt_solver import core_names, track
from core.smt_solver.assertion_frames import track_frames
from core.smt_solver.availability import z3


@pytest.fixture
def bounded_printer():
    printer = z3printer._PP
    previous_bounded = printer.bounded
    previous_width = printer.max_width
    try:
        z3.set_option(bounded=True, max_width=10)
        assert printer.bounded is True and printer.max_width == 10
        yield
    finally:
        z3.set_option(bounded=previous_bounded, max_width=previous_width)
        assert printer.bounded is previous_bounded
        assert printer.max_width == previous_width


def test_distinct_native_markers_keep_two_ordered_names(bounded_printer):
    solver = z3.Solver()
    first, second = z3.Bool("A"), z3.Bool("B")
    reverse = track(solver, [("first", first), ("second", second)])
    assert len(reverse) == 2
    assert list(reverse.values()) == ["first", "second"]
    markers = tuple(assertion.arg(0) for assertion in solver.assertions())
    assert list(reverse) == [str(marker.decl().name()) for marker in markers]


def test_actual_active_marker_is_refused_before_later_mutation(bounded_printer):
    solver = z3.Solver()
    reverse = track(solver, [("first", z3.Bool("A"))])
    before = tuple(solver.assertions())
    assert len(before) == 1 and z3.is_implies(before[0])
    marker = before[0].arg(0)
    assert z3.is_bool(marker) and z3.is_const(marker)
    with pytest.raises(ValueError, match="active tracking label"):
        track(solver, [("second", z3.And(marker, z3.Bool("B")))], reverse)
    after = tuple(solver.assertions())
    assert len(after) == len(before)
    assert all(left.eq(right) for left, right in zip(before, after, strict=True))


def test_unsat_core_names_resolve_both_native_markers(bounded_printer):
    solver = z3.Solver()
    flag = z3.Bool("P")
    reverse = track(solver, [("positive", flag), ("negative", z3.Not(flag))])
    assert solver.check() == z3.unsat
    names = core_names(solver, reverse)
    assert len(names) == 2 and set(names) == {"positive", "negative"}


def test_plain_frame_origin_uses_native_marker_names(bounded_printer):
    solver = z3.Solver()
    flag = z3.Bool("P")
    tracked = track_frames(solver, [([("positive", flag), ("negative", z3.Not(flag))], [7, 7])])
    assert tracked.check() == z3.unsat
    assert tracked.single_core_origin(solver) == 7


def test_untracked_negative_assumption_retains_display_lookup(bounded_printer):
    solver = z3.Solver()
    flag = z3.Bool("P")
    negative = z3.Not(flag)
    solver.add(flag)
    reverse = {str(flag): "positive", str(negative): "negative assumption"}
    assert solver.check(negative) == z3.unsat
    assert core_names(solver, reverse) == ["negative assumption"]


def test_unknown_abbreviated_assumption_does_not_alias_tracked_marker(bounded_printer):
    solver = z3.Solver()
    flag = z3.Bool("ordinary_boolean_name_longer_than_the_bounded_printer_width")
    solver.assert_and_track(z3.Not(flag), z3.Bool("..."))
    reverse = {"...": "tracked negation"}
    assert solver.check(flag) == z3.unsat
    assert core_names(solver, reverse) == ["tracked negation"]
