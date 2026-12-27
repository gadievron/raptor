"""Tracking labels expire with their assertions, not ordinary name reuse."""

import pytest

z3 = pytest.importorskip("z3")

from core.smt_solver import core_names, track  # noqa: E402


@pytest.mark.parametrize("backend,cleanup", [("Solver", "pop"), ("Solver", "reset"), ("Optimize", "pop")])
@pytest.mark.parametrize("carry_reverse", [False, True])
def test_removed_label_can_be_reintroduced_by_an_ordinary_assertion(backend, cleanup, carry_reverse):
    ctx = z3.Context()
    solver = getattr(z3, backend)(ctx=ctx)
    solver.push()
    reverse = track(solver, [("removed", True)])
    old_name = next(iter(reverse))
    getattr(solver, cleanup)()
    source = z3.Bool(old_name, ctx=ctx)
    solver.add(z3.Not(source))
    current = track(solver, [("ordinary source", z3.Not(source))], reverse if carry_reverse else None)
    assert solver.check() == z3.sat
    assert old_name not in current or current[old_name] == "removed"
    assert len(current) == (2 if carry_reverse else 1)
    if carry_reverse:
        assert current is reverse
        assert list(current.values()) == ["removed", "ordinary source"]
    else:
        assert list(current.values()) == ["ordinary source"]


@pytest.mark.parametrize("backend", ["Solver", "Optimize"])
@pytest.mark.parametrize("carry_reverse", [False, True])
def test_live_outer_tracking_label_stays_protected_after_inner_pop(backend, carry_reverse):
    ctx = z3.Context()
    solver = getattr(z3, backend)(ctx=ctx)
    reverse = track(solver, [("live", True)])
    marker = z3.Bool(next(iter(reverse)), ctx=ctx)
    solver.push()
    track(solver, [("inner", True)])
    solver.pop()
    before = tuple(solver.assertions())
    old_reverse = dict(reverse)
    with pytest.raises(ValueError, match="active tracking label"):
        track(solver, [("forbidden", z3.Not(marker))], reverse if carry_reverse else None)
    assert reverse == old_reverse
    assert len(solver.assertions()) == len(before)
    assert all(a.eq(b) for a, b in zip(before, solver.assertions(), strict=True))
    assert solver.check() == z3.sat


@pytest.mark.parametrize("backend", ["Solver", "Optimize"])
def test_reverse_display_names_and_live_unsat_core_stay_separate(backend):
    ctx = z3.Context()
    solver = getattr(z3, backend)(ctx=ctx)
    solver.push()
    reverse = track(solver, [("removed", True)])
    old_name = next(iter(reverse))
    solver.pop()
    source = z3.Bool(old_name, ctx=ctx)
    solver.add(z3.Not(source))
    assert track(solver, [("negative", z3.Not(source)), ("positive", source)], reverse) is reverse
    assert list(reverse.values()) == ["removed", "negative", "positive"]
    assert solver.check() == z3.unsat
    names = set(core_names(solver, reverse))
    assert "positive" in names
    assert names <= {"negative", "positive"}


@pytest.mark.parametrize("backend", ["Solver", "Optimize"])
def test_exact_reassertion_is_conservatively_indistinguishable(backend):
    ctx = z3.Context()
    solver = getattr(z3, backend)(ctx=ctx)
    solver.push()
    reverse = track(solver, [("removed", True)])
    marker = z3.Bool(next(iter(reverse)), ctx=ctx)
    exact_assertion = solver.assertions()[-1]
    solver.pop()
    solver.add(exact_assertion)
    with pytest.raises(ValueError, match="active tracking label"):
        track(solver, [("ambiguous reuse", z3.Not(marker))])
