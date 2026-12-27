"""Preserve reverse-map compatibility without reviving removed helper labels."""

import pytest

z3 = pytest.importorskip("z3")

from core.smt_solver import track  # noqa: E402


@pytest.mark.parametrize("backend", ["Solver", "Optimize"])
def test_native_seeded_reverse_map_protects_active_label_before_first_helper_call(backend):
    ctx = z3.Context()
    solver = getattr(z3, backend)(ctx=ctx)
    marker = z3.Bool("NativeMarker", ctx=ctx)
    solver.assert_and_track(z3.BoolVal(True, ctx=ctx), marker)
    reverse = {"NativeMarker": "native source"}
    before = tuple(solver.assertions())
    with pytest.raises(ValueError, match="active tracking label"):
        track(solver, [("forbidden", z3.Not(marker))], reverse)
    assert reverse == {"NativeMarker": "native source"}
    assert len(solver.assertions()) == len(before)
    assert all(a.eq(b) for a, b in zip(before, solver.assertions(), strict=True))
    assert solver.check() == z3.sat


@pytest.mark.parametrize("soft", [False, True])
def test_native_seeded_reverse_map_protects_optimizer_objectives(soft):
    ctx = z3.Context()
    solver = z3.Optimize(ctx=ctx)
    marker = z3.Bool("NativeMarker", ctx=ctx)
    solver.assert_and_track(z3.BoolVal(True, ctx=ctx), marker)
    if soft:
        solver.add_soft(z3.Not(marker))
    else:
        solver.maximize(z3.If(marker, 0, 1))
    reverse = {"NativeMarker": "native source"}
    before = tuple(solver.assertions())
    with pytest.raises(ValueError, match="active tracking label"):
        track(solver, [("new", True)], reverse)
    assert reverse == {"NativeMarker": "native source"}
    assert len(solver.assertions()) == len(before)
    assert all(a.eq(b) for a, b in zip(before, solver.assertions(), strict=True))


@pytest.mark.parametrize("backend,cleanup", [("Solver", "pop"), ("Solver", "reset"), ("Optimize", "pop")])
def test_carried_helper_map_does_not_reseed_a_removed_marker(backend, cleanup):
    ctx = z3.Context()
    solver = getattr(z3, backend)(ctx=ctx)
    solver.push()
    reverse = track(solver, [("removed", True)])
    removed_name = next(iter(reverse))
    getattr(solver, cleanup)()
    source = z3.Bool(removed_name, ctx=ctx)
    solver.add(z3.Not(source))
    assert track(solver, [("ordinary source", z3.Not(source))], reverse) is reverse
    assert list(reverse.values()) == ["removed", "ordinary source"]
    assert reverse[removed_name] == "removed"
    assert solver.check() == z3.sat


@pytest.mark.parametrize("backend", ["Solver", "Optimize"])
def test_live_legacy_label_and_removed_helper_label_remain_separate(backend):
    ctx = z3.Context()
    solver = getattr(z3, backend)(ctx=ctx)
    legacy = z3.Bool("NativeMarker", ctx=ctx)
    solver.assert_and_track(z3.BoolVal(True, ctx=ctx), legacy)
    reverse = {"NativeMarker": "native source"}
    solver.push()
    track(solver, [("removed helper", True)], reverse)
    removed_name = next(name for name in reverse if name != "NativeMarker")
    solver.pop()
    source = z3.Bool(removed_name, ctx=ctx)
    solver.add(z3.Not(source))
    assert track(solver, [("ordinary source", z3.Not(source))], reverse) is reverse
    assert list(reverse.values()) == ["native source", "removed helper", "ordinary source"]
    before = tuple(solver.assertions())
    names = dict(reverse)
    with pytest.raises(ValueError, match="active tracking label"):
        track(solver, [("forbidden legacy", z3.Not(legacy))], reverse)
    assert reverse == names
    assert len(solver.assertions()) == len(before)
    assert all(a.eq(b) for a, b in zip(before, solver.assertions(), strict=True))
    assert solver.check() == z3.sat


@pytest.mark.parametrize("backend", ["Solver", "Optimize"])
def test_unknown_legacy_names_keep_the_original_conservative_cleanup_boundary(backend):
    ctx = z3.Context()
    solver = getattr(z3, backend)(ctx=ctx)
    solver.push()
    legacy = z3.Bool("NativeMarker", ctx=ctx)
    solver.assert_and_track(z3.BoolVal(True, ctx=ctx), legacy)
    reverse = {"NativeMarker": "native source"}
    track(solver, [("removed helper", True)], reverse)
    solver.pop()
    solver.add(z3.Not(legacy))
    with pytest.raises(ValueError, match="active tracking label"):
        track(solver, [("ambiguous legacy reuse", z3.Not(legacy))], reverse)
