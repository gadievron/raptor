import pytest

from core.smt_solver.canonicalise import canonicalise


def test_symbolic_condition_uses_stored_source_characters():
    class Condition(str):
        def __getitem__(self, index):
            if isinstance(index, slice):
                return 'Count == 0'
            return str.__getitem__(self, index)

    text = Condition('Count == 1')
    assert str.__str__(text) == 'Count == 1'
    assert canonicalise(text) == 'Count == 1'


def test_identical_stored_guards_remain_feasible():
    from core.smt_solver.config import BVProfile
    from core.smt_solver.path_feasibility import PathCondition, check_path_feasibility

    class Condition(str):
        def __getitem__(self, index):
            if isinstance(index, slice):
                return 'Count == 0'
            return str.__getitem__(self, index)

    result = check_path_feasibility(
        [PathCondition(Condition('Count == 1'), 0), PathCondition('Count == 1', 1)],
        profile=BVProfile(8, False), timeout_ms=1000,
        reduce_constraints=False, use_call_summaries=False,
    )
    assert result.feasible is True


def test_canonical_size_limit_uses_stored_length(monkeypatch):
    import importlib
    import pytest
    module = importlib.import_module('core.smt_solver.canonicalise')

    class Condition(str):
        def __len__(self):
            return 0

    def forbidden(*args):
        raise AssertionError('oversized source reached scanning')

    monkeypatch.setattr(module, 'non_code_spans', forbidden)
    text = Condition('x' * (module.MAX_CANONICALISE_CHARS + 1))
    with pytest.raises(ValueError, match='canonicalisation limit'):
        module.canonicalise(text)


def test_condition_size_limit_uses_stored_length(monkeypatch):
    from core.smt_solver import path_feasibility as pf
    from core.smt_solver.config import BVProfile
    from core.smt_solver.rejection import Rejection, RejectionKind

    class Condition(str):
        def __len__(self):
            return 0

    def forbidden(*args):
        raise AssertionError('oversized guard reached canonicalisation')

    monkeypatch.setattr(pf, '_canonicalise', forbidden)
    text = Condition(' ' * pf._MAX_CONDITION_CHARS + 'Count == 1')
    result = pf._parse_condition_in_frame(text, {}, profile=BVProfile(8))
    assert isinstance(result, Rejection) and result.kind is RejectionKind.INPUT_TOO_LONG


def test_path_condition_preserves_stored_text_and_polarity():
    from core.smt_solver.path_feasibility import PathCondition

    class Condition(str):
        def __str__(self):
            raise AssertionError("custom conversion must not run")

    guard = PathCondition(Condition("Count == 1"), 7, negated=True)
    assert type(guard.text) is str
    assert guard.text == "Count == 1"
    assert guard.step_index == 7
    assert guard.negated is True


def test_stored_contradiction_remains_infeasible():
    from core.smt_solver.config import BVProfile
    from core.smt_solver.path_feasibility import PathCondition, check_path_feasibility

    result = check_path_feasibility(
        [PathCondition("Count == 1", 0), PathCondition("Count == 0", 1)],
        profile=BVProfile(8, False), timeout_ms=1000,
        reduce_constraints=False, use_call_summaries=False,
    )
    assert result.feasible is False


@pytest.mark.parametrize("entry", ["path", "dual", "verb"])
@pytest.mark.parametrize("negated", [False, True])
def test_mutated_condition_text_keeps_stored_unknown_display(entry: str, negated: bool) -> None:
    from core.smt_solver import path_feasibility as paths
    from core.smt_solver.session import query_budget

    class Condition(str):
        def __format__(self, spec: str) -> str:
            return "Changed == 0"

    supplied = Condition("Count == 1")
    guard = paths.PathCondition("Count == 1", 7, negated=negated)
    guard.text = supplied
    with query_budget(0):
        if entry == "verb":
            result = paths.check_verb_feasibility([], [guard], {}, reduce_constraints=False)
        else:
            function = paths.check_path_feasibility_dual if entry == "dual" else paths.check_path_feasibility
            result = function([guard], reduce_constraints=False, use_call_summaries=False)
    expected = "NOT (Count == 1)" if negated else "Count == 1"
    assert result.feasible is None
    assert result.unknown == [expected]
    assert type(result.unknown[0]) is str
    assert [reason.text for reason in result.unknown_reasons] == [expected]
    assert guard.text is supplied


@pytest.mark.parametrize("entry", ["path", "dual", "verb"])
def test_mutated_condition_rejection_keeps_plain_stored_text(entry: str) -> None:
    from core.smt_solver import path_feasibility as paths
    from core.smt_solver.session import query_budget

    class Condition(str):
        def __str__(self) -> str:
            return "Changed == 0"

    supplied = Condition("unparsed @ text")
    guard = paths.PathCondition("Count == 1", 7)
    guard.text = supplied
    with query_budget(0):
        if entry == "verb":
            result = paths.check_verb_feasibility([], [guard], {}, reduce_constraints=False)
        else:
            function = paths.check_path_feasibility_dual if entry == "dual" else paths.check_path_feasibility
            result = function([guard], reduce_constraints=False, use_call_summaries=False)
    assert result.feasible is None
    assert result.unknown == ["unparsed @ text"]
    assert type(result.unknown[0]) is str
    assert [reason.text for reason in result.unknown_reasons] == ["unparsed @ text"]
    assert guard.text is supplied


@pytest.mark.parametrize("entry", ["path", "dual", "verb"])
def test_mutated_condition_contradiction_uses_stored_labels(entry: str) -> None:
    from core.smt_solver import path_feasibility as paths

    class Condition(str):
        def __format__(self, spec: str) -> str:
            return "Changed == 0"

    guard = paths.PathCondition("Count == 1", 1, negated=True)
    guard.text = Condition("Count == 1")
    conditions = [paths.PathCondition("Count == 1", 0), guard]
    if entry == "verb":
        result = paths.check_verb_feasibility([], conditions, {}, reduce_constraints=False)
    else:
        function = paths.check_path_feasibility_dual if entry == "dual" else paths.check_path_feasibility
        result = function(conditions, reduce_constraints=False, use_call_summaries=False)
    assert result.feasible is False
    assert set(result.unsatisfied) == {"Count == 1", "NOT (Count == 1)"}


@pytest.mark.parametrize("entry", ["path", "dual"])
def test_mutated_condition_unavailable_result_keeps_plain_stored_text(
    monkeypatch: pytest.MonkeyPatch, entry: str,
) -> None:
    from core.smt_solver import path_feasibility as paths

    class Condition(str):
        pass

    guard = paths.PathCondition("Count == 1", 0)
    guard.text = Condition("Count == 1")
    monkeypatch.setattr(paths, "_z3_available", lambda: False)
    function = paths.check_path_feasibility_dual if entry == "dual" else paths.check_path_feasibility
    result = function([guard], reduce_constraints=False)
    assert result.feasible is None and result.smt_available is False
    assert result.unknown == ["Count == 1"]
    assert type(result.unknown[0]) is str


@pytest.mark.parametrize("entry", ["path", "dual", "verb"])
def test_mutated_condition_capped_result_keeps_plain_stored_text(entry: str) -> None:
    from core.smt_solver import path_feasibility as paths
    from core.smt_solver.rejection import RejectionKind

    class Condition(str):
        pass

    conditions = [paths.PathCondition("Count == 1", index)
                  for index in range(paths._MAX_CONDITIONS_PER_CALL + 1)]
    conditions[0].text = Condition("Count == 1")
    if entry == "verb":
        result = paths.check_verb_feasibility([], conditions, {}, reduce_constraints=False)
    else:
        function = paths.check_path_feasibility_dual if entry == "dual" else paths.check_path_feasibility
        result = function(conditions, reduce_constraints=False)
    assert result.feasible is None
    assert result.unknown[0] == "Count == 1"
    assert type(result.unknown[0]) is str
    assert result.unknown_reasons[0].kind is RejectionKind.TOO_MANY_CONDITIONS


@pytest.mark.parametrize("entry", ["bits", "typed"])
@pytest.mark.parametrize("behavior", ["replace", "raise"])
def test_expression_parser_reads_stored_characters(entry: str, behavior: str) -> None:
    from core.smt_solver import path_feasibility as paths
    from core.smt_solver.config import BVProfile
    from core.smt_solver.rejection import Rejection

    class Expression(str):
        def strip(self, chars: str | None = None, /) -> str:
            if behavior == "raise":
                raise RuntimeError("custom source strip must not run")
            return "8"

    if entry == "bits":
        value = paths._parse_expr(Expression("7"), {}, profile=BVProfile(8))
        assert not isinstance(value, Rejection)
    else:
        parsed = paths._parse_typed_expr(Expression("7"), {}, profile=BVProfile(8))
        assert not isinstance(parsed, Rejection)
        value = parsed.value
    assert value.as_long() == 7


@pytest.mark.parametrize("entry", ["bits", "typed"])
def test_expression_rejection_anchors_plain_stored_text(entry: str) -> None:
    from core.smt_solver import path_feasibility as paths
    from core.smt_solver.config import BVProfile
    from core.smt_solver.rejection import Rejection

    class Expression(str):
        pass

    parser = paths._parse_expr if entry == "bits" else paths._parse_typed_expr
    result = parser(Expression("Count @ 1"), {}, profile=BVProfile(8))
    assert isinstance(result, Rejection)
    assert result.text == "Count @ 1"
    assert type(result.text) is str


@pytest.mark.parametrize("behavior", ["replace", "raise"])
def test_literal_value_error_uses_stored_rejection_text(behavior: str) -> None:
    from core.smt_solver.config import BVProfile
    from core.smt_solver.path_feasibility import make_val

    class Literal(str):
        def __repr__(self) -> str:
            if behavior == "raise":
                raise RuntimeError("custom source repr must not run")
            return "'0'"

    with pytest.raises(ValueError) as caught:
        make_val(Literal("999"), profile=BVProfile(8, False))
    assert str(caught.value).startswith("literal '999' rejected:")
