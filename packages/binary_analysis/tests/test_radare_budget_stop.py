"""Pure binary caller budget-stop tests; the client is a local mock."""

import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from core.llm.budget_errors import (
    LLMCallAdmissionRefused,
    LLMBudgetExceededError,
    LLMDegradedModeError,
    LLMGovernorExceededError,
)
from core.testing.telemetry import pin_defense_telemetry
from packages.binary_analysis.radare2_understand import (
    BinaryContextMap,
    BinaryUnderstand,
    FunctionInfo,
)


@pytest.mark.parametrize(
    ("kind", "terminal"),
    [("budget", True), ("governor", True), ("degraded", True),
     ("caused-wrapper", True), ("legacy-budget", True),
     ("json-data", False), ("ordinary", False), ("admission", False),
     ("success", False)],
)
def test_prioritisation_preserves_established_budget_classification(
    tmp_path, monkeypatch, kind, terminal,
):
    pin_defense_telemetry(monkeypatch)
    failures = {
        "budget": LLMBudgetExceededError("owned terminal budget stop"),
        "governor": LLMGovernorExceededError("owned governor stop"),
        "degraded": LLMDegradedModeError("owned degraded stop"),
        "caused-wrapper": RuntimeError("owned service wrapper"),
        "legacy-budget": RuntimeError("budget exceeded"),
        "json-data": json.JSONDecodeError("budget exceeded", "{}", 0),
        "ordinary": OSError("owned service failure"),
        "admission": LLMCallAdmissionRefused("budget exceeded"),
    }
    failures["caused-wrapper"].__cause__ = failures["budget"]
    failure = failures.get(kind)
    fallback_stop = AssertionError("terminal budget stop must not use heuristics")
    response = {"priorities": [{"function": "owned", "score": 2, "reason": "owned rationale"}]}
    generate = Mock(return_value=(response, {}), side_effect=failure)
    client = SimpleNamespace(generate_structured=generate)
    understand = object.__new__(BinaryUnderstand)
    understand.binary = tmp_path / "owned-input.bin"
    understand.llm = client
    heuristic = Mock(side_effect=fallback_stop if terminal else None)
    monkeypatch.setattr(understand, "_heuristic_prioritise", heuristic)
    ctx = BinaryContextMap(binary_path=understand.binary)
    fn = FunctionInfo(name="owned", address=0x1000, decompiled="int owned(void) { return 1; }")
    ctx.interesting_functions = [fn]
    before = list(ctx.fuzz_priorities)
    caught = None
    try:
        understand._llm_prioritise(ctx)
    except BaseException as error:
        if error is not failure and error is not fallback_stop:
            raise
        caught = error
    generate.assert_called_once()
    if terminal:
        assert caught is failure
        heuristic.assert_not_called()
        assert ctx.fuzz_priorities == before
    elif kind == "success":
        assert caught is None
        heuristic.assert_not_called()
        assert ctx.fuzz_priorities == response["priorities"]
        assert fn.rationale == "owned rationale"
    else:
        assert caught is None
        heuristic.assert_called_once_with(ctx)
        assert ctx.fuzz_priorities == before
