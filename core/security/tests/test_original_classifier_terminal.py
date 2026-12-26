"""Protected classifier terminals; no selected success or full CLI claim.

The first controls call the actual evidence classifier API. The outer CLI
boundary controls compile ONLY the unchanged original nested function from
its actual source; they do not execute cmd_record, fabricate findings, mint
receipts, or qualify original source-entry/owner/CLI wiring.
"""
from __future__ import annotations

import ast
import builtins
from pathlib import Path

import pytest

from core.audit import evidence_grade
from core.llm.budget_errors import LLMBudgetExceededError
from core.security._journal_refusal import JournalProtectionRefused


def _fault(kind):
    return (LLMBudgetExceededError("own classifier budget") if kind == "budget"
            else JournalProtectionRefused("own classifier refusal"))


@pytest.mark.parametrize("kind", ("budget", "policy"))
@pytest.mark.parametrize("stage", ("call", "bool"))
def test_original_classifier_preserves_exact_terminal(monkeypatch, kind, stage):
    fault = _fault(kind)
    observed = []

    class Result:
        def __bool__(self):
            observed.append("bool")
            raise fault

    def classify(stamp):
        observed.append(stamp)
        if stage == "call":
            raise fault
        return Result()

    monkeypatch.setattr(evidence_grade, "_channel_detection_classifier", lambda namespace: classify)
    with pytest.raises(type(fault)) as caught:
        evidence_grade._is_detection_variant("joern:guard-dominance")
    assert caught.value is fault
    assert observed == ["joern:guard-dominance"] + (["bool"] if stage == "bool" else [])


@pytest.mark.parametrize("stamp,expected", (("joern:live", True), ("joern:guard-dominance", False)))
@pytest.mark.parametrize("stage", ("call", "bool"))
def test_original_classifier_ordinary_error_keeps_heuristics(monkeypatch, stamp, expected, stage):
    class Result:
        def __bool__(self):
            raise ValueError("own ordinary result error")

    def classify(part):
        assert part == stamp
        if stage == "call":
            raise ValueError("own ordinary classifier error")
        return Result()

    monkeypatch.setattr(evidence_grade, "_channel_detection_classifier", lambda namespace: classify)
    assert evidence_grade._is_detection_variant(stamp) is expected


def _original_nested_grader(strict):
    """Original nested source seam only; no cmd_record source-entry claim."""
    script = Path(__file__).resolve().parents[3] / "libexec" / "raptor-audit"
    tree = ast.parse(script.read_text())
    record = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "cmd_record")
    matches = [node for node in ast.walk(record) if isinstance(node, ast.FunctionDef) and node.name == "_verification_grade"]
    assert len(matches) == 1
    namespace = {
        "base_tool": "joern", "expected_data_home": Path("/own-synthetic-unused") if strict else None,
    }
    if strict:
        namespace.update(_record_budget_error=LLMBudgetExceededError, _record_policy_refusal=JournalProtectionRefused)
    module = ast.Module(body=matches, type_ignores=[])
    exec(compile(ast.fix_missing_locations(module), str(script), "exec"), namespace)
    return namespace["_verification_grade"]


def _inject_grader_fault(monkeypatch, fault, stage):
    calls = []
    if stage == "call":
        def fail(stamp):
            calls.append(stamp)
            raise fault
        monkeypatch.setattr(evidence_grade, "_is_detection_variant", fail)
    else:
        original_import = builtins.__import__

        def importing(name, globals=None, locals=None, fromlist=(), level=0):
            if name == "core.audit.evidence_grade" and "_is_detection_variant" in fromlist:
                calls.append("import")
                raise fault
            return original_import(name, globals, locals, fromlist, level)
        monkeypatch.setattr(builtins, "__import__", importing)
    return calls


@pytest.mark.parametrize("kind", ("budget", "policy"))
@pytest.mark.parametrize("stage", ("call", "import"))
@pytest.mark.parametrize("strict", (False, True))
def test_original_nested_grader_terminal_strict_and_legacy(monkeypatch, kind, stage, strict):
    grade = _original_nested_grader(strict)
    fault = _fault(kind)
    calls = _inject_grader_fault(monkeypatch, fault, stage)
    entry = {"tool": "joern", "rule_id": "joern:guard-dominance"}
    if strict:
        with pytest.raises(type(fault)) as caught:
            grade(entry)
        assert caught.value is fault
    else:
        # Preserve the existing None legacy outer-boundary behavior.
        assert grade(entry) is False
    assert calls == (["import"] if stage == "import" else ["joern:guard-dominance"])


@pytest.mark.parametrize("stage", ("call", "import"))
@pytest.mark.parametrize("strict", (False, True))
def test_original_nested_grader_ordinary_error_is_ungradeable(monkeypatch, stage, strict):
    grade = _original_nested_grader(strict)
    calls = _inject_grader_fault(monkeypatch, ValueError("own ordinary grading error"), stage)
    assert grade({"tool": "joern", "rule_id": "joern:guard-dominance"}) is False
    assert len(calls) == 1


@pytest.mark.parametrize("strict", (False, True))
@pytest.mark.parametrize("detection", (False, True))
def test_original_nested_grader_normal_roles_unchanged(monkeypatch, strict, detection):
    grade = _original_nested_grader(strict)
    monkeypatch.setattr(evidence_grade, "_channel_detection_classifier", lambda namespace: lambda stamp: detection)
    assert grade({"tool": "joern", "rule_id": "joern:guard-dominance"}) is (not detection)
