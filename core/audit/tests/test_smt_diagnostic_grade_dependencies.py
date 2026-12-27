"""Known diagnostic SMT roles must not initialize the full analyzer.

The narrow import observer delegates every other real import. It neither
replaces a solver nor changes receipt admission or source assertions.
Ordinary collection needs no diagnostic-only environment variables.
"""

import builtins

import pytest

from core.audit import evidence_grade


@pytest.fixture
def orchestrator_import_attempts(monkeypatch):
    attempts = []
    original = builtins.__import__

    def observe(name, *args, **kwargs):
        if name == "core.audit.orchestrator":
            attempts.append(name)
            # Original grading handles an unavailable orchestrator itself;
            # this records the dependency without starting its dependencies.
            raise ImportError("orchestrator unavailable in dependency control")
        return original(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", observe)
    return attempts


@pytest.fixture
def canonical_smt_role_calls(monkeypatch):
    from core.audit import sweep

    calls = []
    original = sweep.get_smt_verb_role

    def observe(verb):
        role = original(verb)
        calls.append((verb, role))
        return role

    monkeypatch.setattr(sweep, "get_smt_verb_role", observe)
    return calls


@pytest.mark.parametrize("stamp", [
    "smt:check-integer-narrowing", "smt:check-integer-narrowing:witness",
    "smt:check-integer-narrowing:model", "smt:validate-path",
    "smt:path-feasible", "smt:invariant-preservation:witness",
    "smt:check-encoding-residual", "smt:check-negative-bypass",
])
def test_known_diagnostic_smt_receipt_needs_no_analyzer_import(stamp, orchestrator_import_attempts):
    assert not evidence_grade.is_verification_evidence(stamp)
    assert not list(evidence_grade.iter_verification_receipts(stamp))
    assert orchestrator_import_attempts == []


@pytest.mark.parametrize("diagnostic_first", [False, True])
def test_diagnostic_part_does_not_hide_a_genuine_verification_sibling(diagnostic_first, orchestrator_import_attempts, canonical_smt_role_calls):
    diagnostic = "smt:check-integer-narrowing:witness"
    verified = "smt:check-overflow:witness"
    parts = [diagnostic, verified] if diagnostic_first else [verified, diagnostic]
    assert list(evidence_grade.iter_verification_receipts("+".join(parts))) == [verified]
    assert orchestrator_import_attempts == []
    assert canonical_smt_role_calls == [("check-overflow:witness", "verification")]


def test_nondiagnostic_smt_receipt_keeps_original_role_dependency(orchestrator_import_attempts, canonical_smt_role_calls):
    stamp = "smt:check-overflow:witness"
    assert list(evidence_grade.iter_verification_receipts(stamp)) == [stamp]
    assert orchestrator_import_attempts == []
    assert canonical_smt_role_calls == [("check-overflow:witness", "verification")]


@pytest.mark.parametrize("stamp", [
    "llm-claimed:smt:check-overflow:witness+smt:check-integer-narrowing",
    "smt:check-integer-narrowing+manual",
])
def test_provenance_poisoning_still_precedes_role_shortcut(stamp, orchestrator_import_attempts):
    assert not evidence_grade.is_verification_evidence(stamp)
    assert orchestrator_import_attempts == []
