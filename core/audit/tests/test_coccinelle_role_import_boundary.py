"""Proposed real installed-role denial boundary; no native role is mocked."""
import builtins
from pathlib import Path


def test_actual_coccinelle_detection_role_denies_before_coordinator_import(monkeypatch):
    from core.analysis.coccinelle_metadata import is_detection_rule_id
    from core.audit.evidence_grade import is_tool_evidence, is_verification_evidence, iter_verification_receipts

    root = Path(__file__).resolve().parents[3]  # intended core/audit/tests placement
    monkeypatch.setenv('RAPTOR_DIR', str(root))
    receipt = 'coccinelle:inet_ntoa_double_call'
    # Genuine installed header/emitted-ID index; not a mocked role or receipt.
    assert is_detection_rule_id(receipt)
    assert not is_tool_evidence(receipt)
    original_import = builtins.__import__
    attempts = []
    def checked_import(name, globals=None, locals=None, fromlist=(), level=0):
        if name == 'core.audit.orchestrator':
            attempts.append(name)
            raise AssertionError('a denied rule must not load the coordinator')
        return original_import(name, globals, locals, fromlist, level)
    monkeypatch.setattr(builtins, '__import__', checked_import)
    assert not is_verification_evidence(receipt)
    assert list(iter_verification_receipts(receipt)) == []
    assert attempts == []
