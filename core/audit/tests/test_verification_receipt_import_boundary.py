"""Receipt admission uses canonical metadata without importing publication lifecycle."""
import builtins
import hashlib
import os
from pathlib import Path

import pytest
from core.audit import evidence_grade


@pytest.fixture(autouse=True)
def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(evidence_grade.__file__).resolve()
    assert actual == root / "core/audit/evidence_grade.py"
    pins = (os.environ.get("ANALYSIS_RECEIPT_BOUNDARY_ROOT"),
            os.environ.get("ANALYSIS_RECEIPT_BOUNDARY_SHA256"))
    if any(value is not None for value in pins):
        assert all(pins), "partial verification receipt diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture
def no_publication_import(monkeypatch):
    original = builtins.__import__
    attempts = []
    def checked(name, globals=None, locals=None, fromlist=(), level=0):
        direct = name == "core.audit.orchestrator" or name.startswith("core.audit.orchestrator.")
        indirect = name == "core.audit" and "orchestrator" in (fromlist or ())
        if direct or indirect:
            attempts.append(name)
            raise AssertionError("receipt metadata requested publication lifecycle import")
        return original(name, globals, locals, fromlist, level)
    monkeypatch.setattr(builtins, "__import__", checked)
    yield attempts
    assert attempts == []


def test_original_receipt_api_does_not_import_publication_for_semgrep(no_publication_import):
    assert list(evidence_grade.iter_verification_receipts("semgrep")) == ["semgrep"]
    assert evidence_grade.is_verification_evidence("semgrep") is True
    assert no_publication_import == []


@pytest.mark.parametrize("stamp,expected", [
    ("codeql:dataflow", ["codeql:dataflow"]),
    ("dynamic:crash", ["dynamic:crash"]),
    ("joern:flow", ["joern:flow"]),
    ("joern:live", []),
    ("smt:check-overflow", ["smt:check-overflow"]),
    ("smt:check-array-bounds", ["smt:check-array-bounds"]),
    ("smt:check-overflow:witness", ["smt:check-overflow:witness"]),
    ("smt:future-unknown", []),
    ("smt:future-unknown:witness", []),
    ("smt:check-oob", []),
    ("smt:check-oob:witness", []),
    ("smt", []),
    ("clean-refuted:smt", []),
    ("clean-refuted:smt:check-overflow", ["clean-refuted:smt:check-overflow"]),
    ("dynamic:future-unknown", []),
    ("future_unregistered:receipt", []),
    ("semgrep+manual", []),
    ("semgrep+", []),
    ("semgrep+triage:batch", []),
    ("semgrep+Semgrep", []),
    ("llm-claimed:semgrep+codeql:dataflow", []),
    ("prefilter:lead+semgrep", []),
    ("semgrep+llm-claimed:codeql:dataflow", ["semgrep"]),
])
def test_real_metadata_roles_wrappers_unknowns_and_poison_policy(stamp, expected, no_publication_import):
    assert list(evidence_grade.iter_verification_receipts(stamp)) == expected
    assert evidence_grade.is_verification_evidence(stamp) is bool(expected)
    assert no_publication_import == []
