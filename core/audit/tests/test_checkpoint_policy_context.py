"""SOURCE-only versioned binding mechanisms; no owner/counter/native grants.

Small input lists isolate policy algorithm. They do not qualify completeness
of the actual fixed 69-file native policy closure or a real CLI resume.
"""
from types import SimpleNamespace
import hashlib
import pytest
from core.audit import knowledge_resume_normal as normal


def read_current(root, name, maximum):
    raw = (root / name).read_bytes()
    if len(raw) > maximum:
        raise ValueError("owned source byte cap")
    return raw


def test_original_full_default_domain_and_list_preserved(monkeypatch, tmp_path):
    monkeypatch.setattr(normal, "_FULL_POLICY_NAMES", ("original.py",))
    (tmp_path / "original.py").write_bytes(b"original full bytes")
    policy = {"max_model_calls": 6}
    assert normal._selected_policy_material(SimpleNamespace(), tmp_path, read_current, policy) == [
        "knowledge-request-consumption-policy-v1",
        [("original.py", hashlib.sha256(b"original full bytes").hexdigest())], policy]


def prepare_core(monkeypatch, tmp_path):
    monkeypatch.setattr(normal, "_CORE_REQUIRED_POLICY_NAMES", ("selected.py",))
    monkeypatch.setattr(normal, "_CORE_UNSUPPORTED_POLICY_NAMES", ("unsupported.py",))
    (tmp_path / "selected.py").write_bytes(b"current selected")
    return SimpleNamespace(_knowledge_checkpoint_policy="bc63-core-v1")


def test_explicit_core_retains_absent_marker_and_distinct_domain(monkeypatch, tmp_path):
    config = prepare_core(monkeypatch, tmp_path)
    result = normal._selected_policy_material(config, tmp_path, read_current, {})
    assert result[0] == "knowledge-request-consumption-policy-bc63-core-v1"
    assert result[2] == [["unsupported.py", "ABSENT_UNIMPLEMENTED_FAMILY"]]
    assert result[0] != "knowledge-request-consumption-policy-v1"


def test_missing_selected_source_never_becomes_absent_marker(monkeypatch, tmp_path):
    config = prepare_core(monkeypatch, tmp_path)
    (tmp_path / "selected.py").unlink()
    with pytest.raises(FileNotFoundError):
        normal._selected_policy_material(config, tmp_path, read_current, {})


def test_unsupported_family_presence_refuses_without_reading_body(monkeypatch, tmp_path):
    config = prepare_core(monkeypatch, tmp_path)
    (tmp_path / "unsupported.py").write_bytes(b"must not be read")
    reads = []
    def reader(*args):
        reads.append(args)
        return read_current(*args)
    with pytest.raises(ValueError, match="unsupported_policy_family_present"):
        normal._selected_policy_material(config, tmp_path, reader, {})
    assert reads == []


def test_late_family_appearance_after_required_read_refuses(monkeypatch, tmp_path):
    config = prepare_core(monkeypatch, tmp_path)
    def reader(*args):
        raw = read_current(*args)
        (tmp_path / "unsupported.py").write_bytes(b"new present family")
        return raw
    with pytest.raises(ValueError, match="unsupported_policy_family_present"):
        normal._selected_policy_material(config, tmp_path, reader, {})


def test_selected_source_change_changes_binding(monkeypatch, tmp_path):
    config = prepare_core(monkeypatch, tmp_path)
    first = normal._selected_policy_material(config, tmp_path, read_current, {})
    (tmp_path / "selected.py").write_bytes(b"changed selected bytes")
    second = normal._selected_policy_material(config, tmp_path, read_current, {})
    assert first != second and first[0] == second[0]


@pytest.mark.parametrize("domain", [None, "", "unknown", 1, True])
def test_unknown_or_malformed_domain_never_defaults_downward(tmp_path, domain):
    with pytest.raises(ValueError, match="policy_domain_unavailable"):
        normal._selected_policy_material(SimpleNamespace(_knowledge_checkpoint_policy=domain), tmp_path, read_current, {})
