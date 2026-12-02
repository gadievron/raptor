"""Real contract defaults and original cold DATA layout compatibility."""
from dataclasses import asdict, dataclass, fields, replace

import pytest

from core.audit.claim_adjudication import ClaimContract
from core.coverage import ordinary_commit


def test_actual_contract_default_and_explicit_values_keep_original_semantics():
    first = ClaimContract("smt", "v1", frozenset({"entry"}))
    second = ClaimContract("smt", "v1", frozenset({"entry"}), frozenset())
    assert type(first.negative_obligations) is frozenset
    assert first == second
    assert hash(first) == hash(second)
    assert asdict(first) == asdict(second)
    changed = replace(first, negative_obligations=frozenset({"entry"}))
    assert changed.negative_obligations == frozenset({"entry"})
    assert first.negative_obligations == frozenset()


def test_actual_contract_original_native_reader_refuses_later_property_without_callback(monkeypatch):
    value = ClaimContract("smt", "v1", frozenset({"entry"}))
    names = tuple(field.name for field in fields(ClaimContract))
    layout = ordinary_commit._capture_g_layout(ClaimContract, names)
    assert ordinary_commit._read_g_fields(value, layout) == asdict(value)
    calls = []

    def foreign(_self):
        calls.append("property")
        raise AssertionError("foreign property must never run")

    with monkeypatch.context() as patch:
        patch.setattr(ClaimContract, "negative_obligations", property(foreign), raising=False)
        with pytest.raises(ValueError, match="ordinary_G_original_layout_changed"):
            ordinary_commit._read_g_fields(value, layout)
    assert calls == []
    assert ordinary_commit._read_g_fields(value, layout) == asdict(value)


def test_general_G_layout_still_refuses_unsupported_class_default():
    @dataclass(frozen=True)
    class ForeignDefault:
        value: frozenset[str] = frozenset()

    with pytest.raises(ValueError, match="ordinary_G_data_property_not_original"):
        ordinary_commit._capture_g_layout(ForeignDefault, ("value",))


def test_actual_original_source_cold_bootstrap_enrolls_real_contract_layout():
    from core.audit import orchestrator, ordinary_primary_publication as publication
    from core.audit import source_claim_ownership, source_claim_decisions

    parent = publication.original_source_claim_parent()
    reader = publication.original_source_claim_reader()
    assert parent is orchestrator._SOURCE_CLAIM_BINDING is source_claim_ownership._BINDING
    assert reader is source_claim_decisions._READER_CELL[0]
    assert reader[0] is parent
    layouts = parent[18][0]
    matches = [layout for layout in layouts if layout[0] is ClaimContract]
    assert len(matches) == 1
    actual = ClaimContract("smt", "v1", frozenset({"entry"}))
    assert ordinary_commit._read_g_fields(actual, matches[0]) == asdict(actual)
