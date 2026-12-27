"""Direct variable access preserves the registry's stored bindings."""

import pytest
import z3

from core.smt_solver.config import BVProfile
from core.smt_solver import path_feasibility as pf


class LookupView(dict[str, object]):
    def get(self, key: str, default: object = None, /) -> object:
        return z3.BitVec("VirtualValue", 8)


class DroppedWrite(dict[str, object]):
    def __setitem__(self, key: str, value: object) -> None:
        return None


@pytest.mark.parametrize("state", ["bound", "reserved", "absent"])
def test_direct_variable_uses_stored_lookup(state: str) -> None:
    stored = z3.BitVec("StoredValue", 8)
    registry = LookupView({"Value": stored} if state == "bound" else {"Value": None} if state == "reserved" else {})
    result = pf.make_var("Value", registry, profile=BVProfile(8))
    expected = stored if state == "bound" else z3.BitVec("Value", 8)
    assert result.eq(expected)
    assert dict.__getitem__(registry, "Value") is result


@pytest.mark.parametrize("reserved", [False, True])
def test_direct_variable_materializes_stored_binding(reserved: bool) -> None:
    registry = DroppedWrite({"Value": None} if reserved else {})
    result = pf.make_var("Value", registry, profile=BVProfile(8))
    assert result.eq(z3.BitVec("Value", 8))
    assert dict.__getitem__(registry, "Value") is result
