"""Exact JSON data admission does not compare user-defined class objects."""

import pytest

from core.audit._json_protocol import encode


@pytest.mark.parametrize("raising", [False, True])
def test_nondata_type_rejection_does_not_run_metaclass_equality(raising: bool) -> None:
    calls: list[object] = []

    class Equality(type):
        def __eq__(self, other: object) -> bool:
            calls.append(other)
            if raising:
                raise RuntimeError("custom type comparison must not run")
            return False

    class NonData(metaclass=Equality):
        pass

    with pytest.raises(ValueError, match="non-JSON value"):
        encode(NonData(), 1024)
    assert calls == []
