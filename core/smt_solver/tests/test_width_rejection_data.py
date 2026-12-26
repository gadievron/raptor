"""Width validation errors do not format unsupported input objects."""

import pytest

from core.smt_solver._validation import require_width


@pytest.mark.parametrize("raising", [False, True])
def test_noninteger_width_does_not_run_representation(raising: bool) -> None:
    calls: list[str] = []

    class Width:
        def __repr__(self) -> str:
            calls.append("repr")
            if raising:
                raise RuntimeError("rejected width representation must not run")
            return "8"

    with pytest.raises(ValueError, match="positive and an integer"):
        require_width(Width())
    assert calls == []


@pytest.mark.parametrize("width", [0, -1])
def test_nonpositive_integer_width_keeps_existing_diagnostic(width: int) -> None:
    with pytest.raises(ValueError) as caught:
        require_width(width)
    assert str(caught.value) == f"width must be positive and an integer, got {width!r}"
