"""Rejection deprecation warnings identify the constructing caller."""

import inspect
import json
import warnings

import pytest

from core.smt_solver.rejection import Rejection, RejectionKind


@pytest.mark.parametrize("kind", [RejectionKind.PARENS_NOT_SUPPORTED, RejectionKind.MIXED_PRECEDENCE])
@pytest.mark.parametrize("serialized", [False, True])
def test_deprecation_warning_points_to_constructor_call(
    kind: RejectionKind, serialized: bool,
) -> None:
    value = json.loads(json.dumps(kind)) if serialized else kind
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", DeprecationWarning)
        frame = inspect.currentframe()
        assert frame is not None
        call_line = frame.f_lineno + 1
        result = Rejection("input", value, "detail", "hint")
    assert len(caught) == 1
    warning = caught[0]
    assert warning.category is DeprecationWarning
    assert warning.filename == __file__
    assert warning.lineno == call_line
    assert f"kind={kind.name}" in str(warning.message)
    assert (result.text, result.detail, result.hint) == ("input", "detail", "hint")
    assert result.kind is value
