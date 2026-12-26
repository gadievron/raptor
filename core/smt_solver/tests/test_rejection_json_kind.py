"""Rejection categories retain JSON-roundtrip string compatibility."""

import json
import warnings

import pytest

from core.smt_solver.rejection import Rejection, RejectionKind


@pytest.mark.parametrize("kind", [RejectionKind.PARENS_NOT_SUPPORTED, RejectionKind.MIXED_PRECEDENCE])
def test_deprecated_json_kind_warns_without_losing_record(kind: RejectionKind) -> None:
    stored_kind = json.loads(json.dumps(kind))
    with pytest.warns(DeprecationWarning, match=f"kind={kind.name}"):
        record = Rejection("input", stored_kind, "detail", "hint")
    assert record.kind is stored_kind
    assert (record.text, record.detail, record.hint) == ("input", "detail", "hint")


def test_current_json_kind_keeps_record_without_warning() -> None:
    stored_kind = json.loads(json.dumps(RejectionKind.LEX_EMPTY))
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        record = Rejection("input", stored_kind)
    assert record.kind is stored_kind
    assert caught == []
