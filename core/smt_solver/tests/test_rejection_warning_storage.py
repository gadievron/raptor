"""Rejection warnings follow stored category strings without replacing them."""

import json
import warnings

import pytest

from core.smt_solver.rejection import Rejection, RejectionKind


class HiddenHash(str):
    def __hash__(self) -> int:
        return 0 if str.__hash__(self) != 0 else 1


class RaisedHash(str):
    def __hash__(self) -> int:
        raise AssertionError("virtual rejection category hash called")


@pytest.mark.parametrize("kind", [RejectionKind.PARENS_NOT_SUPPORTED, RejectionKind.MIXED_PRECEDENCE])
@pytest.mark.parametrize("text_type", [str, HiddenHash, RaisedHash])
def test_deprecated_stored_category_warns_and_retains_record(
    kind: RejectionKind, text_type: type[str],
) -> None:
    payload = json.loads(json.dumps({"text": "input", "kind": kind.value,
                                    "detail": "detail", "hint": "hint"}))
    stored_kind = text_type(payload["kind"])
    payload["kind"] = stored_kind
    with pytest.warns(DeprecationWarning, match=f"kind={kind.name}"):
        record = Rejection(**payload)
    assert record.kind is stored_kind
    assert (record.text, record.detail, record.hint) == ("input", "detail", "hint")


@pytest.mark.parametrize("text_type", [str, HiddenHash, RaisedHash])
def test_current_stored_category_keeps_record_without_warning(text_type: type[str]) -> None:
    payload = json.loads(json.dumps({"text": "input", "kind": RejectionKind.LEX_EMPTY.value}))
    stored_kind = text_type(payload["kind"])
    payload["kind"] = stored_kind
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        record = Rejection(**payload)
    assert record.kind is stored_kind
    assert caught == []
