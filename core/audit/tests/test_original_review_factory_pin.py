"""Review-factory identity is issued once; no mutable code map can re-anchor it."""
from types import CellType, FunctionType

import pytest

from core.audit import llm_review
from core.audit import ordinary_primary_native as native
from core.audit.llm_review import make_review_fn


class _Client:
    _attempt_admission_protocol = 1
    _call_cost_history = None


def test_original_review_closure_accepts_genuine_factory_product():
    client = _Client()
    produced = make_review_fn(client, escalate_clean=False)
    original = produced.__wrapped__
    single, bound_client = native._original_review_closure(original)
    assert type(single) is FunctionType
    assert bound_client is client
    # The producer wrapper itself is not the authentic inner body.
    with pytest.raises(ValueError, match="ordinary_native_not_original_review_factory"):
        native._original_review_closure(produced)


def _forged_factory():
    def _single_pass(ctx, config):
        return None

    def review_fn(ctx, config):
        return _single_pass

    return review_fn


def test_forged_code_map_cannot_re_anchor_or_run_key_callbacks():
    client = _Client()
    original = make_review_fn(client, escalate_clean=False).__wrapped__

    # Forgeries rebuilt onto the factory module's real globals, so only the
    # def-time code identity separates them from the authentic bodies.
    forged_local = _forged_factory()
    single_local = forged_local.__closure__[0].cell_contents
    forged_single = FunctionType(single_local.__code__, vars(llm_review), "_single_pass")
    forged_review = FunctionType(forged_local.__code__, vars(llm_review), "review_fn",
                                 None, (CellType(forged_single),))

    callbacks: list[str] = []

    class CollidingKey:
        def __init__(self, target):
            self.target = target

        def __hash__(self):
            return hash(self.target)

        def __eq__(self, other):
            callbacks.append("key equality")
            return True

    # No mutable module-level code map exists to poison or swap.
    assert not hasattr(llm_review, "_REVIEW_FACTORY_CODES")
    llm_review._REVIEW_FACTORY_CODES = {
        CollidingKey("review_fn"): forged_review.__code__,
        CollidingKey("_single_pass"): forged_single.__code__,
    }
    try:
        # A planted colliding map neither admits the forgery ...
        with pytest.raises(ValueError, match="ordinary_native_not_original_review_factory"):
            native._original_review_closure(forged_review)
        # ... nor re-anchors what counts as authentic for the genuine body.
        single, bound_client = native._original_review_closure(original)
        assert bound_client is client
    finally:
        del llm_review._REVIEW_FACTORY_CODES
    assert callbacks == []


def test_review_factory_identity_is_issued_exactly_once():
    pin = native._REVIEW_FACTORY_CODE_PIN
    assert [code.co_name for code in pin] == ["review_fn", "_single_pass"]
    # Re-issue is refused even with genuine content from a test frame ...
    with pytest.raises(ValueError, match="ordinary_native_not_original_review_factory"):
        native.anchor_review_factory_codes(pin)
    # ... and even from a forged module-level frame: the issuance is single-shot.
    namespace = {"__name__": "core.audit.llm_review",
                 "anchor": native.anchor_review_factory_codes, "pin": pin}
    with pytest.raises(ValueError, match="ordinary_native_not_original_review_factory"):
        exec(compile("anchor(pin)", "<forged-module>", "exec"), namespace)
    assert native._REVIEW_FACTORY_CODE_PIN is pin
