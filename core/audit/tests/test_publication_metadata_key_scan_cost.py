"""Closed namespace validation stays cheap under the native fault observers."""
import sys
from types import CodeType, FunctionType

import pytest
from core.audit import ordinary_primary_publication as publication


def _binding(extra=0):
    namespace = {"__name__": "owned_metadata_control"}
    namespace.update({"key_" + str(index): None for index in range(extra)})
    function = FunctionType((lambda: None).__code__, namespace, "probe")
    namespace["probe"] = function
    return namespace, "probe", function, function.__code__, None, None


def test_original_closed_function_binding_is_supported():
    assert publication._original_scalar_function_binding_current(_binding(512), None)


def test_changed_function_code_is_not_current():
    values = list(_binding())
    values[3] = (lambda: 1).__code__
    assert not publication._original_scalar_function_binding_current(tuple(values), None)


@pytest.mark.parametrize("kind", ["object", "str-subclass", "class"])
def test_foreign_namespace_keys_refuse_without_callbacks(kind):
    callbacks = []

    class Meta(type):
        def __hash__(cls):
            callbacks.append("class hash")
            return id(cls)

        def __eq__(cls, other):
            callbacks.append("class equality")
            return False

    class Foreign(metaclass=Meta):
        def __hash__(self):
            callbacks.append("instance hash")
            return 7

        def __eq__(self, other):
            callbacks.append("instance equality")
            return False

    class Text(str):
        pass

    values = _binding()
    key = Foreign() if kind == "object" else Text("foreign_key") if kind == "str-subclass" else Foreign
    values[0][key] = None
    callbacks.clear()
    assert not publication._original_scalar_function_binding_current(values, None)
    assert callbacks == []


def test_namespace_scan_does_not_run_a_python_observer_for_every_key():
    previous = sys.getprofile()
    assert previous is None, "profiling hook already owned"
    function = publication._original_scalar_function_binding_current
    codes = {function.__code__, *(code for code in function.__code__.co_consts if type(code) is CodeType)}
    events = 0

    def observe(frame, event, value):
        nonlocal events
        if frame.f_code in codes:
            events += 1

    values = _binding(512)
    try:
        sys.setprofile(observe)
        assert function(values, None)
    finally:
        sys.setprofile(previous)
    assert events < 128, events
