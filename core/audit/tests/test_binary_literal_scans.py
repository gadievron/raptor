"""Literal pinning keeps its bounds and rejects altered namespace authority."""
import pytest

from core.audit import original_binary_input as binary
from packages.ghidra.model import REDatabase, REFunction


def test_literal_scans_preserve_values_bounds_and_callback_zero(monkeypatch):
    assert binary._literal({"b": [1, "two"], "a": None}) == (
        "mapping", (("a", ("atom", None)),
                    ("b", ("sequence", (("int", 1), ("str", "two"))))))
    for value in (2**256, "x" * (256 * 1024 + 1), [None] * 8192):
        with pytest.raises(ValueError):
            binary._literal(value)

    database = REDatabase(source_tool="ghidra", functions=[
        REFunction(name="owned", address=1, size=1,
                   decompilation="int owned(void){return 1;}")])
    model_pin = binary._literal(database)
    assert model_pin[:2] == ("model", "REDatabase")
    callbacks = []

    class ForeignKey:
        def __hash__(self):
            return 730

        def __eq__(self, other):
            callbacks.append("equality")
            raise AssertionError("foreign key equality invoked")

    foreign_key = ForeignKey()
    namespace = binary._BINARY_CHECKER_BINDING[2]
    namespace[foreign_key] = None
    try:
        with pytest.raises(ValueError, match="original_binary_endpoint_checker_changed"):
            binary._literal(None)
    finally:
        del namespace[foreign_key]
    assert callbacks == []

    def foreign_fields(*args, **kwargs):
        callbacks.append("fields")
        raise AssertionError("replacement fields invoked")

    with monkeypatch.context() as patch:
        patch.setattr(binary, "_fields", foreign_fields)
        with pytest.raises(ValueError, match="original_binary_endpoint_definition_changed"):
            binary._literal(database)
    assert callbacks == []
    assert binary._literal(database) == model_pin
    assert binary._literal(False) == ("atom", False)


def test_literal_rejects_foreign_sequence_metaclass_without_callbacks():
    callbacks = []

    class SequenceMeta(type):
        def __eq__(cls, other):
            callbacks.append("metaclass equality")
            return True

    class ForeignSequence(metaclass=SequenceMeta):
        def __len__(self):
            callbacks.append("length")
            return 0

        def __iter__(self):
            callbacks.append("iteration")
            return iter(())

    with pytest.raises(ValueError, match="binary nonliteral pin"):
        binary._literal(ForeignSequence())
    assert callbacks == []
    assert binary._literal((1,)) == ("sequence", (("int", 1),))
    assert binary._literal([1]) == ("sequence", (("int", 1),))


def test_literal_rejects_foreign_model_registry_protocols(monkeypatch):
    original = binary._MODEL_FIELDS
    database = REDatabase(source_tool="ghidra", functions=[
        REFunction(name="owned", address=1, size=1,
                   decompilation="int owned(void){return 1;}")])
    expected = binary._literal(database)
    callbacks = []

    class ForeignRegistry:
        def __iter__(self):
            callbacks.append("registry iteration")
            binary._MODEL_FIELDS = original
            return iter(original)

    class ForeignRow:
        def __iter__(self):
            callbacks.append("row unpacking")
            return iter(original[0])

    class ForeignNames:
        def __iter__(self):
            callbacks.append("field names iteration")
            return iter(original[0][1])

    for registry in (ForeignRegistry(), (ForeignRow(),),
                     ((REDatabase, ForeignNames()),)):
        with monkeypatch.context() as patch:
            patch.setattr(binary, "_MODEL_FIELDS", registry)
            with pytest.raises(ValueError):
                binary._literal(database)
        assert callbacks == []
        assert binary._literal(database) == expected


def test_literal_mapping_rejects_key_change_before_sort_without_callbacks():
    import sys

    mapping = {"a": 1, "b": 2}
    original = tuple(mapping.items())
    callbacks = []
    injected = []
    injecting = False
    selected_hash = hash("b")

    class ForeignKey:
        def __hash__(self):
            if not injecting:
                callbacks.append("foreign hash")
            return selected_hash

        def __lt__(self, other):
            callbacks.append("foreign ordering")
            return False

        def __eq__(self, other):
            callbacks.append("foreign equality")
            return False

    key = ForeignKey()
    previous = sys.getprofile()

    def observe(frame, event, value):
        nonlocal injecting
        if previous is not None:
            previous(frame, event, value)
        if (event == "c_call" and value is sorted
                and frame.f_code.co_name == "freeze"
                and frame.f_globals is binary.__dict__
                and frame.f_locals.get("item") is mapping and not injected):
            injected.append(True)
            injecting = True
            try:
                del mapping["b"]
                mapping[key] = 2
            finally:
                injecting = False

    try:
        sys.setprofile(observe)
        with pytest.raises(ValueError):
            binary._literal(mapping)
    finally:
        sys.setprofile(previous)
        mapping.clear()
        mapping.update(original)
    assert injected
    assert callbacks == []
    assert binary._literal(mapping) == (
        "mapping", (("a", ("int", 1)), ("b", ("int", 2))))


def test_literal_model_rejects_foreign_field_key_before_lookup():
    import sys

    database = REDatabase(source_tool="ghidra", functions=[])
    expected = binary._literal(database)
    fields = database.__dict__
    original = tuple(fields.items())
    callbacks = []
    injected = []
    injecting = False

    class ForeignKey:
        def __hash__(self):
            if not injecting:
                callbacks.append("foreign hash")
            return hash("source_tool")

        def __eq__(self, other):
            if not injecting:
                callbacks.append("foreign equality")
            return False

    key = ForeignKey()
    previous = sys.getprofile()
    fields_code = binary._fields.__code__

    def observe(frame, event, value):
        nonlocal injecting
        if previous is not None:
            previous(frame, event, value)
        if (event == "return" and frame.f_code is fields_code
                and value is fields and not injected):
            injected.append(True)
            injecting = True
            try:
                del fields["source_tool"]
                fields[key] = "ghidra"
            finally:
                injecting = False

    try:
        sys.setprofile(observe)
        with pytest.raises(ValueError):
            binary._literal(database)
    finally:
        sys.setprofile(previous)
        fields.clear()
        fields.update(original)
    assert injected
    assert callbacks == []
    assert binary._literal(database) == expected


@pytest.mark.parametrize("mapping", ["modules", "peers"])
def test_literal_scan_refuses_nonstring_original_map_keys(mapping):
    target = (binary._BINARY_CHECKER_BINDING[8] if mapping == "modules"
              else binary._BINARY_ENDPOINT_PEERS)
    assert type(target) is dict
    key = object()
    target[key] = None
    try:
        with pytest.raises(ValueError, match="original_binary_endpoint_checker_changed"):
            binary._literal(None)
    finally:
        del target[key]
    assert binary._literal(None) == ("atom", None)


@pytest.mark.parametrize("width", [1, 512])
def test_pure_literal_checker_work_is_bounded_per_pin(width):
    import sys

    value = {"owned": [None, True, 7, "text"] * width}
    checker_code = binary._BINARY_CHECKER_BINDING[0].__code__
    checked = []
    previous = sys.getprofile()

    def observe(frame, event, result):
        if previous is not None:
            previous(frame, event, result)
        if event == "call" and frame.f_code is checker_code:
            checked.append(frame.f_locals.get("names"))

    try:
        sys.setprofile(observe)
        result = binary._literal(value)
    finally:
        sys.setprofile(previous)
    assert result == ("mapping", (("owned", ("sequence", tuple(
        [("atom", None), ("atom", True), ("int", 7), ("str", "text")] * width))),))
    # Actual original checker calls, never a replacement or cached verdict.
    assert checked == [("_fields",), ("_fields",)]


@pytest.mark.parametrize("mutation", ["fields-alias", "checker-alias", "foreign-key"])
def test_pure_literal_final_barrier_rejects_actual_return_window_drift(mutation):
    import sys
    from types import CodeType

    value = {"owned": [1, None, "text"]}
    freeze_code, = (code for code in binary._literal.__code__.co_consts
                    if type(code) is CodeType and code.co_name == "freeze")
    namespace = binary._BINARY_CHECKER_BINDING[2]
    original_checker = namespace["binding_current"]
    original_fields = binary._fields
    callbacks = []
    injected = []
    key = object()
    previous = sys.getprofile()

    def foreign(*args, **kwargs):
        callbacks.append("foreign callable")
        raise AssertionError("changed original reader invoked")

    def observe(frame, event, result):
        if previous is not None:
            previous(frame, event, result)
        if (event == "return" and frame.f_code is freeze_code
                and frame.f_locals.get("item") is value
                and frame.f_locals.get("depth") == 0 and not injected):
            injected.append(True)
            if mutation == "fields-alias":
                binary._fields = foreign
            elif mutation == "checker-alias":
                namespace["binding_current"] = foreign
            else:
                namespace[key] = None

    try:
        sys.setprofile(observe)
        with pytest.raises(ValueError, match="original_binary_endpoint_(checker|definition)_changed"):
            binary._literal(value)
    finally:
        sys.setprofile(previous)
        binary._fields = original_fields
        namespace["binding_current"] = original_checker
        namespace.pop(key, None)
    assert injected == [True]
    assert callbacks == []
    assert binary._literal(value) == (
        "mapping", (("owned", ("sequence", (("int", 1), ("atom", None), ("str", "text")))),))
