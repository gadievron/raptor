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


def test_literal_rejects_str_subclass_key_in_checker_namespace():
    callbacks: list[str] = []

    class ForeignName(str):
        def __eq__(self, other):
            callbacks.append("subclass equality")
            return str.__eq__(self, other)

        def __hash__(self):
            return str.__hash__(self)

    key = ForeignName("foreign_subclass_key_730")
    namespace = binary._BINARY_CHECKER_BINDING[2]
    dict.__setitem__(namespace, key, None)
    try:
        # Exact-type pin: a str SUBCLASS key is foreign authority even though
        # isinstance(key, str) holds — the scan must refuse, and must decide
        # from key types alone (no instance __eq__ during the scan).
        with pytest.raises(ValueError, match="original_binary_endpoint_checker_changed"):
            binary._literal(None)
    finally:
        dict.__delitem__(namespace, key)
    assert callbacks == []
    assert binary._literal(None) == ("atom", None)


def test_literal_rejects_foreign_sys_modules_key_without_callbacks():
    import sys

    callbacks: list[str] = []

    class ForeignKey:
        def __hash__(self):
            return 731

        def __eq__(self, other):
            callbacks.append("equality")
            raise AssertionError("foreign sys.modules key equality invoked")

    key = ForeignKey()
    dict.__setitem__(sys.modules, key, None)
    try:
        with pytest.raises(ValueError, match="original_binary_endpoint_checker_changed"):
            binary._literal(None)
    finally:
        dict.__delitem__(sys.modules, key)
    assert callbacks == []
    assert binary._literal(None) == ("atom", None)


def test_literal_rejects_foreign_peers_key_without_callbacks():
    callbacks: list[str] = []

    class ForeignKey:
        def __hash__(self):
            return 732

        def __eq__(self, other):
            callbacks.append("equality")
            raise AssertionError("foreign peers key equality invoked")

    key = ForeignKey()
    dict.__setitem__(binary._BINARY_ENDPOINT_PEERS, key, None)
    try:
        with pytest.raises(ValueError, match="original_binary_endpoint_checker_changed"):
            binary._literal(None)
    finally:
        dict.__delitem__(binary._BINARY_ENDPOINT_PEERS, key)
    assert callbacks == []
    assert binary._literal(None) == ("atom", None)


def _posing_class(callbacks):
    # The strongest key-type forgery: a METACLASS that hashes like str and
    # claims equality with str. Any hash- or ==-based key-type scan both
    # executes these callbacks mid-scan and concludes the key type is str
    # (reflected comparison tries PosingMeta.__eq__ first because PosingMeta
    # subclasses type). Only identity-pure scans refuse it callback-zero.
    class PosingMeta(type):
        def __hash__(cls):
            callbacks.append("metaclass hash")
            return hash(str)

        def __eq__(cls, other):
            callbacks.append("metaclass equality")
            return True

    class Poser(metaclass=PosingMeta):
        pass

    return Poser


def test_literal_rejects_metaclass_poser_key_without_callbacks():
    callbacks: list[str] = []
    poser_class = _posing_class(callbacks)
    assert (poser_class == str) is True
    assert hash(poser_class) == hash(str)
    assert callbacks == ["metaclass equality", "metaclass hash"]
    callbacks.clear()

    key = poser_class()
    namespace = binary._BINARY_CHECKER_BINDING[2]
    dict.__setitem__(namespace, key, None)
    try:
        with pytest.raises(ValueError, match="original_binary_endpoint_checker_changed"):
            binary._literal(None)
    finally:
        dict.__delitem__(namespace, key)
    assert callbacks == []
    assert binary._literal(None) == ("atom", None)


def test_binding_current_false_on_metaclass_poser_key_without_callbacks():
    from core.audit.binary_endpoint_registry import PEERS, binding_current

    catalog = PEERS["core.audit.original_binary_input"]
    assert binding_current(catalog, ("_fields",)) is True
    callbacks: list[str] = []
    key = _posing_class(callbacks)()
    namespace = vars(binary)
    dict.__setitem__(namespace, key, None)
    try:
        assert binding_current(catalog, ("_fields",)) is False
    finally:
        dict.__delitem__(namespace, key)
    assert callbacks == []
    assert binding_current(catalog, ("_fields",)) is True


def test_profile_rejects_metaclass_poser_function_metadata_without_callbacks():
    from core.audit.binary_endpoint_registry import _profile

    def endpoint():
        return None

    assert _profile("owned", "endpoint", endpoint)[0][:3] == (
        "owned", "endpoint", endpoint)
    callbacks: list[str] = []
    key = _posing_class(callbacks)()
    dict.__setitem__(endpoint.__dict__, key, None)
    try:
        with pytest.raises(ValueError, match="binary endpoint function metadata unavailable"):
            _profile("owned", "endpoint", endpoint)
    finally:
        dict.__delitem__(endpoint.__dict__, key)
    assert callbacks == []
    assert _profile("owned", "endpoint", endpoint)[0][:3] == (
        "owned", "endpoint", endpoint)


def test_binding_current_false_on_poisoned_enrolled_namespace_without_callbacks():
    from core.audit.binary_endpoint_registry import PEERS, binding_current

    catalog = PEERS["core.audit.original_binary_input"]
    assert binding_current(catalog, ("_fields",)) is True
    callbacks: list[str] = []

    class ForeignKey:
        def __hash__(self):
            return 733

        def __eq__(self, other):
            callbacks.append("equality")
            raise AssertionError("foreign enrolled-namespace key equality invoked")

    key = ForeignKey()
    namespace = vars(binary)
    dict.__setitem__(namespace, key, None)
    try:
        # The verifier REPORTS (False), never raises: callers choose refusal.
        assert binding_current(catalog, ("_fields",)) is False
    finally:
        dict.__delitem__(namespace, key)
    assert callbacks == []
    assert binding_current(catalog, ("_fields",)) is True
    assert binary._literal(None) == ("atom", None)
