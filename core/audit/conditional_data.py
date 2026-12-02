"""Closed conditional DATA reads; no serializer, source IO or foreign descriptor.

This does not admit objects or issue authority. Existing exact-type, private
issuer, signed ACK and currentness predicates remain responsible for that.
"""
from itertools import islice
from types import GetSetDescriptorType, MemberDescriptorType

_MAPPING_FIELDS = frozenset(("_review_context_pins", "_review_contexts", "_review_runtime",
    "_review_acknowledged", "_validated", "_review_by_reference"))


def _conditional_fields(value, names):
    cls = type(value)
    if type(cls) is not type or type(names) is not tuple or len(names) > 256:
        raise ValueError("conditional original data layout")
    mro = type.__getattribute__(cls, "__mro__")
    if len(mro) > 16:
        raise ValueError("conditional original data MRO")
    spaces = tuple(type.__getattribute__(base, "__dict__") for base in mro)
    if any(len(space) > 2048 for space in spaces):
        raise ValueError("conditional original data class bound")
    # Read ONLY original builtin C storage. Never object.__getattribute__ on a
    # caller field: an exact original class can gain a foreign property later.
    descriptor = next((space["__dict__"] for space in spaces if "__dict__" in space), None)
    state = None
    if descriptor is not None:
        if type(descriptor) is not GetSetDescriptorType:
            raise ValueError("conditional original dictionary descriptor")
        state = GetSetDescriptorType.__get__(descriptor, value, cls)
        if type(state) is not dict or len(state) > 2048:
            raise ValueError("conditional original dictionary bound")
        pairs = tuple(islice(dict.items(state), 2049))
        if len(pairs) > 2048 or any(type(key) is not str for key, _ in pairs):
            raise ValueError("conditional original dictionary keys")
        state = dict(pairs)
    result = []
    for name in names:
        if type(name) is not str:
            raise ValueError("conditional original field name")
        declared = next((space[name] for space in spaces if name in space), None)
        if type(declared) is MemberDescriptorType:
            item = MemberDescriptorType.__get__(declared, value, cls)
        else:
            # Required dataclass fields may have no class value; defaults are
            # exact scalar DATA. Properties/functions/custom descriptors refuse
            # BEFORE reading even an otherwise present instance dictionary.
            if declared is not None and type(declared) not in (str, int, bool, float, tuple):
                raise ValueError("conditional foreign field descriptor")
            if state is None or name not in state:
                raise ValueError("conditional missing original field")
            item = dict.__getitem__(state, name)
        if name in _MAPPING_FIELDS and type(item) is not dict:
            raise ValueError("conditional original owner mapping")
        result.append(item)
    return tuple(result)


def _conditional_field(value, name):
    return _conditional_fields(value, (name,))[0]


def _conditional_state(value):
    # Config fields are checked by exact original identity elsewhere. This
    # returns only a closed-key shallow snapshot, never calls a __dict__ hook.
    cls = type(value)
    if type(cls) is not type:
        raise ValueError("conditional original config type")
    mro = type.__getattribute__(cls, "__mro__")
    if len(mro) > 16:
        raise ValueError("conditional original config MRO")
    descriptor = next((type.__getattribute__(base, "__dict__")["__dict__"]
        for base in mro if "__dict__" in type.__getattribute__(base, "__dict__")), None)
    if type(descriptor) is not GetSetDescriptorType:
        raise ValueError("conditional original config dictionary")
    state = GetSetDescriptorType.__get__(descriptor, value, cls)
    if type(state) is not dict or len(state) > 2048:
        raise ValueError("conditional original config bound")
    pairs = tuple(islice(dict.items(state), 2049))
    if len(pairs) > 2048 or any(type(key) is not str for key, _ in pairs):
        raise ValueError("conditional original config keys")
    return dict(pairs)


def _conditional_mapping(value):
    """Closed captured model/gap keys BEFORE any named lookup can compare."""
    if type(value) is not dict or len(value) > 1024:
        raise ValueError("conditional original mapping bound")
    pairs = tuple(islice(dict.items(value), 1025))
    if len(pairs) > 1024 or any(type(key) is not str or len(key) > 4096 for key, _ in pairs):
        raise ValueError("conditional original mapping keys")
    return dict(pairs)


def _conditional_copy(value):
    """Bounded original builtin DATA copy; no deepcopy hooks or properties."""
    nodes, text = [4096], [512 * 1024]
    def copy(item, depth):
        nodes[0] -= 1
        if nodes[0] < 0 or depth > 32:
            raise ValueError("conditional primitive copy bound")
        kind = type(item)
        if item is None or kind is bool:
            return item
        if kind is str and len(item) <= 65536:
            text[0] -= len(item)
            if text[0] < 0:
                raise ValueError("conditional aggregate text copy bound")
            return item
        if kind is int and -2**256 < item < 2**256:
            return item
        if kind is float:
            if item != item or item in (float("inf"), -float("inf")):
                raise ValueError("nonfinite conditional copy")
            return item
        if kind in (tuple, list):
            if len(item) > 1024:
                raise ValueError("conditional sequence copy bound")
            children = tuple(item[:1025])
            if len(children) > 1024:
                raise ValueError("conditional sequence copy bound")
            copied = tuple(copy(child, depth + 1) for child in children)
            return copied if kind is tuple else list(copied)
        if kind is dict:
            if len(item) > 1024:
                raise ValueError("conditional mapping copy bound")
            pairs = tuple(islice(dict.items(item), 1025))
            if len(pairs) > 1024 or any(type(key) is not str or len(key) > 4096 for key, _ in pairs):
                raise ValueError("conditional mapping copy bound")
            text[0] -= sum(len(key) for key, _ in pairs)
            if text[0] < 0:
                raise ValueError("conditional aggregate text copy bound")
            return {key: copy(child, depth + 1) for key, child in pairs}
        raise ValueError("non-original conditional copy type")
    return copy(value, 0)
