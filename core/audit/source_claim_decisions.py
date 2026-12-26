"""Default export consumer of original pre-G source claim material.

Per-claim decisions never replace a sealed review status or restore a live G.
Signed publication is read through committed_snapshot's owned return; current
preparation must independently reproduce the exact published state material.
"""
from pathlib import Path
import sys
from types import FunctionType, ModuleType

from .source_claim_material import SOURCE_CLAIM_MATERIAL_FIELD, SOURCE_CLAIM_MATERIAL_POLICY
from .source_outcome_claims import _plain_history

FILENAME = "source-claim-decisions.json"
READER_POLICY = "source-claim-export-v1"
_READER_CELL = []  # type: list[tuple]


def bind_original_source_claim_reader(binding, _cell=_READER_CELL, _original_accessors=()):
    """Enroll only from the already enrolled original source/G parent."""
    # Accessor defaults were installed ONCE by the actual cold source binder
    # from the G factory's original bootstrap return, before profile capture.
    # Never derive this baseline from the mutable reader cell or parent aliases.
    if type(_original_accessors) is not tuple or len(_original_accessors) != 3:
        raise RuntimeError("source_claim_reader_definitions_changed")
    _accessors = _original_accessors
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _entry_parent = _accessors[0][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(_entry_parent) is not tuple or len(_entry_parent) < 21
            or _entry_parent[19] is not _original_accessors
            or type(_entry_parent[13]) is not dict
            or any(type(key) is not str for key in dict.copy(_entry_parent[13]))
            or any(profile[2] is not _entry_parent[13] for profile in _accessors)):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if type(binding) is not tuple or len(binding) != 7 or binding[0] is not _entry_parent:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if type(_cell) is not list or len(_cell) != 0 or type(binding) is not tuple or len(binding) != 7:
        raise ValueError("source_claim_reader_enrollment")
    parent, binder, profiles, pipeline_layout, dto_layouts, entry_layout, load_layout = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(parent[13]) is not dict
            or any(type(key) is not str for key in dict.copy(parent[13]))
            or type(binder) is not FunctionType or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder
            or sys._getframe(1).f_code is not binder.__code__
            or sys._getframe(1).f_globals is not binder.__globals__
            or type(profiles) is not tuple or type(dto_layouts) is not tuple
            or any(type(layout) is not tuple or len(layout) != 6
                   for layout in (pipeline_layout, entry_layout, load_layout))):
        raise ValueError("source_claim_reader_not_original_G_parent")
    module = sys.modules.get("core.audit.source_claim_ownership")
    if type(module) is not ModuleType or ModuleType.__getattribute__(module, "__dict__") is not binder.__globals__:
        raise ValueError("source_claim_reader_original_module_changed")
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")
    # Independent original G closure anchors, not a mutable reader-row baseline.
    if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if parent[19] is not _original_accessors:
        raise RuntimeError("source_claim_reader_definitions_changed")
    _accessors = _original_accessors
    _reader_blueprint = parent[20]
    if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
            or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
            or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
            or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if _cell is not _reader_blueprint[5]:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_parent = _accessors[0][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if _held_parent is not parent:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")
    _cell.append(binding)






def decide_source_claim_material(history, snapshot, source, functions, binding=None, _original_accessors=()):
    """Pure decision, using retained original reducer/projector/pin functions.

    The writer owns signed-row and fresh-source admission. Arbitrary callers of
    this computation cannot issue a G, ACK, review verdict, or publication.
    """
    if binding is not None:
        # Accessor defaults were installed ONCE by the actual cold source binder
        # from the G factory's original bootstrap return, before profile capture.
        # Never derive this baseline from the mutable reader cell or parent aliases.
        if type(_original_accessors) is not tuple or len(_original_accessors) != 3:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _accessors = _original_accessors
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _entry_parent = _accessors[0][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(_entry_parent) is not tuple or len(_entry_parent) < 21
                or _entry_parent[19] is not _original_accessors
                or type(_entry_parent[13]) is not dict
                or any(type(key) is not str for key in dict.copy(_entry_parent[13]))
                or any(profile[2] is not _entry_parent[13] for profile in _accessors)):
            raise RuntimeError("source_claim_reader_definitions_changed")
        _entry_reader = _accessors[1][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(_entry_reader) is not tuple or len(_entry_reader) != 7
                or _entry_reader[0] is not _entry_parent):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if binding is not _entry_reader:
            raise RuntimeError("source_claim_reader_definitions_changed")
    if binding is None:
        reduce, project, pin = functions  # Pure nongrant API only.
    if binding is not None:
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")
        # Independent original G closure anchors, not a mutable reader-row baseline.
        if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if parent[19] is not _original_accessors:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _accessors = _original_accessors
        _reader_blueprint = parent[20]
        if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
                or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
                or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
                or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
                or _reader_blueprint[5][0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_parent = _accessors[0][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_reader = _accessors[1][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        if _held_parent is not parent or _held_reader is not binding:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
                or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")

        if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
            raise RuntimeError("source_claim_reader_definitions_changed")

        if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
            raise RuntimeError("source_claim_reader_definitions_changed")
        plain_history = next(row[1] for row in binding[2] if row[0] == "plain")
    else:
        plain_history = _plain_history  # Pure nongrant computations only.
    if not (binding[2][14][1] if binding is not None else plain_history)(history):
        return {"state": "unresolved", "reason": "history_unavailable", "claims": []}
    packet = history.get(SOURCE_CLAIM_MATERIAL_FIELD)
    if (type(packet) is not dict or packet.get("policy_version") != SOURCE_CLAIM_MATERIAL_POLICY
            or type(packet.get("occurrence")) is not list or len(packet["occurrence"]) != 3
            or any(type(part) is not str for part in packet["occurrence"][:2])
            or type(packet["occurrence"][2]) is not int or packet["occurrence"][2] <= 0
            or type(packet.get("origin_pass_id")) is not str):
        return {"state": "unresolved", "reason": "policy_or_material_unavailable", "claims": []}
    original = dict(history)
    del original[SOURCE_CLAIM_MATERIAL_FIELD]
    if binding is not None:
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")
        # Independent original G closure anchors, not a mutable reader-row baseline.
        if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if parent[19] is not _original_accessors:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _accessors = _original_accessors
        _reader_blueprint = parent[20]
        if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
                or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
                or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
                or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
                or _reader_blueprint[5][0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_parent = _accessors[0][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_reader = _accessors[1][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        if _held_parent is not parent or _held_reader is not binding:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
                or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")

        if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
            raise RuntimeError("source_claim_reader_definitions_changed")

    transition = (binding[2][7][1] if binding is not None else reduce)(snapshot, original, occurrence=tuple(packet["occurrence"]), source=source,
                        origin_pass_id=packet["origin_pass_id"], owner_pass_id=packet["origin_pass_id"])
    if binding is not None:
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")
        # Independent original G closure anchors, not a mutable reader-row baseline.
        if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if parent[19] is not _original_accessors:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _accessors = _original_accessors
        _reader_blueprint = parent[20]
        if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
                or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
                or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
                or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
                or _reader_blueprint[5][0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_parent = _accessors[0][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_reader = _accessors[1][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        if _held_parent is not parent or _held_reader is not binding:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
                or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")

        if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
            raise RuntimeError("source_claim_reader_definitions_changed")

    projected = (binding[2][8][1] if binding is not None else project)(original, transition)[SOURCE_CLAIM_MATERIAL_FIELD]
    if binding is not None:
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")
        # Independent original G closure anchors, not a mutable reader-row baseline.
        if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if parent[19] is not _original_accessors:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _accessors = _original_accessors
        _reader_blueprint = parent[20]
        if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
                or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
                or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
                or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
                or _reader_blueprint[5][0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_parent = _accessors[0][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_reader = _accessors[1][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        if _held_parent is not parent or _held_reader is not binding:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
                or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")

        if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
            raise RuntimeError("source_claim_reader_definitions_changed")

    expected_pin = (binding[2][9][1] if binding is not None else pin)(projected, ())
    if binding is not None:
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")
        # Independent original G closure anchors, not a mutable reader-row baseline.
        if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if parent[19] is not _original_accessors:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _accessors = _original_accessors
        _reader_blueprint = parent[20]
        if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
                or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
                or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
                or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
                or _reader_blueprint[5][0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_parent = _accessors[0][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_reader = _accessors[1][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        if _held_parent is not parent or _held_reader is not binding:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
                or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")

        if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
            raise RuntimeError("source_claim_reader_definitions_changed")

    supplied_pin = (binding[2][9][1] if binding is not None else pin)(packet, ())
    if expected_pin != supplied_pin:
        return {"state": "unresolved", "reason": "published_state_not_reproduced", "claims": [
            {"claim_id": claim.claim_id, "revision_id": claim.revision_id,
             "state": "unresolved", "reason": "published_state_not_reproduced"}
            for claim in transition.claims]}
    return {"state": "recorded", "reason": transition.unavailable_reason,
            "claims": [{"claim_id": claim.claim_id, "revision_id": claim.revision_id,
                        "intake_pass_id": claim.intake_pass_id,
                        "state": claim.state.state, "reason": claim.state.reason,
                        "accepted_event_ids": list(claim.state.accepted_event_ids),
                        "missing_obligations": list(claim.state.missing_obligations)}
                       for claim in transition.claims]}




def write_source_claim_decisions(out_dir, pipeline, _cell=_READER_CELL, _original_accessors=()):
    """Actual graded-export call only; no dispatch, fees or sealed mutation."""
    if type(_cell) is not list or len(_cell) != 1:
        raise ValueError("source_claim_reader_custody_unavailable")
    # Accessor defaults were installed ONCE by the actual cold source binder
    # from the G factory's original bootstrap return, before profile capture.
    # Never derive this baseline from the mutable reader cell or parent aliases.
    if type(_original_accessors) is not tuple or len(_original_accessors) != 3:
        raise RuntimeError("source_claim_reader_definitions_changed")
    _accessors = _original_accessors
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _entry_parent = _accessors[0][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(_entry_parent) is not tuple or len(_entry_parent) < 21
            or _entry_parent[19] is not _original_accessors
            or type(_entry_parent[13]) is not dict
            or any(type(key) is not str for key in dict.copy(_entry_parent[13]))
            or any(profile[2] is not _entry_parent[13] for profile in _accessors)):
        raise RuntimeError("source_claim_reader_definitions_changed")
    _entry_reader = _accessors[1][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(_entry_reader) is not tuple or len(_entry_reader) != 7
            or _entry_reader[0] is not _entry_parent):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if type(_cell) is not list or len(_cell) != 1 or _cell[0] is not _entry_reader:
        raise RuntimeError("source_claim_reader_definitions_changed")
    binding = _entry_reader
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")
    # Independent original G closure anchors, not a mutable reader-row baseline.
    if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if parent[19] is not _original_accessors:
        raise RuntimeError("source_claim_reader_definitions_changed")
    _accessors = _original_accessors
    _reader_blueprint = parent[20]
    if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
            or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
            or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
            or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if _cell is not _reader_blueprint[5]:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
            or _reader_blueprint[5][0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_parent = _accessors[0][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_reader = _accessors[1][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if _held_parent is not parent or _held_reader is not binding:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
            or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")
    expected_export = next(row[1] for row in binding[2] if row[0] == "export")
    caller = sys._getframe(1)
    if caller.f_code is not expected_export.__code__ or caller.f_globals is not expected_export.__globals__:
        raise ValueError("source_claim_reader_not_original_consumer")
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")
    # Independent original G closure anchors, not a mutable reader-row baseline.
    if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if parent[19] is not _original_accessors:
        raise RuntimeError("source_claim_reader_definitions_changed")
    _accessors = _original_accessors
    _reader_blueprint = parent[20]
    if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
            or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
            or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
            or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if _cell is not _reader_blueprint[5]:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
            or _reader_blueprint[5][0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_parent = _accessors[0][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_reader = _accessors[1][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if _held_parent is not parent or _held_reader is not binding:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
            or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")

    fields = binding[2][5][1](pipeline, binding[3])
    if (type(parent[17]) is not tuple or len(parent[17]) != 4 or type(parent[17][0]) is not type
            or type(fields) is not dict or any(type(key) is not str for key in dict.copy(fields))
            or set(fields) != {"target_path", "out_dir"}
            or type(fields["target_path"]) is not parent[17][0]
            or type(fields["out_dir"]) is not parent[17][0] or type(out_dir) is not parent[17][0]):
        raise ValueError("source_claim_reader_native_paths_unavailable")
    if fields["out_dir"] != out_dir:
        raise ValueError("source_claim_reader_run_changed")
    target = fields["target_path"]
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")
    # Independent original G closure anchors, not a mutable reader-row baseline.
    if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if parent[19] is not _original_accessors:
        raise RuntimeError("source_claim_reader_definitions_changed")
    _accessors = _original_accessors
    _reader_blueprint = parent[20]
    if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
            or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
            or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
            or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if _cell is not _reader_blueprint[5]:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
            or _reader_blueprint[5][0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_parent = _accessors[0][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_reader = _accessors[1][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if _held_parent is not parent or _held_reader is not binding:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
            or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")

    before = binding[2][3][1](pipeline)
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")
    # Independent original G closure anchors, not a mutable reader-row baseline.
    if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if parent[19] is not _original_accessors:
        raise RuntimeError("source_claim_reader_definitions_changed")
    _accessors = _original_accessors
    _reader_blueprint = parent[20]
    if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
            or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
            or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
            or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if _cell is not _reader_blueprint[5]:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
            or _reader_blueprint[5][0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_parent = _accessors[0][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_reader = _accessors[1][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if _held_parent is not parent or _held_reader is not binding:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
            or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")

    before_pin = binding[2][9][1](before, binding[4])
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")
    # Independent original G closure anchors, not a mutable reader-row baseline.
    if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if parent[19] is not _original_accessors:
        raise RuntimeError("source_claim_reader_definitions_changed")
    _accessors = _original_accessors
    _reader_blueprint = parent[20]
    if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
            or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
            or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
            or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if _cell is not _reader_blueprint[5]:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
            or _reader_blueprint[5][0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_parent = _accessors[0][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_reader = _accessors[1][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if _held_parent is not parent or _held_reader is not binding:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
            or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")

    loaded = binding[2][2][1](out_dir, fresh=True)
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")
    # Independent original G closure anchors, not a mutable reader-row baseline.
    if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if parent[19] is not _original_accessors:
        raise RuntimeError("source_claim_reader_definitions_changed")
    _accessors = _original_accessors
    _reader_blueprint = parent[20]
    if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
            or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
            or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
            or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if _cell is not _reader_blueprint[5]:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
            or _reader_blueprint[5][0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_parent = _accessors[0][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_reader = _accessors[1][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if _held_parent is not parent or _held_reader is not binding:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
            or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")

    load = binding[2][5][1](loaded, binding[6])
    rows = []
    retained = []
    if type(load["entries"]) is not list or len(load["entries"]) > 4096:
        raise ValueError("source_claim_reader_journal_bound")
    selected = {}
    for entry in list(load["entries"]):
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")
        # Independent original G closure anchors, not a mutable reader-row baseline.
        if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if parent[19] is not _original_accessors:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _accessors = _original_accessors
        _reader_blueprint = parent[20]
        if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
                or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
                or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
                or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if _cell is not _reader_blueprint[5]:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
                or _reader_blueprint[5][0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_parent = _accessors[0][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_reader = _accessors[1][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        if _held_parent is not parent or _held_reader is not binding:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
                or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")

        if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
            raise RuntimeError("source_claim_reader_definitions_changed")

        owned = binding[2][1][1](entry, out_dir=out_dir)
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")
        # Independent original G closure anchors, not a mutable reader-row baseline.
        if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if parent[19] is not _original_accessors:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _accessors = _original_accessors
        _reader_blueprint = parent[20]
        if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
                or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
                or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
                or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if _cell is not _reader_blueprint[5]:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
                or _reader_blueprint[5][0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_parent = _accessors[0][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_reader = _accessors[1][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        if _held_parent is not parent or _held_reader is not binding:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
                or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")

        if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
            raise RuntimeError("source_claim_reader_definitions_changed")

        descriptor = binding[2][13][1](owned) if owned is not None else None
        if owned is None or descriptor is None:
            continue
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")
        # Independent original G closure anchors, not a mutable reader-row baseline.
        if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if parent[19] is not _original_accessors:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _accessors = _original_accessors
        _reader_blueprint = parent[20]
        if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
                or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
                or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
                or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if _cell is not _reader_blueprint[5]:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
                or _reader_blueprint[5][0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_parent = _accessors[0][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_reader = _accessors[1][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        if _held_parent is not parent or _held_reader is not binding:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
                or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")

        if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
            raise RuntimeError("source_claim_reader_definitions_changed")

        data = binding[2][5][1](owned, binding[5])
        key = (data["file"], data["function"], data["line_start"])
        if (any(type(part) is not str for part in key[:2]) or type(key[2]) is not int
                or key[2] <= 0 or key[0].startswith("binary:")):
            continue
        selected[key] = (entry, data)
    if len(selected) > 64:
        raise ValueError("source_claim_reader_occurrence_bound")
    for key, (entry, data) in selected.items():
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")
        # Independent original G closure anchors, not a mutable reader-row baseline.
        if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if parent[19] is not _original_accessors:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _accessors = _original_accessors
        _reader_blueprint = parent[20]
        if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
                or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
                or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
                or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if _cell is not _reader_blueprint[5]:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
                or _reader_blueprint[5][0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_parent = _accessors[0][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_reader = _accessors[1][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        if _held_parent is not parent or _held_reader is not binding:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
                or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")

        if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
            raise RuntimeError("source_claim_reader_definitions_changed")

        if type(target) is not parent[17][0]:
            raise ValueError("source_claim_reader_native_paths_unavailable")
        source = binding[2][4][1](target, key[0])
        row = {"occurrence": list(key), "state": "unresolved", "reason": "current_source_unavailable", "claims": []}
        if source is not None:
            if type(binding) is not tuple or len(binding) != 7:
                raise RuntimeError("source_claim_reader_definitions_changed")
            parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
            if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                    or type(profiles) is not tuple):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                    or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                    or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                    or type(binder.__globals__) is not dict
                    or any(type(key) is not str for key in dict.copy(binder.__globals__))
                    or dict.get(binder.__globals__, "_BINDING") is not parent
                    or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles = []
            for profile in profiles:
                if type(profile) is not tuple or len(profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                role, fn, code, namespace, defaults, keywords, closure, contents = profile
                if (type(role) is not str or role in roles or type(fn) is not FunctionType
                        or fn.__code__ is not code or fn.__globals__ is not namespace
                        or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                        or fn.__closure__ is not closure or type(contents) is not tuple
                        or len(closure or ()) != len(contents)
                        or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                        or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                        or dict.get(namespace, code.co_name) is not fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
                roles.append(role)
            if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
                raise RuntimeError("source_claim_reader_definitions_changed")
            # Independent original G closure anchors, not a mutable reader-row baseline.
            if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if parent[19] is not _original_accessors:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _accessors = _original_accessors
            _reader_blueprint = parent[20]
            if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
                    or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
                    or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
                    or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if _cell is not _reader_blueprint[5]:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
                    or _reader_blueprint[5][0] is not binding):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            _held_parent = _accessors[0][0]()
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            _held_reader = _accessors[1][0]()
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            if _held_parent is not parent or _held_reader is not binding:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
                    or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if type(binding) is not tuple or len(binding) != 7:
                raise RuntimeError("source_claim_reader_definitions_changed")
            parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
            if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                    or type(profiles) is not tuple):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                    or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                    or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                    or type(binder.__globals__) is not dict
                    or any(type(key) is not str for key in dict.copy(binder.__globals__))
                    or dict.get(binder.__globals__, "_BINDING") is not parent
                    or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles = []
            for profile in profiles:
                if type(profile) is not tuple or len(profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                role, fn, code, namespace, defaults, keywords, closure, contents = profile
                if (type(role) is not str or role in roles or type(fn) is not FunctionType
                        or fn.__code__ is not code or fn.__globals__ is not namespace
                        or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                        or fn.__closure__ is not closure or type(contents) is not tuple
                        or len(closure or ()) != len(contents)
                        or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                        or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                        or dict.get(namespace, code.co_name) is not fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
                roles.append(role)
            if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
                raise RuntimeError("source_claim_reader_definitions_changed")

            if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
                raise RuntimeError("source_claim_reader_definitions_changed")

            if type(binding) is not tuple or len(binding) != 7:
                raise RuntimeError("source_claim_reader_definitions_changed")
            parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
            if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                    or type(profiles) is not tuple):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                    or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                    or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                    or type(binder.__globals__) is not dict
                    or any(type(key) is not str for key in dict.copy(binder.__globals__))
                    or dict.get(binder.__globals__, "_BINDING") is not parent
                    or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles = []
            for profile in profiles:
                if type(profile) is not tuple or len(profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                role, fn, code, namespace, defaults, keywords, closure, contents = profile
                if (type(role) is not str or role in roles or type(fn) is not FunctionType
                        or fn.__code__ is not code or fn.__globals__ is not namespace
                        or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                        or fn.__closure__ is not closure or type(contents) is not tuple
                        or len(closure or ()) != len(contents)
                        or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                        or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                        or dict.get(namespace, code.co_name) is not fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
                roles.append(role)
            if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
                raise RuntimeError("source_claim_reader_definitions_changed")
            # Independent original G closure anchors, not a mutable reader-row baseline.
            if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if parent[19] is not _original_accessors:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _accessors = _original_accessors
            _reader_blueprint = parent[20]
            if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
                    or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
                    or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
                    or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if _cell is not _reader_blueprint[5]:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
                    or _reader_blueprint[5][0] is not binding):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            _held_parent = _accessors[0][0]()
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            _held_reader = _accessors[1][0]()
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            if _held_parent is not parent or _held_reader is not binding:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
                    or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if type(binding) is not tuple or len(binding) != 7:
                raise RuntimeError("source_claim_reader_definitions_changed")
            parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
            if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                    or type(profiles) is not tuple):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                    or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                    or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                    or type(binder.__globals__) is not dict
                    or any(type(key) is not str for key in dict.copy(binder.__globals__))
                    or dict.get(binder.__globals__, "_BINDING") is not parent
                    or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles = []
            for profile in profiles:
                if type(profile) is not tuple or len(profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                role, fn, code, namespace, defaults, keywords, closure, contents = profile
                if (type(role) is not str or role in roles or type(fn) is not FunctionType
                        or fn.__code__ is not code or fn.__globals__ is not namespace
                        or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                        or fn.__closure__ is not closure or type(contents) is not tuple
                        or len(closure or ()) != len(contents)
                        or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                        or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                        or dict.get(namespace, code.co_name) is not fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
                roles.append(role)
            if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
                raise RuntimeError("source_claim_reader_definitions_changed")

            if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
                raise RuntimeError("source_claim_reader_definitions_changed")

            if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
                raise RuntimeError("source_claim_reader_definitions_changed")
            row.update(binding[2][10][1](data["review_claims"], before, source,
                       (binding[2][7][1], binding[2][8][1], binding[2][9][1]), binding=binding))
        rows.append(row)
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")
        # Independent original G closure anchors, not a mutable reader-row baseline.
        if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if parent[19] is not _original_accessors:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _accessors = _original_accessors
        _reader_blueprint = parent[20]
        if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
                or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
                or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
                or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if _cell is not _reader_blueprint[5]:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
                or _reader_blueprint[5][0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_parent = _accessors[0][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_reader = _accessors[1][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        if _held_parent is not parent or _held_reader is not binding:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
                or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")

        if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
            raise RuntimeError("source_claim_reader_definitions_changed")

        data_pin = binding[2][9][1](data, ())
        retained.append((entry, data_pin, source))
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")
        # Independent original G closure anchors, not a mutable reader-row baseline.
        if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if parent[19] is not _original_accessors:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _accessors = _original_accessors
        _reader_blueprint = parent[20]
        if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
                or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
                or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
                or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if _cell is not _reader_blueprint[5]:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
                or _reader_blueprint[5][0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_parent = _accessors[0][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        _held_reader = _accessors[1][0]()
        if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
            raise RuntimeError("source_claim_reader_definitions_changed")
        for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
            if type(_a_profile) is not tuple or len(_a_profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
            if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                    or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                    or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                    or _a_fn.__closure__ is not _a_closure
                    or (_a_closure is not None and type(_a_closure) is not tuple)
                    or type(_a_cells) is not tuple or len(_a_cells) > 16
                    or len(_a_closure or ()) != len(_a_cells)
                    or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                    or _a_globals is not parent[13] or type(_a_globals) is not dict
                    or any(type(key) is not str for key in dict.copy(_a_globals))
                    or dict.get(_a_globals, _a_alias) is not _a_fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
        if _held_parent is not parent or _held_reader is not binding:
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
                or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if type(binding) is not tuple or len(binding) != 7:
            raise RuntimeError("source_claim_reader_definitions_changed")
        parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
        if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                or type(profiles) is not tuple):
            raise RuntimeError("source_claim_reader_definitions_changed")
        if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                or type(binder.__globals__) is not dict
                or any(type(key) is not str for key in dict.copy(binder.__globals__))
                or dict.get(binder.__globals__, "_BINDING") is not parent
                or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles = []
        for profile in profiles:
            if type(profile) is not tuple or len(profile) != 8:
                raise RuntimeError("source_claim_reader_definitions_changed")
            role, fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(role) is not str or role in roles or type(fn) is not FunctionType
                    or fn.__code__ is not code or fn.__globals__ is not namespace
                    or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                    or fn.__closure__ is not closure or type(contents) is not tuple
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                    or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                    or dict.get(namespace, code.co_name) is not fn):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles.append(role)
        if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
            raise RuntimeError("source_claim_reader_definitions_changed")

        if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
            raise RuntimeError("source_claim_reader_definitions_changed")

        if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")
    # Independent original G closure anchors, not a mutable reader-row baseline.
    if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if parent[19] is not _original_accessors:
        raise RuntimeError("source_claim_reader_definitions_changed")
    _accessors = _original_accessors
    _reader_blueprint = parent[20]
    if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
            or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
            or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
            or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if _cell is not _reader_blueprint[5]:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
            or _reader_blueprint[5][0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_parent = _accessors[0][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_reader = _accessors[1][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if _held_parent is not parent or _held_reader is not binding:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
            or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")

    after = binding[2][3][1](pipeline)
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")
    # Independent original G closure anchors, not a mutable reader-row baseline.
    if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if parent[19] is not _original_accessors:
        raise RuntimeError("source_claim_reader_definitions_changed")
    _accessors = _original_accessors
    _reader_blueprint = parent[20]
    if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
            or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
            or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
            or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if _cell is not _reader_blueprint[5]:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
            or _reader_blueprint[5][0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_parent = _accessors[0][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_reader = _accessors[1][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if _held_parent is not parent or _held_reader is not binding:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
            or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")

    after_pin = binding[2][9][1](after, binding[4])
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")
    # Independent original G closure anchors, not a mutable reader-row baseline.
    if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if parent[19] is not _original_accessors:
        raise RuntimeError("source_claim_reader_definitions_changed")
    _accessors = _original_accessors
    _reader_blueprint = parent[20]
    if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
            or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
            or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
            or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if _cell is not _reader_blueprint[5]:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
            or _reader_blueprint[5][0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_parent = _accessors[0][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_reader = _accessors[1][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if _held_parent is not parent or _held_reader is not binding:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
            or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if load["complete"] is not True or after_pin != before_pin:
        rows = [{**row, "state": "unresolved", "reason": "journal_or_preparation_changed_during_export",
                 "claims": [{"claim_id": claim["claim_id"], "revision_id": claim["revision_id"],
                             "state": "unresolved", "reason": "journal_or_preparation_changed_during_export"}
                            for claim in row["claims"]]} for row in rows]
    else:
        for index, (entry, data_pin, source) in enumerate(retained):
            if type(binding) is not tuple or len(binding) != 7:
                raise RuntimeError("source_claim_reader_definitions_changed")
            parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
            if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                    or type(profiles) is not tuple):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                    or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                    or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                    or type(binder.__globals__) is not dict
                    or any(type(key) is not str for key in dict.copy(binder.__globals__))
                    or dict.get(binder.__globals__, "_BINDING") is not parent
                    or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles = []
            for profile in profiles:
                if type(profile) is not tuple or len(profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                role, fn, code, namespace, defaults, keywords, closure, contents = profile
                if (type(role) is not str or role in roles or type(fn) is not FunctionType
                        or fn.__code__ is not code or fn.__globals__ is not namespace
                        or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                        or fn.__closure__ is not closure or type(contents) is not tuple
                        or len(closure or ()) != len(contents)
                        or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                        or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                        or dict.get(namespace, code.co_name) is not fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
                roles.append(role)
            if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
                raise RuntimeError("source_claim_reader_definitions_changed")
            # Independent original G closure anchors, not a mutable reader-row baseline.
            if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if parent[19] is not _original_accessors:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _accessors = _original_accessors
            _reader_blueprint = parent[20]
            if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
                    or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
                    or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
                    or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if _cell is not _reader_blueprint[5]:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
                    or _reader_blueprint[5][0] is not binding):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            _held_parent = _accessors[0][0]()
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            _held_reader = _accessors[1][0]()
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            if _held_parent is not parent or _held_reader is not binding:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
                    or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if type(binding) is not tuple or len(binding) != 7:
                raise RuntimeError("source_claim_reader_definitions_changed")
            parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
            if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                    or type(profiles) is not tuple):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                    or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                    or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                    or type(binder.__globals__) is not dict
                    or any(type(key) is not str for key in dict.copy(binder.__globals__))
                    or dict.get(binder.__globals__, "_BINDING") is not parent
                    or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles = []
            for profile in profiles:
                if type(profile) is not tuple or len(profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                role, fn, code, namespace, defaults, keywords, closure, contents = profile
                if (type(role) is not str or role in roles or type(fn) is not FunctionType
                        or fn.__code__ is not code or fn.__globals__ is not namespace
                        or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                        or fn.__closure__ is not closure or type(contents) is not tuple
                        or len(closure or ()) != len(contents)
                        or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                        or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                        or dict.get(namespace, code.co_name) is not fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
                roles.append(role)
            if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
                raise RuntimeError("source_claim_reader_definitions_changed")

            if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
                raise RuntimeError("source_claim_reader_definitions_changed")

            owned = binding[2][1][1](entry, out_dir=out_dir)
            if type(binding) is not tuple or len(binding) != 7:
                raise RuntimeError("source_claim_reader_definitions_changed")
            parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
            if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                    or type(profiles) is not tuple):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                    or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                    or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                    or type(binder.__globals__) is not dict
                    or any(type(key) is not str for key in dict.copy(binder.__globals__))
                    or dict.get(binder.__globals__, "_BINDING") is not parent
                    or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles = []
            for profile in profiles:
                if type(profile) is not tuple or len(profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                role, fn, code, namespace, defaults, keywords, closure, contents = profile
                if (type(role) is not str or role in roles or type(fn) is not FunctionType
                        or fn.__code__ is not code or fn.__globals__ is not namespace
                        or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                        or fn.__closure__ is not closure or type(contents) is not tuple
                        or len(closure or ()) != len(contents)
                        or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                        or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                        or dict.get(namespace, code.co_name) is not fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
                roles.append(role)
            if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
                raise RuntimeError("source_claim_reader_definitions_changed")
            # Independent original G closure anchors, not a mutable reader-row baseline.
            if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if parent[19] is not _original_accessors:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _accessors = _original_accessors
            _reader_blueprint = parent[20]
            if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
                    or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
                    or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
                    or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if _cell is not _reader_blueprint[5]:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
                    or _reader_blueprint[5][0] is not binding):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            _held_parent = _accessors[0][0]()
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            _held_reader = _accessors[1][0]()
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            if _held_parent is not parent or _held_reader is not binding:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
                    or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if type(binding) is not tuple or len(binding) != 7:
                raise RuntimeError("source_claim_reader_definitions_changed")
            parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
            if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                    or type(profiles) is not tuple):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                    or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                    or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                    or type(binder.__globals__) is not dict
                    or any(type(key) is not str for key in dict.copy(binder.__globals__))
                    or dict.get(binder.__globals__, "_BINDING") is not parent
                    or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles = []
            for profile in profiles:
                if type(profile) is not tuple or len(profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                role, fn, code, namespace, defaults, keywords, closure, contents = profile
                if (type(role) is not str or role in roles or type(fn) is not FunctionType
                        or fn.__code__ is not code or fn.__globals__ is not namespace
                        or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                        or fn.__closure__ is not closure or type(contents) is not tuple
                        or len(closure or ()) != len(contents)
                        or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                        or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                        or dict.get(namespace, code.co_name) is not fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
                roles.append(role)
            if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
                raise RuntimeError("source_claim_reader_definitions_changed")

            if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
                raise RuntimeError("source_claim_reader_definitions_changed")

            if type(target) is not parent[17][0]:
                raise ValueError("source_claim_reader_native_paths_unavailable")
            fresh = binding[2][4][1](target, rows[index]["occurrence"][0])
            if type(binding) is not tuple or len(binding) != 7:
                raise RuntimeError("source_claim_reader_definitions_changed")
            parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
            if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                    or type(profiles) is not tuple):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                    or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                    or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                    or type(binder.__globals__) is not dict
                    or any(type(key) is not str for key in dict.copy(binder.__globals__))
                    or dict.get(binder.__globals__, "_BINDING") is not parent
                    or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles = []
            for profile in profiles:
                if type(profile) is not tuple or len(profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                role, fn, code, namespace, defaults, keywords, closure, contents = profile
                if (type(role) is not str or role in roles or type(fn) is not FunctionType
                        or fn.__code__ is not code or fn.__globals__ is not namespace
                        or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                        or fn.__closure__ is not closure or type(contents) is not tuple
                        or len(closure or ()) != len(contents)
                        or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                        or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                        or dict.get(namespace, code.co_name) is not fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
                roles.append(role)
            if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
                raise RuntimeError("source_claim_reader_definitions_changed")
            # Independent original G closure anchors, not a mutable reader-row baseline.
            if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if parent[19] is not _original_accessors:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _accessors = _original_accessors
            _reader_blueprint = parent[20]
            if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
                    or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
                    or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
                    or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if _cell is not _reader_blueprint[5]:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
                    or _reader_blueprint[5][0] is not binding):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            _held_parent = _accessors[0][0]()
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            _held_reader = _accessors[1][0]()
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            if _held_parent is not parent or _held_reader is not binding:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
                    or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if type(binding) is not tuple or len(binding) != 7:
                raise RuntimeError("source_claim_reader_definitions_changed")
            parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
            if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                    or type(profiles) is not tuple):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                    or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                    or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                    or type(binder.__globals__) is not dict
                    or any(type(key) is not str for key in dict.copy(binder.__globals__))
                    or dict.get(binder.__globals__, "_BINDING") is not parent
                    or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles = []
            for profile in profiles:
                if type(profile) is not tuple or len(profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                role, fn, code, namespace, defaults, keywords, closure, contents = profile
                if (type(role) is not str or role in roles or type(fn) is not FunctionType
                        or fn.__code__ is not code or fn.__globals__ is not namespace
                        or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                        or fn.__closure__ is not closure or type(contents) is not tuple
                        or len(closure or ()) != len(contents)
                        or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                        or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                        or dict.get(namespace, code.co_name) is not fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
                roles.append(role)
            if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
                raise RuntimeError("source_claim_reader_definitions_changed")

            if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
                raise RuntimeError("source_claim_reader_definitions_changed")

            descriptor = binding[2][13][1](owned) if owned is not None else None
            if type(binding) is not tuple or len(binding) != 7:
                raise RuntimeError("source_claim_reader_definitions_changed")
            parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
            if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                    or type(profiles) is not tuple):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                    or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                    or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                    or type(binder.__globals__) is not dict
                    or any(type(key) is not str for key in dict.copy(binder.__globals__))
                    or dict.get(binder.__globals__, "_BINDING") is not parent
                    or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles = []
            for profile in profiles:
                if type(profile) is not tuple or len(profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                role, fn, code, namespace, defaults, keywords, closure, contents = profile
                if (type(role) is not str or role in roles or type(fn) is not FunctionType
                        or fn.__code__ is not code or fn.__globals__ is not namespace
                        or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                        or fn.__closure__ is not closure or type(contents) is not tuple
                        or len(closure or ()) != len(contents)
                        or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                        or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                        or dict.get(namespace, code.co_name) is not fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
                roles.append(role)
            if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
                raise RuntimeError("source_claim_reader_definitions_changed")
            # Independent original G closure anchors, not a mutable reader-row baseline.
            if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if parent[19] is not _original_accessors:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _accessors = _original_accessors
            _reader_blueprint = parent[20]
            if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
                    or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
                    or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
                    or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if _cell is not _reader_blueprint[5]:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
                    or _reader_blueprint[5][0] is not binding):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            _held_parent = _accessors[0][0]()
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            _held_reader = _accessors[1][0]()
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            if _held_parent is not parent or _held_reader is not binding:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
                    or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if type(binding) is not tuple or len(binding) != 7:
                raise RuntimeError("source_claim_reader_definitions_changed")
            parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
            if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                    or type(profiles) is not tuple):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                    or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                    or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                    or type(binder.__globals__) is not dict
                    or any(type(key) is not str for key in dict.copy(binder.__globals__))
                    or dict.get(binder.__globals__, "_BINDING") is not parent
                    or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles = []
            for profile in profiles:
                if type(profile) is not tuple or len(profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                role, fn, code, namespace, defaults, keywords, closure, contents = profile
                if (type(role) is not str or role in roles or type(fn) is not FunctionType
                        or fn.__code__ is not code or fn.__globals__ is not namespace
                        or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                        or fn.__closure__ is not closure or type(contents) is not tuple
                        or len(closure or ()) != len(contents)
                        or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                        or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                        or dict.get(namespace, code.co_name) is not fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
                roles.append(role)
            if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
                raise RuntimeError("source_claim_reader_definitions_changed")

            if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
                raise RuntimeError("source_claim_reader_definitions_changed")

            final_data = binding[2][5][1](owned, binding[5]) if owned is not None else None
            if type(binding) is not tuple or len(binding) != 7:
                raise RuntimeError("source_claim_reader_definitions_changed")
            parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
            if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                    or type(profiles) is not tuple):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                    or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                    or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                    or type(binder.__globals__) is not dict
                    or any(type(key) is not str for key in dict.copy(binder.__globals__))
                    or dict.get(binder.__globals__, "_BINDING") is not parent
                    or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles = []
            for profile in profiles:
                if type(profile) is not tuple or len(profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                role, fn, code, namespace, defaults, keywords, closure, contents = profile
                if (type(role) is not str or role in roles or type(fn) is not FunctionType
                        or fn.__code__ is not code or fn.__globals__ is not namespace
                        or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                        or fn.__closure__ is not closure or type(contents) is not tuple
                        or len(closure or ()) != len(contents)
                        or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                        or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                        or dict.get(namespace, code.co_name) is not fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
                roles.append(role)
            if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
                raise RuntimeError("source_claim_reader_definitions_changed")
            # Independent original G closure anchors, not a mutable reader-row baseline.
            if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if parent[19] is not _original_accessors:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _accessors = _original_accessors
            _reader_blueprint = parent[20]
            if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
                    or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
                    or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
                    or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if _cell is not _reader_blueprint[5]:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
                    or _reader_blueprint[5][0] is not binding):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            _held_parent = _accessors[0][0]()
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            _held_reader = _accessors[1][0]()
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            if _held_parent is not parent or _held_reader is not binding:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
                    or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if type(binding) is not tuple or len(binding) != 7:
                raise RuntimeError("source_claim_reader_definitions_changed")
            parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
            if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                    or type(profiles) is not tuple):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                    or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                    or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                    or type(binder.__globals__) is not dict
                    or any(type(key) is not str for key in dict.copy(binder.__globals__))
                    or dict.get(binder.__globals__, "_BINDING") is not parent
                    or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles = []
            for profile in profiles:
                if type(profile) is not tuple or len(profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                role, fn, code, namespace, defaults, keywords, closure, contents = profile
                if (type(role) is not str or role in roles or type(fn) is not FunctionType
                        or fn.__code__ is not code or fn.__globals__ is not namespace
                        or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                        or fn.__closure__ is not closure or type(contents) is not tuple
                        or len(closure or ()) != len(contents)
                        or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                        or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                        or dict.get(namespace, code.co_name) is not fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
                roles.append(role)
            if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
                raise RuntimeError("source_claim_reader_definitions_changed")

            if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
                raise RuntimeError("source_claim_reader_definitions_changed")

            final_data_pin = binding[2][9][1](final_data, ())
            if type(binding) is not tuple or len(binding) != 7:
                raise RuntimeError("source_claim_reader_definitions_changed")
            parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
            if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                    or type(profiles) is not tuple):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                    or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                    or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                    or type(binder.__globals__) is not dict
                    or any(type(key) is not str for key in dict.copy(binder.__globals__))
                    or dict.get(binder.__globals__, "_BINDING") is not parent
                    or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles = []
            for profile in profiles:
                if type(profile) is not tuple or len(profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                role, fn, code, namespace, defaults, keywords, closure, contents = profile
                if (type(role) is not str or role in roles or type(fn) is not FunctionType
                        or fn.__code__ is not code or fn.__globals__ is not namespace
                        or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                        or fn.__closure__ is not closure or type(contents) is not tuple
                        or len(closure or ()) != len(contents)
                        or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                        or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                        or dict.get(namespace, code.co_name) is not fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
                roles.append(role)
            if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
                raise RuntimeError("source_claim_reader_definitions_changed")
            # Independent original G closure anchors, not a mutable reader-row baseline.
            if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if parent[19] is not _original_accessors:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _accessors = _original_accessors
            _reader_blueprint = parent[20]
            if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
                    or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
                    or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
                    or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if _cell is not _reader_blueprint[5]:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
                    or _reader_blueprint[5][0] is not binding):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            _held_parent = _accessors[0][0]()
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            _held_reader = _accessors[1][0]()
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            if _held_parent is not parent or _held_reader is not binding:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
                    or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if type(binding) is not tuple or len(binding) != 7:
                raise RuntimeError("source_claim_reader_definitions_changed")
            parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
            if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                    or type(profiles) is not tuple):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                    or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                    or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                    or type(binder.__globals__) is not dict
                    or any(type(key) is not str for key in dict.copy(binder.__globals__))
                    or dict.get(binder.__globals__, "_BINDING") is not parent
                    or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles = []
            for profile in profiles:
                if type(profile) is not tuple or len(profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                role, fn, code, namespace, defaults, keywords, closure, contents = profile
                if (type(role) is not str or role in roles or type(fn) is not FunctionType
                        or fn.__code__ is not code or fn.__globals__ is not namespace
                        or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                        or fn.__closure__ is not closure or type(contents) is not tuple
                        or len(closure or ()) != len(contents)
                        or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                        or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                        or dict.get(namespace, code.co_name) is not fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
                roles.append(role)
            if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
                raise RuntimeError("source_claim_reader_definitions_changed")

            if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
                raise RuntimeError("source_claim_reader_definitions_changed")

            final_source_pin = binding[2][9][1](fresh, binding[4])
            if type(binding) is not tuple or len(binding) != 7:
                raise RuntimeError("source_claim_reader_definitions_changed")
            parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
            if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                    or type(profiles) is not tuple):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                    or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                    or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                    or type(binder.__globals__) is not dict
                    or any(type(key) is not str for key in dict.copy(binder.__globals__))
                    or dict.get(binder.__globals__, "_BINDING") is not parent
                    or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles = []
            for profile in profiles:
                if type(profile) is not tuple or len(profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                role, fn, code, namespace, defaults, keywords, closure, contents = profile
                if (type(role) is not str or role in roles or type(fn) is not FunctionType
                        or fn.__code__ is not code or fn.__globals__ is not namespace
                        or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                        or fn.__closure__ is not closure or type(contents) is not tuple
                        or len(closure or ()) != len(contents)
                        or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                        or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                        or dict.get(namespace, code.co_name) is not fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
                roles.append(role)
            if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
                raise RuntimeError("source_claim_reader_definitions_changed")
            # Independent original G closure anchors, not a mutable reader-row baseline.
            if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if parent[19] is not _original_accessors:
                raise RuntimeError("source_claim_reader_definitions_changed")
            _accessors = _original_accessors
            _reader_blueprint = parent[20]
            if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
                    or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
                    or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
                    or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if _cell is not _reader_blueprint[5]:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
                    or _reader_blueprint[5][0] is not binding):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            _held_parent = _accessors[0][0]()
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            _held_reader = _accessors[1][0]()
            if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
                raise RuntimeError("source_claim_reader_definitions_changed")
            for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
                if type(_a_profile) is not tuple or len(_a_profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
                if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                        or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                        or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                        or _a_fn.__closure__ is not _a_closure
                        or (_a_closure is not None and type(_a_closure) is not tuple)
                        or type(_a_cells) is not tuple or len(_a_cells) > 16
                        or len(_a_closure or ()) != len(_a_cells)
                        or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                        or _a_globals is not parent[13] or type(_a_globals) is not dict
                        or any(type(key) is not str for key in dict.copy(_a_globals))
                        or dict.get(_a_globals, _a_alias) is not _a_fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
            if _held_parent is not parent or _held_reader is not binding:
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
                    or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if type(binding) is not tuple or len(binding) != 7:
                raise RuntimeError("source_claim_reader_definitions_changed")
            parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
            if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
                    or type(profiles) is not tuple):
                raise RuntimeError("source_claim_reader_definitions_changed")
            if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
                    or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
                    or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
                    or type(binder.__globals__) is not dict
                    or any(type(key) is not str for key in dict.copy(binder.__globals__))
                    or dict.get(binder.__globals__, "_BINDING") is not parent
                    or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
                raise RuntimeError("source_claim_reader_definitions_changed")
            roles = []
            for profile in profiles:
                if type(profile) is not tuple or len(profile) != 8:
                    raise RuntimeError("source_claim_reader_definitions_changed")
                role, fn, code, namespace, defaults, keywords, closure, contents = profile
                if (type(role) is not str or role in roles or type(fn) is not FunctionType
                        or fn.__code__ is not code or fn.__globals__ is not namespace
                        or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                        or fn.__closure__ is not closure or type(contents) is not tuple
                        or len(closure or ()) != len(contents)
                        or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                        or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                        or dict.get(namespace, code.co_name) is not fn):
                    raise RuntimeError("source_claim_reader_definitions_changed")
                roles.append(role)
            if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
                raise RuntimeError("source_claim_reader_definitions_changed")

            if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
                raise RuntimeError("source_claim_reader_definitions_changed")

            initial_source_pin = binding[2][9][1](source, binding[4])
            if (owned is None or descriptor is None or final_data_pin != data_pin
                    or final_source_pin != initial_source_pin):
                rows[index:index + 1] = [{**row, "state": "unresolved", "reason": "publication_or_source_changed_during_export",
                    "claims": [{"claim_id": claim["claim_id"], "revision_id": claim["revision_id"],
                                "state": "unresolved", "reason": "publication_or_source_changed_during_export"}
                               for claim in row["claims"]]} for row in rows[index:index + 1]]
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")
    # Independent original G closure anchors, not a mutable reader-row baseline.
    if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if parent[19] is not _original_accessors:
        raise RuntimeError("source_claim_reader_definitions_changed")
    _accessors = _original_accessors
    _reader_blueprint = parent[20]
    if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
            or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
            or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
            or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if _cell is not _reader_blueprint[5]:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
            or _reader_blueprint[5][0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_parent = _accessors[0][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_reader = _accessors[1][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if _held_parent is not parent or _held_reader is not binding:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
            or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")
    payload = {"version": 1, "policy_version": READER_POLICY,
               "material_policy_version": SOURCE_CLAIM_MATERIAL_POLICY,
               "role": "per-claim-original-publication-decisions", "status_authority": False,
               "observed_at_export": True, "rows": rows,
               "limitation": "Per-claim source model facts only; no live G, whole-function safety or status mutation."}
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")
    # Independent original G closure anchors, not a mutable reader-row baseline.
    if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if parent[19] is not _original_accessors:
        raise RuntimeError("source_claim_reader_definitions_changed")
    _accessors = _original_accessors
    _reader_blueprint = parent[20]
    if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
            or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
            or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
            or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if _cell is not _reader_blueprint[5]:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
            or _reader_blueprint[5][0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_parent = _accessors[0][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_reader = _accessors[1][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if _held_parent is not parent or _held_reader is not binding:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
            or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")

    payload_pin = binding[2][9][1](payload, ())  # Aggregate bound and retained expected material.
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")
    # Independent original G closure anchors, not a mutable reader-row baseline.
    if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if parent[19] is not _original_accessors:
        raise RuntimeError("source_claim_reader_definitions_changed")
    _accessors = _original_accessors
    _reader_blueprint = parent[20]
    if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
            or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
            or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
            or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if _cell is not _reader_blueprint[5]:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
            or _reader_blueprint[5][0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_parent = _accessors[0][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_reader = _accessors[1][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if _held_parent is not parent or _held_reader is not binding:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
            or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")

    value = payload
    layouts = ()
    _primitives = next(row[4][0] for row in binding[2] if row[0] == "pin")
    (CType, CTuple, CList, CDict, CSet, CFrozenSet, CStr, CInt, CBool, CFloat,
     CNoneType, CLen, CAny, CEnumerate, CZip, CSorted, CReversed, CNext, CId,
     CError, CGetSet, CMember, CPack, CHex) = _primitives

    if CType(layouts) is not CTuple or CLen(layouts) > 16:
        raise CError("source_claim_pin_layouts")
    for layout in layouts:
        if CType(layout) is not CTuple or CLen(layout) != 6:
            raise CError("source_claim_pin_layout")
        cls, names, mro, dictionary, slots, observed = layout
        if (CType(cls) is not CType or CType(names) is not CTuple or CLen(names) > 256
                or CAny(CType(name) is not CStr or not name or CLen(name) > 256 for name in names)
                or CLen(CSet(names)) != CLen(names) or CType(mro) is not CTuple or CLen(mro) > 64
                or CAny(CType(base) is not CType for base in mro)
                or CType.__getattribute__(cls, "__mro__") is not mro
                or CType(observed) is not CTuple):
            raise CError("source_claim_pin_layout")
        if dictionary is None:
            if CType(slots) is not CTuple or CLen(slots) != CLen(names):
                raise CError("source_claim_pin_slots")
            for name, slot in CZip(names, slots):
                if (CType(slot) is not CMember or slot.__objclass__ is not cls
                        or slot.__name__ != name
                        or CType.__getattribute__(cls, "__dict__").get(name) is not slot):
                    raise CError("source_claim_pin_slot")
        elif (CType(dictionary) is not CGetSet
                or dictionary.__name__ != "__dict__"
                or not CAny(base is dictionary.__objclass__ for base in mro)
                or (CType.__getattribute__(dictionary.__objclass__, "__dict__").get("__dict__") is not dictionary
                    and not (dictionary.__objclass__ is CType.__getattribute__(CType, "__mro__")[-1]
                        and CAny(CType.__getattribute__(base, "__dict__").get("__dict__") is dictionary for base in mro)))
                or slots is not None):
            raise CError("source_claim_pin_dictionary")
    if CAny(left[0] is right[0] for index, left in CEnumerate(layouts)
           for right in layouts[index + 1:]):
        raise CError("source_claim_pin_duplicate_layout")
    pending = [(False, (), value, 0)]
    active = CSet()
    tokens = []
    text_bytes = 0
    nodes = 0
    while pending:
        exiting, path, current, depth = pending.pop()
        if exiting:
            active.remove(CId(current))
            continue
        nodes += 1
        if nodes > 16384 or depth > 32:
            raise CError("source_claim_pin_bound")
        kind = CType(current)
        if kind is CStr:
            if CLen(current) > 65536:
                raise CError("source_claim_pin_text_bound")
            text_bytes += CLen(CStr.encode(current, "utf-8"))
            if text_bytes > 8 * 1024 * 1024:
                raise CError("source_claim_pin_text_bound")
            tokens.append((path, "str", current))
            continue
        if kind is CInt:
            if CInt.bit_length(current) > 4096:
                raise CError("source_claim_pin_integer_bound")
            tokens.append((path, "int", current))
            continue
        if kind is CBool:
            tokens.append((path, "bool", current))
            continue
        if kind is CNoneType:
            tokens.append((path, "none", None))
            continue
        if kind is CFloat:
            tokens.append((path, "float64", CHex(CPack("!d", current))))
            continue
        if CId(current) in active:
            raise CError("source_claim_pin_cycle")
        active.add(CId(current))
        pending.append((True, path, current, depth))
        if kind is CDict:
            if CLen(current) > 1024:
                raise CError("source_claim_pin_container_bound")
            pairs = CTuple(CDict.items(current))
            if CAny(CType(key) is not CStr for key, _ in pairs):
                raise CError("source_claim_pin_foreign_key")
            for key, _ in pairs:
                if CLen(key) > 65536:
                    raise CError("source_claim_pin_text_bound")
                text_bytes += CLen(CStr.encode(key, "utf-8"))
                if text_bytes > 8 * 1024 * 1024:
                    raise CError("source_claim_pin_text_bound")
            closed = CDict(pairs)
            rows = CTuple((key, closed[key]) for key in CSorted(closed))
            tokens.append((path, "dict", CTuple(key for key, _ in rows)))
        elif kind is CList or kind is CTuple:
            if CLen(current) > 1024:
                raise CError("source_claim_pin_container_bound")
            rows = CTuple(CEnumerate(current))
            tokens.append((path, "list" if kind is CList else "tuple", CLen(rows)))
        elif kind is CFrozenSet:
            if CLen(current) > 1024 or CAny(CType(item) is not CStr for item in current):
                raise CError("source_claim_pin_set")
            rows = CTuple(CEnumerate(CSorted(current)))
            tokens.append((path, "frozenset-str", CLen(rows)))
        else:
            selected = CNext(((index, layout) for index, layout in CEnumerate(layouts)
                             if kind is layout[0]), None)
            if selected is None:
                raise CError("source_claim_pin_foreign_type")
            index, (cls, names, _mro, dictionary, slots, _observed) = selected
            if dictionary is None:
                rows = CTuple((name, CMember.__get__(slot, current, cls))
                             for name, slot in CZip(names, slots))
            else:
                raw = CGetSet.__get__(dictionary, current, cls)
                if CType(raw) is not CDict or CLen(raw) != CLen(names):
                    raise CError("source_claim_pin_data_dictionary")
                pairs = CTuple(CDict.items(raw))
                if CAny(CType(key) is not CStr for key, _ in pairs):
                    raise CError("source_claim_pin_foreign_key")
                if CSet(key for key, _ in pairs) != CSet(names):
                    raise CError("source_claim_pin_data_fields")
                closed = CDict(pairs)
                rows = CTuple((name, closed[name]) for name in names)
            tokens.append((path, "dto", (index, names)))
        for name, child in CReversed(rows):
            pending.append((False, (*path, name), child, depth + 1))
    final_payload_pin = CTuple(tokens)

    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")
    # Independent original G closure anchors, not a mutable reader-row baseline.
    if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if parent[19] is not _original_accessors:
        raise RuntimeError("source_claim_reader_definitions_changed")
    _accessors = _original_accessors
    _reader_blueprint = parent[20]
    if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
            or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
            or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
            or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if _cell is not _reader_blueprint[5]:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
            or _reader_blueprint[5][0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_parent = _accessors[0][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_reader = _accessors[1][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if _held_parent is not parent or _held_reader is not binding:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
            or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if final_payload_pin != payload_pin:
        raise ValueError("source_claim_reader_payload_changed_before_save")
    binding[2][6][1](Path(out_dir) / FILENAME, payload)
    return payload


def load_source_claim_decisions(out_dir, _cell=_READER_CELL, _original_accessors=()):
    """Report DATA only: never reconstruct currentness or G from this artifact."""
    if type(_cell) is not list or len(_cell) != 1:
        return {"policy_version": READER_POLICY, "state": "unavailable", "rows": [], "status_authority": False}
    # Accessor defaults were installed ONCE by the actual cold source binder
    # from the G factory's original bootstrap return, before profile capture.
    # Never derive this baseline from the mutable reader cell or parent aliases.
    if type(_original_accessors) is not tuple or len(_original_accessors) != 3:
        raise RuntimeError("source_claim_reader_definitions_changed")
    _accessors = _original_accessors
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _entry_parent = _accessors[0][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(_entry_parent) is not tuple or len(_entry_parent) < 21
            or _entry_parent[19] is not _original_accessors
            or type(_entry_parent[13]) is not dict
            or any(type(key) is not str for key in dict.copy(_entry_parent[13]))
            or any(profile[2] is not _entry_parent[13] for profile in _accessors)):
        raise RuntimeError("source_claim_reader_definitions_changed")
    _entry_reader = _accessors[1][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(_entry_reader) is not tuple or len(_entry_reader) != 7
            or _entry_reader[0] is not _entry_parent):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if type(_cell) is not list or len(_cell) != 1 or _cell[0] is not _entry_reader:
        raise RuntimeError("source_claim_reader_definitions_changed")
    binding = _entry_reader
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")
    # Independent original G closure anchors, not a mutable reader-row baseline.
    if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if parent[19] is not _original_accessors:
        raise RuntimeError("source_claim_reader_definitions_changed")
    _accessors = _original_accessors
    _reader_blueprint = parent[20]
    if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
            or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
            or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
            or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if _cell is not _reader_blueprint[5]:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
            or _reader_blueprint[5][0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_parent = _accessors[0][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_reader = _accessors[1][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if _held_parent is not parent or _held_reader is not binding:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
            or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")
    report = next(row[1] for row in binding[2] if row[0] == "report")
    caller = sys._getframe(1)
    if caller.f_code is not report.__code__ or caller.f_globals is not report.__globals__:
        return {"policy_version": READER_POLICY, "state": "unavailable", "rows": [], "status_authority": False}
    load_json = next(row[1] for row in binding[2] if row[0] == "load_json")
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")
    # Independent original G closure anchors, not a mutable reader-row baseline.
    if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if parent[19] is not _original_accessors:
        raise RuntimeError("source_claim_reader_definitions_changed")
    _accessors = _original_accessors
    _reader_blueprint = parent[20]
    if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
            or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
            or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
            or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if _cell is not _reader_blueprint[5]:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
            or _reader_blueprint[5][0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_parent = _accessors[0][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_reader = _accessors[1][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if _held_parent is not parent or _held_reader is not binding:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
            or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")
    payload = load_json(Path(out_dir) / FILENAME, max_bytes=8 * 1024 * 1024)
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")
    # Independent original G closure anchors, not a mutable reader-row baseline.
    if len(parent) < 21 or type(parent[19]) is not tuple or len(parent[19]) != 3:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if parent[19] is not _original_accessors:
        raise RuntimeError("source_claim_reader_definitions_changed")
    _accessors = _original_accessors
    _reader_blueprint = parent[20]
    if (type(_reader_blueprint) is not tuple or len(_reader_blueprint) != 6
            or binding[2] is not _reader_blueprint[0] or binding[3] is not _reader_blueprint[1]
            or binding[4] is not _reader_blueprint[2] or binding[5] is not _reader_blueprint[3]
            or binding[6] is not _reader_blueprint[4] or _READER_CELL is not _reader_blueprint[5]):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if _cell is not _reader_blueprint[5]:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(_reader_blueprint[5]) is not list or len(_reader_blueprint[5]) != 1
            or _reader_blueprint[5][0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_parent = _accessors[0][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    _held_reader = _accessors[1][0]()
    if (_accessors is not _original_accessors or type(_accessors) is not tuple or len(_accessors) != 3):
        raise RuntimeError("source_claim_reader_definitions_changed")
    for _a_expected, _a_profile in zip(("original_source_claim_parent", "original_source_claim_reader", "_SOURCE_CLAIM_READER_ENROLL"), _accessors):
        if type(_a_profile) is not tuple or len(_a_profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        _a_fn, _a_code, _a_globals, _a_defaults, _a_keywords, _a_closure, _a_cells, _a_alias = _a_profile
        if (type(_a_fn) is not FunctionType or type(_a_alias) is not str or _a_alias != _a_expected
                or _a_fn.__code__ is not _a_code or _a_fn.__globals__ is not _a_globals
                or _a_fn.__defaults__ is not _a_defaults or _a_fn.__kwdefaults__ is not _a_keywords
                or _a_fn.__closure__ is not _a_closure
                or (_a_closure is not None and type(_a_closure) is not tuple)
                or type(_a_cells) is not tuple or len(_a_cells) > 16
                or len(_a_closure or ()) != len(_a_cells)
                or any(cell is not original_cell for cell, original_cell in zip(_a_closure or (), _a_cells))
                or _a_globals is not parent[13] or type(_a_globals) is not dict
                or any(type(key) is not str for key in dict.copy(_a_globals))
                or dict.get(_a_globals, _a_alias) is not _a_fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
    if _held_parent is not parent or _held_reader is not binding:
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (_READER_CELL is not _reader_blueprint[5] or type(_READER_CELL) is not list
            or len(_READER_CELL) != 1 or _READER_CELL[0] is not binding):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if type(binding) is not tuple or len(binding) != 7:
        raise RuntimeError("source_claim_reader_definitions_changed")
    parent, binder, profiles, _pipeline, _dtos, _entry, _load = binding
    if (type(parent) is not tuple or len(parent) < 18 or type(binder) is not FunctionType
            or type(profiles) is not tuple):
        raise RuntimeError("source_claim_reader_definitions_changed")
    if (type(parent[13]) is not dict or any(type(key) is not str for key in dict.copy(parent[13]))
            or dict.get(parent[13], "_SOURCE_CLAIM_CUSTODY") is not parent
            or dict.get(parent[13], "_PROCESSOR_CODE") is not parent[0]
            or type(binder.__globals__) is not dict
            or any(type(key) is not str for key in dict.copy(binder.__globals__))
            or dict.get(binder.__globals__, "_BINDING") is not parent
            or dict.get(binder.__globals__, "bind_original_source_claim_producer") is not binder):
        raise RuntimeError("source_claim_reader_definitions_changed")
    roles = []
    for profile in profiles:
        if type(profile) is not tuple or len(profile) != 8:
            raise RuntimeError("source_claim_reader_definitions_changed")
        role, fn, code, namespace, defaults, keywords, closure, contents = profile
        if (type(role) is not str or role in roles or type(fn) is not FunctionType
                or fn.__code__ is not code or fn.__globals__ is not namespace
                or fn.__defaults__ is not defaults or fn.__kwdefaults__ is not keywords
                or fn.__closure__ is not closure or type(contents) is not tuple
                or len(closure or ()) != len(contents)
                or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))
                or type(namespace) is not dict or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, code.co_name) is not fn):
            raise RuntimeError("source_claim_reader_definitions_changed")
        roles.append(role)
    if tuple(roles) != ('export', 'commit', 'journal', 'snapshot', 'source', 'read_fields', 'save', 'reduce', 'project', 'pin', 'decision', 'writer', 'loader', 'descriptor', 'plain', 'report', 'load_json'):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")

    if _plain_history is not next(row[1] for row in binding[2] if row[0] == "plain"):
        raise RuntimeError("source_claim_reader_definitions_changed")
    graded = load_json(Path(out_dir) / "findings-graded.json", max_bytes=32 * 1024 * 1024)
    if type(graded) is not dict or graded.get("source_claim_decisions") != payload:
        return {"policy_version": READER_POLICY, "state": "unavailable", "rows": [], "status_authority": False}
    if (type(payload) is not dict
            or payload.get("version") != 1 or type(payload.get("version")) is not int
            or payload.get("policy_version") != READER_POLICY
            or payload.get("material_policy_version") != SOURCE_CLAIM_MATERIAL_POLICY
            or payload.get("role") != "per-claim-original-publication-decisions"
            or payload.get("status_authority") is not False
            or payload.get("observed_at_export") is not True or type(payload.get("rows")) is not list):
        return {"policy_version": READER_POLICY, "state": "unavailable", "rows": [], "status_authority": False}
    if len(payload["rows"]) > 64:
        return {"policy_version": READER_POLICY, "state": "unavailable", "rows": [], "status_authority": False}
    for row in payload["rows"]:
        if (type(row) is not dict or type(row.get("occurrence")) is not list
                or len(row["occurrence"]) != 3
                or any(type(part) is not str or len(part) > 4096 for part in row["occurrence"][:2])
                or type(row["occurrence"][2]) is not int
                or row.get("state") not in ("recorded", "unresolved")
                or type(row.get("reason")) is not str or len(row["reason"]) > 65536
                or type(row.get("claims")) is not list or len(row["claims"]) > 64):
            return {"policy_version": READER_POLICY, "state": "unavailable", "rows": [], "status_authority": False}
        for claim in row["claims"]:
            if (type(claim) is not dict
                    or any(type(claim.get(key)) is not str or not claim[key] or len(claim[key]) > 65536
                           for key in ("claim_id", "revision_id"))
                    or claim.get("state") not in ("supported", "unresolved")):
                return {"policy_version": READER_POLICY, "state": "unavailable", "rows": [], "status_authority": False}
    # This loader cannot restore G or current dependencies from saved decisions.
    return {**payload, "currentness": "recorded-at-export-not-revalidated-on-report-load",
            "publication_authentication": "not-revalidated-on-report-load"}
