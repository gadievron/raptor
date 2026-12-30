"""Original source ACK occurrence inputs; no alternate publisher or G issuer."""
from dataclasses import dataclass, fields
from threading import RLock
from types import FunctionType, MemberDescriptorType, GetSetDescriptorType
from weakref import ref
import sys
import copyreg
import os
from hashlib import sha256

_BINDING = None
_ISSUED = {}  # type: dict[int, tuple]
_LOCK = RLock()


@dataclass(frozen=True, eq=False, slots=True, weakref_slot=True)
class OriginalSourceClaimInput:
    controller: object
    unit_lease: object
    origin: object
    owner: object
    outcome: object
    acknowledgement: object
    ticket: object
    pipeline: object
    gap: object


copyreg._slotnames(OriginalSourceClaimInput)  # type: ignore[attr-defined]  # CPython private slot-cache API absent from typeshed.


def _profile(function):
    return (function, function.__code__, function.__globals__, function.__defaults__,
            function.__kwdefaults__, function.__closure__,
            tuple(cell.cell_contents for cell in function.__closure__ or ()))


def _profile_current(profile):
    function, code, namespace, defaults, keywords, closure, contents = profile
    return (type(function) is FunctionType and type(namespace) is dict
            and all(type(key) is str for key in dict.keys(dict.copy(namespace)))
            and dict.get(namespace, code.co_name) is function
            and function.__code__ is code and function.__globals__ is namespace
            and function.__defaults__ is defaults and function.__kwdefaults__ is keywords
            and function.__closure__ is closure
            and len(closure or ()) == len(contents)
            and all(cell.cell_contents is value for cell, value in zip(closure or (), contents)))


def bind_original_source_claim_producer(original, source_accessors):
    """Cold original-controller enrollment, alongside existing G enrollment."""
    global _BINDING
    from . import ordinary_primary_publication as g
    from .primary_review_input import PrimaryReviewInput
    from .prepared_claim_pipeline import PreparedClaimPipeline
    caller = sys._getframe(1)
    module = sys.modules.get('core.audit.orchestrator')
    if (_BINDING is not None or module is None or caller.f_globals is not vars(module)
            or caller.f_code.co_name != '<module>' or type(original) is not FunctionType
            or original.__globals__ is not vars(module) or g._PROCESSOR_CODE is not original.__code__):
        raise ValueError('source_claim_not_original_controller_enrollment')
    if type(source_accessors) is not tuple or len(source_accessors) != 3:
        raise ValueError('source_claim_original_G_accessor_bootstrap')
    for fn, code, namespace, defaults, keywords, closure, cells, alias in source_accessors:
        if (type(fn) is not FunctionType or fn.__code__ is not code or fn.__globals__ is not namespace
                or namespace is not g.__dict__ or fn.__defaults__ is not defaults
                or fn.__kwdefaults__ is not keywords or fn.__closure__ is not closure
                or len(closure or ()) != len(cells)
                or any(cell is not original_cell for cell, original_cell in zip(closure or (), cells))
                or type(alias) is not str or namespace.get(alias) is not fn):
            raise ValueError('source_claim_original_G_accessor_changed')
    readers = tuple(_profile(function) for function in
                    (g._ticket, g._g_read, g.original_live_acknowledged, g.original_processing_return, g._material, g._same_material))
    _BINDING = (original.__code__, vars(module), readers, PrimaryReviewInput,
                PrimaryReviewInput.__dict__['__dict__'], PreparedClaimPipeline,
                (PrimaryReviewInput.lifetime_current, PrimaryReviewInput.lifetime_current.__code__),
                OriginalSourceClaimInput, tuple((f.name, vars(OriginalSourceClaimInput)[f.name])
                                               for f in fields(OriginalSourceClaimInput)),
                PreparedClaimPipeline.record_original_source_publication.__code__)
    from .assessment_publication import AssessmentOwner, AssessmentOwners
    from .knowledge_runtime import AuditKnowledgeRuntime, _OwnedUnitLease
    from .review_input_scope import CapturedReviewInput, ReviewInputScope
    from .knowledge_requests import KnowledgeOrigin
    from .refutation_source import SourceIdentity
    from threading import Event
    from . import source_claim_decisions as decision_module
    from . import findings_export as export_module, report as report_module
    from core.coverage import ordinary_commit, journal as journal_module
    from core import json as json_module
    from . import source_outcome_claims as consumer
    from . import source_claim_material as material_module
    from . import claim_adjudication as adjudication
    from . import source_claim_reduction as reduction
    from . import review_claims as history_module
    from . import prepared_claim_context as preparation
    for fn in (decision_module.bind_original_source_claim_reader,
               decision_module.write_source_claim_decisions,
               decision_module.load_source_claim_decisions):
        if (fn.__defaults__ is None or len(fn.__defaults__) != 2
                or fn.__defaults__[0] is not decision_module._READER_CELL
                or type(fn.__defaults__[1]) is not tuple or len(fn.__defaults__[1]) != 0):
            raise ValueError('source_claim_reader_cold_defaults_changed')
        fn.__defaults__ = (decision_module._READER_CELL, source_accessors)
    decision = decision_module.decide_source_claim_material
    if (type(decision.__defaults__) is not tuple or len(decision.__defaults__) != 2
            or decision.__defaults__[0] is not None
            or type(decision.__defaults__[1]) is not tuple or len(decision.__defaults__[1]) != 0):
        raise ValueError('source_claim_reader_cold_defaults_changed')
    decision.__defaults__ = (None, source_accessors)
    dto_classes = (reduction.SourceClaimSnapshot, reduction.SourceClaimState,
        consumer.SourceOutcomeClaimTransition, consumer.OutcomeClaimState,
        adjudication.ClaimContext, adjudication.FactEvent, adjudication.ClaimContract)
    # New owned DTO classes only, before their first full definition capture.
    for cls in dto_classes[:4]:
        copyreg._slotnames(cls)
    classes = tuple(dict.fromkeys((PrimaryReviewInput, OriginalSourceClaimInput,
        PreparedClaimPipeline, AssessmentOwner, AssessmentOwners, AuditKnowledgeRuntime,
        _OwnedUnitLease, CapturedReviewInput, ReviewInputScope, KnowledgeOrigin,
        SourceIdentity, Event, module.OrchestratorConfig, module.ReviewOutcome, *dto_classes,
        *tuple(g._LAYOUTS))))
    # These original class positions are the private native storage readers
    # used below, never names supplied by a caller or a model.
    if (classes[3] is not AssessmentOwner or classes[4] is not AssessmentOwners
            or classes[5] is not AuditKnowledgeRuntime):
        raise ValueError('source_claim_original_binding_changed')
    layouts = []
    for cls in classes:
        # Own/trusted implementation classes only; never a model-supplied type.
        dictionary = next((base.__dict__['__dict__'] for base in cls.__mro__
                           if type(base.__dict__.get('__dict__')) is GetSetDescriptorType), None)
        slots = tuple((name, value) for base in cls.__mro__
                      for name, value in base.__dict__.items()
                      if type(value) is MemberDescriptorType and name != '__weakref__')
        layouts.append((cls, cls.__mro__, dictionary, slots,
                        tuple(cls.__dict__.items()),
                        (tuple(cls.__dict__['__slotnames__']) if '__slotnames__' in cls.__dict__ else None)))
    from .source_claim_reduction import capture_source_claims
    endpoints = (_capture_original_source_claim_input, _original_source_claim_input_current,
        _consume_original_source_claim_input, _live, _input_shape, _profile_current,
        PreparedClaimPipeline.record_original_source_publication, capture_source_claims,
        PreparedClaimPipeline.shadow_inputs, PreparedClaimPipeline.prepare, PrimaryReviewInput.lifetime_current,
        _prepare_original_source_claim_material, bind_original_source_claim_producer)
    extra_functions = [consumer.reduce_source_outcome_claims, consumer.native_source_claim_data_pin]
    aliases = []
    for namespace in (consumer.__dict__, adjudication.__dict__, reduction.__dict__,
                      history_module.__dict__, preparation.__dict__, material_module.__dict__,
                      decision_module.__dict__):
        for name, item in tuple(dict.items(namespace)):
            if type(name) is not str:
                raise ValueError('source_claim_consumer_namespace_changed')
            if type(item) is FunctionType or type(item) is type or name in ('CONTRACT_ID', 'OBLIGATION', 'SOURCE_CLAIM_MATERIAL_POLICY', 'SOURCE_CLAIM_MATERIAL_FIELD'):
                aliases.append((namespace, name, item))
                if type(item) is FunctionType and item.__globals__ is namespace:
                    extra_functions.append(item)
    for cls in dto_classes:
        for name, item in tuple(cls.__dict__.items()):
            if type(item) is FunctionType and item.__code__.co_name == name:
                extra_functions.append(item)
    profiles = tuple(_profile(function) for function in dict.fromkeys((*endpoints, *extra_functions)))
    dto_layouts = tuple(g._capture_g_layout(cls, tuple(field.name for field in fields(cls)))
                        for cls in (*dto_classes, SourceIdentity))
    consumer_binding = (dto_layouts, tuple(aliases), consumer.reduce_source_outcome_claims,
                        consumer.native_source_claim_data_pin, consumer.native_source_claim_data_pin.__defaults__[0], material_module.project_source_claim_material, CapturedReviewInput, g._ReasonedStorage)

    reader_roles = (
        ('export', export_module.write_graded_findings),
        ('commit', ordinary_commit.committed_snapshot),
        ('journal', journal_module.load_entries_checked),
        ('snapshot', capture_source_claims),
        ('source', sys.modules['core.audit.refutation_source'].capture_source_identity),
        ('read_fields', ordinary_commit._read_g_fields),
        ('save', json_module.save_json),
        ('reduce', consumer.reduce_source_outcome_claims),
        ('project', material_module.project_source_claim_material),
        ('pin', consumer.native_source_claim_data_pin),
        ('decision', decision_module.decide_source_claim_material),
        ('writer', decision_module.write_source_claim_decisions),
        ('loader', decision_module.load_source_claim_decisions),
        ('descriptor', ordinary_commit.descriptor),
        ('plain', consumer._plain_history),
        ('report', report_module.generate_report),
        ('load_json', json_module.load_json))
    reader_profiles = tuple((role, *_profile(fn)) for role, fn in reader_roles)
    reader_pipeline_layout = g._capture_g_layout(PreparedClaimPipeline, ('target_path', 'out_dir'))
    reader_entry_layout = g._capture_g_layout(journal_module.ReviewJournalEntry,
        ('file', 'function', 'line_start', 'review_claims'))
    reader_load_layout = g._capture_g_layout(journal_module.JournalLoad, ('entries', 'complete'))
    reader_definitions = (reader_profiles, reader_pipeline_layout, dto_layouts,
        reader_entry_layout, reader_load_layout, decision_module._READER_CELL)
    # Independent G custody never enrolls a new accepted layout or issuer.
    if g._SOURCE_CLAIM_CUSTODY is not None:
        raise ValueError('source_claim_G_custody_already_bound')
    state = tuple((name, g.__dict__[name]) for name in
                  ('_TICKETS', '_COMMITS', '_DERIVED', '_LOCK', '_LAYOUTS'))
    from pathlib import PosixPath
    path_slot = next((base.__dict__.get('_raw_paths') for base in PosixPath.__mro__
                      if type(base.__dict__.get('_raw_paths')) is MemberDescriptorType), None)
    if path_slot is None:
        raise ValueError('source_claim_native_path_layout_unavailable')
    path_layout = (PosixPath, PosixPath.__mro__, path_slot,
                   tuple((base, tuple(base.__dict__.items())) for base in PosixPath.__mro__))
    _BINDING += (tuple(layouts), profiles, state, g.__dict__,
                 (os.open, os.read, os.fstat, os.close, sha256), _ISSUED, _LOCK, path_layout, consumer_binding, source_accessors, reader_definitions)
    g._SOURCE_CLAIM_CUSTODY = _BINDING
    g._SOURCE_CLAIM_ENROLL(_BINDING)
    reader_binding = (_BINDING, bind_original_source_claim_producer,
        reader_profiles, reader_pipeline_layout, dto_layouts, reader_entry_layout, reader_load_layout)
    # Actual source binder frame and independently held G parent are required.
    decision_module.bind_original_source_claim_reader(reader_binding)
    source_accessors[2][0](reader_binding)
    if (decision_module._READER_CELL is not reader_definitions[5]
            or len(reader_definitions[5]) != 1 or reader_definitions[5][0] is not reader_binding
            or source_accessors[0][0]() is not _BINDING
            or source_accessors[1][0]() is not reader_binding):
        raise ValueError('source_claim_original_G_reader_enrollment_changed')
    return _BINDING



def _input_shape(value):
    binding = _BINDING
    return (binding is not None and OriginalSourceClaimInput is binding[7]
            and type(value) is binding[7]
            and all(type(descriptor) is MemberDescriptorType
                    and vars(binding[7]).get(name) is descriptor
                    for name, descriptor in binding[8]))


def _live(value, binding):
    if not (binding is not None and type(value) is binding[7]
            and OriginalSourceClaimInput is binding[7]
            and all(type(slot) is MemberDescriptorType and binding[7].__dict__.get(name) is slot
                    for name, slot in binding[8])):
        return False
    readers = binding[2]
    if not all((type(profile[0]) is FunctionType and profile[0].__code__ is profile[1]
            and profile[0].__globals__ is profile[2] and profile[0].__defaults__ is profile[3]
            and profile[0].__kwdefaults__ is profile[4] and profile[0].__closure__ is profile[5]
            and len(profile[5] or ()) == len(profile[6])
            and all(cell.cell_contents is item for cell, item in zip(profile[5] or (), profile[6]))
            and type(profile[2]) is dict and all(type(k) is str for k in dict.copy(profile[2]))
            and dict.get(profile[2], profile[1].co_name) is profile[0]) for profile in readers):
        return False
    ticket = readers[0][0](value.outcome)
    if ticket is None or ticket is not value.ticket:
        return False
    receipt = readers[1][0](ticket, 'receipt')
    if type(receipt) is not binding[3]:
        return False
    raw = binding[4].__get__(receipt, binding[3])
    if (type(raw) is not dict or any(type(k) is not str for k in dict.copy(raw))
            or raw.get('runtime') is not value.controller
            or raw.get('unit_lease') is not value.unit_lease
            or raw.get('origin') is not value.origin or raw.get('owner') is not value.owner
            or value.unit_lease is None or type(value.pipeline) is not binding[5]):
        return False
    # Pipeline source and output must be this original controller's exact values;
    # an ACK for one run is never authority for another pipeline or every fact.
    pipeline_layout = next((row for row in binding[10] if row[0] is binding[5]), None)
    if pipeline_layout is None or pipeline_layout[2] is None:
        return False
    pipeline_data = GetSetDescriptorType.__get__(pipeline_layout[2], value.pipeline, binding[5])
    if type(pipeline_data) is not dict or any(type(k) is not str for k in dict.copy(pipeline_data)):
        return False
    path_type, path_mro, path_slot, path_classes = binding[17]
    if (path_type.__mro__ is not path_mro or type(path_slot) is not MemberDescriptorType
            or any(len(cls.__dict__) != len(items)
                or any(type(k) is not str for k in cls.__dict__)
                or any(cls.__dict__.get(name) is not member for name, member in items)
                for cls, items in path_classes)):
        return False
    # Read original C path slots only AFTER exact class admission. No instance
    # property, __fspath__, __str__ or equality method participates in this join.
    for pipeline_name, receipt_name in (('target_path', 'target_value'), ('out_dir', 'out_value')):
        actual_path = dict.get(pipeline_data, pipeline_name)
        expected_path = dict.get(raw, receipt_name)
        if type(actual_path) is not path_type or type(expected_path) is not path_type:
            return False
        actual_parts = MemberDescriptorType.__get__(path_slot, actual_path, path_type)
        expected_parts = MemberDescriptorType.__get__(path_slot, expected_path, path_type)
        if (type(actual_parts) is not list or type(expected_parts) is not list
                or len(actual_parts) > 512 or len(expected_parts) > 512
                or any(type(part) is not str for part in actual_parts)
                or any(type(part) is not str for part in expected_parts)
                or tuple(actual_parts) != tuple(expected_parts)):
            return False
    publication_lock = dict.get(pipeline_data, '_lock')
    publication_list = dict.get(pipeline_data, '_source_claim_publications')
    if type(publication_lock) is not type(binding[16]) or type(publication_list) is not list:
        return False
    if type(dict.get(raw, 'source')) is not binding[18][6]:
        return False
    context = raw.get('context')
    original = None
    files = None
    for phase in range(2):
        # No Python delegate follows the second pass. Native C storage and bounded
        # primitive traversal repeat AFTER the final lifetime/G delegate RETURN.
        if (binding is not _BINDING or type(binding[13]) is not dict
                or any(type(k) is not str for k in dict.copy(binding[13]))
                or binding[13].get('_SOURCE_CLAIM_CUSTODY') is not binding
                or _ISSUED is not binding[15] or _LOCK is not binding[16]):
            return False
        if GetSetDescriptorType.__get__(pipeline_layout[2], value.pipeline, binding[5]) is not pipeline_data:
            return False
        for profile in (*readers, *binding[11]):
            fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(fn) is not FunctionType or fn.__code__ is not code
                    or fn.__globals__ is not namespace or fn.__defaults__ is not defaults
                    or fn.__kwdefaults__ is not keywords or fn.__closure__ is not closure
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))):
                return False
            if any(type(k) is not str for k in dict.copy(namespace)):
                return False
            owner = namespace if dict.get(namespace, code.co_name) is fn else None
            if owner is None and not any(cls.__dict__.get(code.co_name) is fn
                                         for cls, *_ in binding[10]):
                return False
        if any(type(namespace) is not dict
                or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, name) is not original_item
                for namespace, name, original_item in binding[18][1]):
            return False
        for name, state in binding[12]:
            if dict.get(binding[13], name) is not state:
                return False
        # Only the actual consumed envelope is read, never client state/secrets.
        roots = [receipt, value, value.outcome, value.acknowledgement, value.gap,
                 ticket, value.owner, value.unit_lease, context, dict.get(raw, 'config')]
        receipt_values = binding[4].__get__(receipt, binding[3])
        if type(receipt_values) is not dict or any(type(k) is not str for k in dict.copy(receipt_values)):
            return False
        for field in ('runtime', 'unit_lease', 'origin', 'owner', 'source', 'context'):
            roots.append(dict.get(receipt_values, field))
        # Capture field contents through original native descriptors, not current
        # properties. Opaque leaves retain identity only; they grant no evidence.
        envelopes = []
        if (path_type.__mro__ is not path_mro
                or any(len(cls.__dict__) != len(items)
                    or any(type(k) is not str for k in cls.__dict__)
                    or any(cls.__dict__.get(name) is not member for name, member in items)
                    for cls, items in path_classes)):
            return False
        for path_value in (dict.get(pipeline_data, 'target_path'), dict.get(pipeline_data, 'out_dir'),
                           dict.get(raw, 'target_value'), dict.get(raw, 'out_value')):
            if type(path_value) is not path_type:
                return False
            raw_parts = MemberDescriptorType.__get__(path_slot, path_value, path_type)
            if type(raw_parts) is not list or len(raw_parts) > 512 or any(type(part) is not str for part in raw_parts):
                return False
            envelopes.append(('native-path', id(path_value), tuple(raw_parts)))
        source_captures = []
        queue = list(roots)
        seen = set()
        while queue:
            child = queue.pop()
            if id(child) in seen:
                continue
            seen.add(id(child))
            if len(seen) > 512:
                return False
            layout = next((row for row in binding[10] if type(child) is row[0]), None)
            if layout is None:
                envelopes.append(child)
                continue
            cls, mro, dictionary, slots, names, cache = layout
            if (cls.__mro__ is not mro or len(cls.__dict__) != len(names)
                    or any(type(k) is not str for k in cls.__dict__)
                    or any(cls.__dict__.get(name) is not original_value for name, original_value in names)
                    or (cache is None and '__slotnames__' in cls.__dict__)
                    or (cache is not None and (type(cls.__dict__.get('__slotnames__')) is not list
                        or any(type(item) is not str for item in cls.__dict__['__slotnames__'])
                        or tuple(cls.__dict__['__slotnames__']) != cache))):
                return False
            values = []
            if dictionary is not None:
                data = GetSetDescriptorType.__get__(dictionary, child, cls)
                if type(data) is not dict or any(type(k) is not str for k in dict.copy(data)):
                    return False
                # Never recurse through whole runtime/config/pipeline objects.
                if child is value.controller:
                    owner_layout = binding[10][3]
                    if type(value.owner) is not owner_layout[0] or owner_layout[2] is None:
                        return False
                    owner_data = GetSetDescriptorType.__get__(owner_layout[2], value.owner, owner_layout[0])
                    if (type(owner_data) is not dict or any(type(key) is not str for key in dict.copy(owner_data))
                            or dict.get(data, '_assessment_owners') is not dict.get(owner_data, 'registry')):
                        return False
                    fields = ('_closed', '_assessment_owners', '_lock')
                elif type(child) is binding[10][4][0]:
                    # Occurrence maps are pinned by the owner block below;
                    # do not feed their tuple keys into the generic DATA pin.
                    fields = ('active', 'lock')
                    envelopes.append(('registry', id(child), id(data)))
                elif type(child) is binding[1]['OrchestratorConfig']:
                    fields = ('target_path', 'out_dir', 'llm_budget_client', '_verdicts_finalized')
                elif child is value.pipeline:
                    fields = ('target_path', 'out_dir', '_lock')
                else:
                    fields = tuple(dict.keys(dict.copy(data)))
                values.extend((name, dict.get(data, name)) for name in fields)
            values.extend((name, MemberDescriptorType.__get__(slot, child, cls)) for name, slot in slots)
            if type(child) is binding[18][7]:
                record = dict(values).get('values')
                if (type(record) is not tuple or len(record) != 9
                        or type(record[0]) is not tuple or len(record[0]) != 6
                        or type(record[1]) is not tuple or len(record[1]) != 6
                        or record[0][0] is not binding[10][5][0]
                        or record[1][0] is not binding[10][4][0]
                        or record[2] is not value.controller
                        or type(record[2]) is not binding[10][5][0]
                        or type(record[3]) is not binding[10][4][0]
                        or type(record[4]) is not set
                        or type(record[5]) is not dict or type(record[6]) is not dict):
                    return False
                runtime_data = GetSetDescriptorType.__get__(binding[10][5][2], record[2], binding[10][5][0])
                registry_data = GetSetDescriptorType.__get__(binding[10][4][2], record[3], binding[10][4][0])
                if (type(runtime_data) is not dict or type(registry_data) is not dict
                        or any(type(key) is not str for key in dict.copy(runtime_data))
                        or any(type(key) is not str for key in dict.copy(registry_data))
                        or dict.get(runtime_data, '_assessment_owners') is not record[3]
                        or dict.get(runtime_data, '_unknown_calls') is not record[4]
                        or dict.get(registry_data, 'primary_publications') is not record[5]
                        or dict.get(registry_data, 'published') is not record[6]
                        or dict.get(runtime_data, '_lock') is not record[7]
                        or dict.get(registry_data, 'lock') is not record[8]):
                    return False
                owner_layout = binding[10][3]
                if type(value.owner) is not owner_layout[0] or owner_layout[2] is None:
                    return False
                owner_data = GetSetDescriptorType.__get__(owner_layout[2], value.owner, owner_layout[0])
                if (type(owner_data) is not dict or any(type(key) is not str for key in dict.copy(owner_data))
                        or dict.get(owner_data, 'registry') is not record[3]):
                    return False
                occurrence = dict.get(owner_data, 'occurrence')
                if (type(occurrence) is not tuple or len(occurrence) != 3
                        or type(occurrence[0]) is not str or type(occurrence[1]) is not str
                        or type(occurrence[2]) is not int):
                    return False
                for container in (record[4], record[5], record[6]):
                    if len(container) > 65536:
                        return False
                    keys = tuple(set.__iter__(container)) if type(container) is set else tuple(dict.keys(dict.copy(container)))
                    if any(type(key) is not tuple or len(key) != 3 or type(key[0]) is not str
                           or type(key[1]) is not str or type(key[2]) is not int for key in keys):
                        return False
                unknown_current = set.__contains__(record[4], occurrence)
                if unknown_current:
                    return False
                publication = dict.get(record[5], occurrence)
                published = dict.get(record[6], occurrence)
                # Original G still authenticates this exact issued record. Only
                # the consumed occurrence enters the final DATA snapshot.
                values = [('values', (id(record), id(record[0]), record[0], id(record[1]), record[1],
                    id(record[2]), id(record[3]), id(runtime_data), id(registry_data), id(owner_data),
                    id(record[4]), unknown_current,
                    id(record[5]), id(publication), publication,
                    id(record[6]), id(published), published, id(record[7]), id(record[8])))]
                queue.extend((publication, published))
            envelopes.append((id(child), tuple(values)))
            if cls.__name__ == 'CapturedReviewInput' and cls.__module__ == 'core.audit.review_input_scope':
                source_captures.append((dict(values).get('root'), dict(values).get('file')))
            if child is value.owner:
                registry = dict(values).get('registry')
                if registry is None:
                    return False
                # Registry is native storage with only consumed occurrence rows.
                registry_layout = next((r for r in binding[10] if type(registry) is r[0]), None)
                if registry_layout is None or registry_layout[2] is None:
                    return False
                rdata = GetSetDescriptorType.__get__(registry_layout[2], registry, type(registry))
                if type(rdata) is not dict or any(type(k) is not str for k in dict.copy(rdata)):
                    return False
                occurrence = dict(values).get('occurrence')
                if type(occurrence) is not tuple or any((type(k) is not str and type(k) is not int) for k in occurrence):
                    return False
                for name in ('primary_publications', 'primary_completions', 'current'):
                    mapping = dict.get(rdata, name)
                    if type(mapping) is not dict or len(mapping) > 65536:
                        return False
                    keys = tuple(dict.keys(dict.copy(mapping)))
                    if any(type(k) is not tuple or any((type(v) is not str and type(v) is not int) for v in k) for k in keys):
                        return False
                    entry = dict.get(mapping, occurrence)
                    envelopes.append((name, id(mapping), id(entry)))
                    queue.append(entry)
                envelopes.append(('registry', id(registry), dict.get(rdata, 'active'), id(dict.get(rdata, 'lock'))))
            # Only explicitly enrolled envelope classes are followed. Primitive
            # containers are pinned below, and arbitrary objects stay opaque.
            for name, item in values:
                if name not in ('config', 'client', 'pipeline', 'runtime', 'registry', 'deliveries'):
                    if any(type(item) is row[0] for row in binding[10]):
                        queue.append(item)
                    elif (type(item) is tuple or type(item) is list) and len(item) <= 512:
                        queue.extend(x for x in item if any(type(x) is row[0] for row in binding[10]))
        for name, mapping in binding[12]:
            if name not in ('_TICKETS', '_COMMITS', '_DERIVED'):
                continue
            if type(mapping) is not dict or len(mapping) > 65536:
                return False
            keys = tuple(dict.keys(dict.copy(mapping)))
            if any(type(k) is not int for k in keys):
                return False
            for key in sorted(seen):
                g_row = dict.get(mapping, key)
                envelopes.append((name, id(mapping), key, id(g_row), g_row))
        # Bound the physical files to the actual original source capture, before
        # delegates, and reread the same names after them. No source is executed.
        if phase == 0:
            source = dict.get(receipt_values, 'source')
            source_layout = next((r for r in binding[10] if type(source) is r[0]), None)
            if source_layout is None or source_layout[2] is None:
                return False
            source_data = GetSetDescriptorType.__get__(source_layout[2], source, type(source))
            root, filename = dict.get(source_data, 'root'), dict.get(source_data, 'file')
            if type(filename) is not str or not filename or filename.startswith('/') or '..' in filename.split('/'):
                return False
            source_captures.append((root, filename))
            if len(source_captures) > 512:
                return False
            names = []
            for source_root, source_file in source_captures:
                if type(source_file) is not str or not source_file or source_file.startswith('/') or '..' in source_file.split('/'):
                    return False
                if type(source_root) is not path_type:
                    return False
                root_parts = MemberDescriptorType.__get__(path_slot, source_root, path_type)
                if (type(root_parts) is not list or len(root_parts) != 1
                        or type(root_parts[0]) is not str or not root_parts[0].startswith('/')):
                    return False
                names.append(root_parts[0].rstrip('/') + '/' + source_file)
            files = tuple(sorted(set(names)))
        physical = []
        total_bytes = 0
        open_fd, read_fd, stat_fd, close_fd, hash_bytes = binding[14]
        for filename in files:
            fd = open_fd(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
            try:
                stat = stat_fd(fd)
                if stat.st_mode & 0o170000 != 0o100000:
                    return False
                chunks = []
                count = 0
                while True:
                    chunk = read_fd(fd, 65536)
                    if not chunk:
                        break
                    count += len(chunk)
                    total_bytes += len(chunk)
                    if total_bytes > 64 * 1024 * 1024:
                        return False
                    if count > 8 * 1024 * 1024:
                        return False
                    chunks.append(chunk)
                after = stat_fd(fd)
                stamp = tuple(getattr(stat, key) for key in ('st_dev', 'st_ino', 'st_mode', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))
                if stamp != tuple(getattr(after, key) for key in ('st_dev', 'st_ino', 'st_mode', 'st_size', 'st_mtime_ns', 'st_ctime_ns')):
                    return False
                physical.append((filename, stamp, hash_bytes(b''.join(chunks)).digest()))
            finally:
                close_fd(fd)
        # Native storage is read again after FD cleanup so last-reader mutations
        # cannot be adopted as a new baseline. Full deep primitive content is
        # compared; mutable objects are never compared through __eq__ callbacks.
        pending = [(tuple(envelopes), 0)]
        pin = []
        count = size = 0
        while pending:
            item, depth = pending.pop()
            count += 1
            if count > 32768 or depth > 64:
                return False
            kind = type(item)
            if (kind is str or kind is bytes):
                size += len(item)
                if size > 8 * 1024 * 1024:
                    return False
                pin.append((kind, item))
            elif item is None or (kind is bool or kind is int):
                pin.append((kind, item))
            elif kind is float:
                pin.append((kind, item.hex()))
            elif (kind is tuple or kind is list):
                children = tuple(item)
                if len(children) > 32768:
                    return False
                pin.append((kind, id(item) if kind is list else 0, len(children)))
                pending.extend((x, depth + 1) for x in reversed(children))
            elif kind is dict:
                copied = dict.copy(item)
                if len(copied) > 32768 or any(type(k) is not str for k in copied):
                    return False
                keys = sorted(copied)
                pin.append((dict, id(item), tuple(keys)))
                pending.extend((copied[k], depth + 1) for k in reversed(keys))
            elif (kind is set or kind is frozenset):
                if len(item) > 256 or any(type(x) is not str for x in item):
                    return False
                pin.append((kind, id(item), tuple(sorted(item))))
            elif kind is ref:
                pin.append((ref, id(item), id(item())))
            else:
                pin.append((id(kind), id(item)))
        observed = tuple(pin), tuple(physical)
        if phase == 0:
            original = observed
            lifetime = binding[6]
            if (not lifetime[0](receipt, context)
                    or not readers[2][0](value.outcome, value.acknowledgement, value.gap)
                    or not lifetime[0](receipt, context)):
                return False
        elif observed != original:
            return False
    return True



def _original_source_claim_input_current(value, pipeline):
    """Copied, foreign, retired or changed occurrences never enroll themselves."""
    binding = _BINDING
    if not (binding is not None and type(value) is binding[7]
            and OriginalSourceClaimInput is binding[7]
            and all(type(slot) is MemberDescriptorType and binding[7].__dict__.get(name) is slot
                    for name, slot in binding[8])) or value.pipeline is not pipeline:
        return False
    with binding[16]:
        if (type(_ISSUED) is not dict or len(_ISSUED) > 1024
                or any(type(key) is not int for key in dict.keys(dict.copy(_ISSUED)))):
            return False
        if type(_ISSUED) is not dict or len(_ISSUED) > 1024 or any(type(k) is not int for k in dict.copy(_ISSUED)):
            raise ValueError('source_claim_input_registry_changed')
        row = dict.get(_ISSUED, id(value))
    if (type(row) is not tuple or len(row) != 3 or type(row[0]) is not ref
            or type(row[1]) is not tuple or len(row[1]) != 9):
        return False
    if row[0]() is not value or any(
            id(current) != expected for current, expected in zip(
                (value.controller, value.unit_lease, value.origin, value.owner, value.outcome,
                 value.acknowledgement, value.ticket, value.pipeline, value.gap), row[1])):
        return False
    binding = _BINDING
    if not (binding is not None and type(value) is binding[7]
            and OriginalSourceClaimInput is binding[7]
            and all(type(slot) is MemberDescriptorType and binding[7].__dict__.get(name) is slot
                    for name, slot in binding[8])):
        return False
    readers = binding[2]
    if not all((type(profile[0]) is FunctionType and profile[0].__code__ is profile[1]
            and profile[0].__globals__ is profile[2] and profile[0].__defaults__ is profile[3]
            and profile[0].__kwdefaults__ is profile[4] and profile[0].__closure__ is profile[5]
            and len(profile[5] or ()) == len(profile[6])
            and all(cell.cell_contents is item for cell, item in zip(profile[5] or (), profile[6]))
            and type(profile[2]) is dict and all(type(k) is str for k in dict.copy(profile[2]))
            and dict.get(profile[2], profile[1].co_name) is profile[0]) for profile in readers):
        return False
    ticket = readers[0][0](value.outcome)
    if ticket is None or ticket is not value.ticket:
        return False
    receipt = readers[1][0](ticket, 'receipt')
    if type(receipt) is not binding[3]:
        return False
    raw = binding[4].__get__(receipt, binding[3])
    if (type(raw) is not dict or any(type(k) is not str for k in dict.copy(raw))
            or raw.get('runtime') is not value.controller
            or raw.get('unit_lease') is not value.unit_lease
            or raw.get('origin') is not value.origin or raw.get('owner') is not value.owner
            or value.unit_lease is None or type(value.pipeline) is not binding[5]):
        return False
    # Pipeline source and output must be this original controller's exact values;
    # an ACK for one run is never authority for another pipeline or every fact.
    pipeline_layout = next((row for row in binding[10] if row[0] is binding[5]), None)
    if pipeline_layout is None or pipeline_layout[2] is None:
        return False
    pipeline_data = GetSetDescriptorType.__get__(pipeline_layout[2], value.pipeline, binding[5])
    if type(pipeline_data) is not dict or any(type(k) is not str for k in dict.copy(pipeline_data)):
        return False
    path_type, path_mro, path_slot, path_classes = binding[17]
    if (path_type.__mro__ is not path_mro or type(path_slot) is not MemberDescriptorType
            or any(len(cls.__dict__) != len(items)
                or any(type(k) is not str for k in cls.__dict__)
                or any(cls.__dict__.get(name) is not member for name, member in items)
                for cls, items in path_classes)):
        return False
    # Read original C path slots only AFTER exact class admission. No instance
    # property, __fspath__, __str__ or equality method participates in this join.
    for pipeline_name, receipt_name in (('target_path', 'target_value'), ('out_dir', 'out_value')):
        actual_path = dict.get(pipeline_data, pipeline_name)
        expected_path = dict.get(raw, receipt_name)
        if type(actual_path) is not path_type or type(expected_path) is not path_type:
            return False
        actual_parts = MemberDescriptorType.__get__(path_slot, actual_path, path_type)
        expected_parts = MemberDescriptorType.__get__(path_slot, expected_path, path_type)
        if (type(actual_parts) is not list or type(expected_parts) is not list
                or len(actual_parts) > 512 or len(expected_parts) > 512
                or any(type(part) is not str for part in actual_parts)
                or any(type(part) is not str for part in expected_parts)
                or tuple(actual_parts) != tuple(expected_parts)):
            return False
    publication_lock = dict.get(pipeline_data, '_lock')
    publication_list = dict.get(pipeline_data, '_source_claim_publications')
    if type(publication_lock) is not type(binding[16]) or type(publication_list) is not list:
        return False
    if type(dict.get(raw, 'source')) is not binding[18][6]:
        return False
    context = raw.get('context')
    original = None
    files = None
    for phase in range(2):
        # No Python delegate follows the second pass. Native C storage and bounded
        # primitive traversal repeat AFTER the final lifetime/G delegate RETURN.
        if (binding is not _BINDING or type(binding[13]) is not dict
                or any(type(k) is not str for k in dict.copy(binding[13]))
                or binding[13].get('_SOURCE_CLAIM_CUSTODY') is not binding
                or _ISSUED is not binding[15] or _LOCK is not binding[16]):
            return False
        if GetSetDescriptorType.__get__(pipeline_layout[2], value.pipeline, binding[5]) is not pipeline_data:
            return False
        for profile in (*readers, *binding[11]):
            fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(fn) is not FunctionType or fn.__code__ is not code
                    or fn.__globals__ is not namespace or fn.__defaults__ is not defaults
                    or fn.__kwdefaults__ is not keywords or fn.__closure__ is not closure
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))):
                return False
            if any(type(k) is not str for k in dict.copy(namespace)):
                return False
            owner = namespace if dict.get(namespace, code.co_name) is fn else None
            if owner is None and not any(cls.__dict__.get(code.co_name) is fn
                                         for cls, *_ in binding[10]):
                return False
        if any(type(namespace) is not dict
                or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, name) is not original_item
                for namespace, name, original_item in binding[18][1]):
            return False
        for name, state in binding[12]:
            if dict.get(binding[13], name) is not state:
                return False
        # Only the actual consumed envelope is read, never client state/secrets.
        roots = [receipt, value, value.outcome, value.acknowledgement, value.gap,
                 ticket, value.owner, value.unit_lease, context, dict.get(raw, 'config')]
        receipt_values = binding[4].__get__(receipt, binding[3])
        if type(receipt_values) is not dict or any(type(k) is not str for k in dict.copy(receipt_values)):
            return False
        for field in ('runtime', 'unit_lease', 'origin', 'owner', 'source', 'context'):
            roots.append(dict.get(receipt_values, field))
        # Capture field contents through original native descriptors, not current
        # properties. Opaque leaves retain identity only; they grant no evidence.
        envelopes = []
        if (path_type.__mro__ is not path_mro
                or any(len(cls.__dict__) != len(items)
                    or any(type(k) is not str for k in cls.__dict__)
                    or any(cls.__dict__.get(name) is not member for name, member in items)
                    for cls, items in path_classes)):
            return False
        for path_value in (dict.get(pipeline_data, 'target_path'), dict.get(pipeline_data, 'out_dir'),
                           dict.get(raw, 'target_value'), dict.get(raw, 'out_value')):
            if type(path_value) is not path_type:
                return False
            raw_parts = MemberDescriptorType.__get__(path_slot, path_value, path_type)
            if type(raw_parts) is not list or len(raw_parts) > 512 or any(type(part) is not str for part in raw_parts):
                return False
            envelopes.append(('native-path', id(path_value), tuple(raw_parts)))
        source_captures = []
        queue = list(roots)
        seen = set()
        while queue:
            child = queue.pop()
            if id(child) in seen:
                continue
            seen.add(id(child))
            if len(seen) > 512:
                return False
            layout = next((row for row in binding[10] if type(child) is row[0]), None)
            if layout is None:
                envelopes.append(child)
                continue
            cls, mro, dictionary, slots, names, cache = layout
            if (cls.__mro__ is not mro or len(cls.__dict__) != len(names)
                    or any(type(k) is not str for k in cls.__dict__)
                    or any(cls.__dict__.get(name) is not original_value for name, original_value in names)
                    or (cache is None and '__slotnames__' in cls.__dict__)
                    or (cache is not None and (type(cls.__dict__.get('__slotnames__')) is not list
                        or any(type(item) is not str for item in cls.__dict__['__slotnames__'])
                        or tuple(cls.__dict__['__slotnames__']) != cache))):
                return False
            values = []
            if dictionary is not None:
                data = GetSetDescriptorType.__get__(dictionary, child, cls)
                if type(data) is not dict or any(type(k) is not str for k in dict.copy(data)):
                    return False
                # Never recurse through whole runtime/config/pipeline objects.
                if child is value.controller:
                    owner_layout = binding[10][3]
                    if type(value.owner) is not owner_layout[0] or owner_layout[2] is None:
                        return False
                    owner_data = GetSetDescriptorType.__get__(owner_layout[2], value.owner, owner_layout[0])
                    if (type(owner_data) is not dict or any(type(key) is not str for key in dict.copy(owner_data))
                            or dict.get(data, '_assessment_owners') is not dict.get(owner_data, 'registry')):
                        return False
                    fields = ('_closed', '_assessment_owners', '_lock')
                elif type(child) is binding[10][4][0]:
                    # Occurrence maps are pinned by the owner block below;
                    # do not feed their tuple keys into the generic DATA pin.
                    fields = ('active', 'lock')
                    envelopes.append(('registry', id(child), id(data)))
                elif type(child) is binding[1]['OrchestratorConfig']:
                    fields = ('target_path', 'out_dir', 'llm_budget_client', '_verdicts_finalized')
                elif child is value.pipeline:
                    fields = ('target_path', 'out_dir', '_lock')
                else:
                    fields = tuple(dict.keys(dict.copy(data)))
                values.extend((name, dict.get(data, name)) for name in fields)
            values.extend((name, MemberDescriptorType.__get__(slot, child, cls)) for name, slot in slots)
            if type(child) is binding[18][7]:
                record = dict(values).get('values')
                if (type(record) is not tuple or len(record) != 9
                        or type(record[0]) is not tuple or len(record[0]) != 6
                        or type(record[1]) is not tuple or len(record[1]) != 6
                        or record[0][0] is not binding[10][5][0]
                        or record[1][0] is not binding[10][4][0]
                        or record[2] is not value.controller
                        or type(record[2]) is not binding[10][5][0]
                        or type(record[3]) is not binding[10][4][0]
                        or type(record[4]) is not set
                        or type(record[5]) is not dict or type(record[6]) is not dict):
                    return False
                runtime_data = GetSetDescriptorType.__get__(binding[10][5][2], record[2], binding[10][5][0])
                registry_data = GetSetDescriptorType.__get__(binding[10][4][2], record[3], binding[10][4][0])
                if (type(runtime_data) is not dict or type(registry_data) is not dict
                        or any(type(key) is not str for key in dict.copy(runtime_data))
                        or any(type(key) is not str for key in dict.copy(registry_data))
                        or dict.get(runtime_data, '_assessment_owners') is not record[3]
                        or dict.get(runtime_data, '_unknown_calls') is not record[4]
                        or dict.get(registry_data, 'primary_publications') is not record[5]
                        or dict.get(registry_data, 'published') is not record[6]
                        or dict.get(runtime_data, '_lock') is not record[7]
                        or dict.get(registry_data, 'lock') is not record[8]):
                    return False
                owner_layout = binding[10][3]
                if type(value.owner) is not owner_layout[0] or owner_layout[2] is None:
                    return False
                owner_data = GetSetDescriptorType.__get__(owner_layout[2], value.owner, owner_layout[0])
                if (type(owner_data) is not dict or any(type(key) is not str for key in dict.copy(owner_data))
                        or dict.get(owner_data, 'registry') is not record[3]):
                    return False
                occurrence = dict.get(owner_data, 'occurrence')
                if (type(occurrence) is not tuple or len(occurrence) != 3
                        or type(occurrence[0]) is not str or type(occurrence[1]) is not str
                        or type(occurrence[2]) is not int):
                    return False
                for container in (record[4], record[5], record[6]):
                    if len(container) > 65536:
                        return False
                    keys = tuple(set.__iter__(container)) if type(container) is set else tuple(dict.keys(dict.copy(container)))
                    if any(type(key) is not tuple or len(key) != 3 or type(key[0]) is not str
                           or type(key[1]) is not str or type(key[2]) is not int for key in keys):
                        return False
                unknown_current = set.__contains__(record[4], occurrence)
                if unknown_current:
                    return False
                publication = dict.get(record[5], occurrence)
                published = dict.get(record[6], occurrence)
                # Original G still authenticates this exact issued record. Only
                # the consumed occurrence enters the final DATA snapshot.
                values = [('values', (id(record), id(record[0]), record[0], id(record[1]), record[1],
                    id(record[2]), id(record[3]), id(runtime_data), id(registry_data), id(owner_data),
                    id(record[4]), unknown_current,
                    id(record[5]), id(publication), publication,
                    id(record[6]), id(published), published, id(record[7]), id(record[8])))]
                queue.extend((publication, published))
            envelopes.append((id(child), tuple(values)))
            if cls.__name__ == 'CapturedReviewInput' and cls.__module__ == 'core.audit.review_input_scope':
                source_captures.append((dict(values).get('root'), dict(values).get('file')))
            if child is value.owner:
                registry = dict(values).get('registry')
                if registry is None:
                    return False
                # Registry is native storage with only consumed occurrence rows.
                registry_layout = next((r for r in binding[10] if type(registry) is r[0]), None)
                if registry_layout is None or registry_layout[2] is None:
                    return False
                rdata = GetSetDescriptorType.__get__(registry_layout[2], registry, type(registry))
                if type(rdata) is not dict or any(type(k) is not str for k in dict.copy(rdata)):
                    return False
                occurrence = dict(values).get('occurrence')
                if type(occurrence) is not tuple or any((type(k) is not str and type(k) is not int) for k in occurrence):
                    return False
                for name in ('primary_publications', 'primary_completions', 'current'):
                    mapping = dict.get(rdata, name)
                    if type(mapping) is not dict or len(mapping) > 65536:
                        return False
                    keys = tuple(dict.keys(dict.copy(mapping)))
                    if any(type(k) is not tuple or any((type(v) is not str and type(v) is not int) for v in k) for k in keys):
                        return False
                    entry = dict.get(mapping, occurrence)
                    envelopes.append((name, id(mapping), id(entry)))
                    queue.append(entry)
                envelopes.append(('registry', id(registry), dict.get(rdata, 'active'), id(dict.get(rdata, 'lock'))))
            # Only explicitly enrolled envelope classes are followed. Primitive
            # containers are pinned below, and arbitrary objects stay opaque.
            for name, item in values:
                if name not in ('config', 'client', 'pipeline', 'runtime', 'registry', 'deliveries'):
                    if any(type(item) is row[0] for row in binding[10]):
                        queue.append(item)
                    elif (type(item) is tuple or type(item) is list) and len(item) <= 512:
                        queue.extend(x for x in item if any(type(x) is row[0] for row in binding[10]))
        for name, mapping in binding[12]:
            if name not in ('_TICKETS', '_COMMITS', '_DERIVED'):
                continue
            if type(mapping) is not dict or len(mapping) > 65536:
                return False
            keys = tuple(dict.keys(dict.copy(mapping)))
            if any(type(k) is not int for k in keys):
                return False
            for key in sorted(seen):
                g_row = dict.get(mapping, key)
                envelopes.append((name, id(mapping), key, id(g_row), g_row))
        # Bound the physical files to the actual original source capture, before
        # delegates, and reread the same names after them. No source is executed.
        if phase == 0:
            source = dict.get(receipt_values, 'source')
            source_layout = next((r for r in binding[10] if type(source) is r[0]), None)
            if source_layout is None or source_layout[2] is None:
                return False
            source_data = GetSetDescriptorType.__get__(source_layout[2], source, type(source))
            root, filename = dict.get(source_data, 'root'), dict.get(source_data, 'file')
            if type(filename) is not str or not filename or filename.startswith('/') or '..' in filename.split('/'):
                return False
            source_captures.append((root, filename))
            if len(source_captures) > 512:
                return False
            names = []
            for source_root, source_file in source_captures:
                if type(source_file) is not str or not source_file or source_file.startswith('/') or '..' in source_file.split('/'):
                    return False
                if type(source_root) is not path_type:
                    return False
                root_parts = MemberDescriptorType.__get__(path_slot, source_root, path_type)
                if (type(root_parts) is not list or len(root_parts) != 1
                        or type(root_parts[0]) is not str or not root_parts[0].startswith('/')):
                    return False
                names.append(root_parts[0].rstrip('/') + '/' + source_file)
            files = tuple(sorted(set(names)))
        physical = []
        total_bytes = 0
        open_fd, read_fd, stat_fd, close_fd, hash_bytes = binding[14]
        for filename in files:
            fd = open_fd(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
            try:
                stat = stat_fd(fd)
                if stat.st_mode & 0o170000 != 0o100000:
                    return False
                chunks = []
                count = 0
                while True:
                    chunk = read_fd(fd, 65536)
                    if not chunk:
                        break
                    count += len(chunk)
                    total_bytes += len(chunk)
                    if total_bytes > 64 * 1024 * 1024:
                        return False
                    if count > 8 * 1024 * 1024:
                        return False
                    chunks.append(chunk)
                after = stat_fd(fd)
                stamp = tuple(getattr(stat, key) for key in ('st_dev', 'st_ino', 'st_mode', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))
                if stamp != tuple(getattr(after, key) for key in ('st_dev', 'st_ino', 'st_mode', 'st_size', 'st_mtime_ns', 'st_ctime_ns')):
                    return False
                physical.append((filename, stamp, hash_bytes(b''.join(chunks)).digest()))
            finally:
                close_fd(fd)
        # Native storage is read again after FD cleanup so last-reader mutations
        # cannot be adopted as a new baseline. Full deep primitive content is
        # compared; mutable objects are never compared through __eq__ callbacks.
        pending = [(tuple(envelopes), 0)]
        pin = []
        count = size = 0
        while pending:
            item, depth = pending.pop()
            count += 1
            if count > 32768 or depth > 64:
                return False
            kind = type(item)
            if (kind is str or kind is bytes):
                size += len(item)
                if size > 8 * 1024 * 1024:
                    return False
                pin.append((kind, item))
            elif item is None or (kind is bool or kind is int):
                pin.append((kind, item))
            elif kind is float:
                pin.append((kind, item.hex()))
            elif (kind is tuple or kind is list):
                children = tuple(item)
                if len(children) > 32768:
                    return False
                pin.append((kind, id(item) if kind is list else 0, len(children)))
                pending.extend((x, depth + 1) for x in reversed(children))
            elif kind is dict:
                copied = dict.copy(item)
                if len(copied) > 32768 or any(type(k) is not str for k in copied):
                    return False
                keys = sorted(copied)
                pin.append((dict, id(item), tuple(keys)))
                pending.extend((copied[k], depth + 1) for k in reversed(keys))
            elif (kind is set or kind is frozenset):
                if len(item) > 256 or any(type(x) is not str for x in item):
                    return False
                pin.append((kind, id(item), tuple(sorted(item))))
            elif kind is ref:
                pin.append((ref, id(item), id(item())))
            else:
                pin.append((id(kind), id(item)))
        observed = tuple(pin), tuple(physical)
        if phase == 0:
            original = observed
            lifetime = binding[6]
            if (not lifetime[0](receipt, context)
                    or not readers[2][0](value.outcome, value.acknowledgement, value.gap)
                    or not lifetime[0](receipt, context)):
                return False
        elif observed != original:
            return False
    # Final closed identity comparison follows every delegated reader RETURN.
    with binding[16]:
        return (type(_ISSUED) is dict and len(_ISSUED) <= 1024
                and all(type(k) is int for k in dict.copy(_ISSUED))
                and type(value) is binding[7] and all(binding[7].__dict__.get(name) is slot for name, slot in binding[8])
                and dict.get(_ISSUED, id(value)) is row
                and row[0]() is value and all(id(current) == expected for current, expected in zip(
                    (value.controller, value.unit_lease, value.origin, value.owner, value.outcome,
                     value.acknowledgement, value.ticket, value.pipeline, value.gap), row[1])))


def _consume_original_source_claim_input(value, pipeline, snapshot, transition, checkpoint, binding):
    """Validate outside locks, then atomically retain nonauthoritative run data."""
    frame = sys._getframe(1)
    parent = frame.f_back
    if (binding is None or frame.f_code is not binding[9] or parent is None
            or parent.f_code is not binding[0] or parent.f_globals is not binding[1]
            or frame.f_locals.get('self') is not pipeline
            or frame.f_locals.get('source_input') is not value
            or frame.f_locals.get('_sc_binding') is not binding
            or parent.f_locals.get('_source_claim_binding') is not binding):
        raise ValueError('source_claim_not_original_controller_consumption')
    if not (binding is not None and type(value) is binding[7]
            and OriginalSourceClaimInput is binding[7]
            and all(type(slot) is MemberDescriptorType and binding[7].__dict__.get(name) is slot
                    for name, slot in binding[8])) or value.pipeline is not pipeline:
        raise ValueError('source_claim_original_input_not_current')
    with binding[16]:
        if (type(_ISSUED) is not dict or len(_ISSUED) > 1024
                or any(type(key) is not int for key in dict.keys(dict.copy(_ISSUED)))):
            raise ValueError('source_claim_original_input_not_current')
        if type(_ISSUED) is not dict or len(_ISSUED) > 1024 or any(type(k) is not int for k in dict.copy(_ISSUED)):
            raise ValueError('source_claim_input_registry_changed')
        row = dict.get(_ISSUED, id(value))
    if (type(row) is not tuple or len(row) != 3 or type(row[0]) is not ref
            or type(row[1]) is not tuple or len(row[1]) != 9):
        raise ValueError('source_claim_original_input_not_current')
    if row[0]() is not value or any(
            id(current) != expected for current, expected in zip(
                (value.controller, value.unit_lease, value.origin, value.owner, value.outcome,
                 value.acknowledgement, value.ticket, value.pipeline, value.gap), row[1])):
        raise ValueError('source_claim_original_input_not_current')
    if not (binding is not None and type(value) is binding[7]
            and OriginalSourceClaimInput is binding[7]
            and all(type(slot) is MemberDescriptorType and binding[7].__dict__.get(name) is slot
                    for name, slot in binding[8])):
        raise ValueError('source_claim_original_input_not_current')
    readers = binding[2]
    if not all((type(profile[0]) is FunctionType and profile[0].__code__ is profile[1]
            and profile[0].__globals__ is profile[2] and profile[0].__defaults__ is profile[3]
            and profile[0].__kwdefaults__ is profile[4] and profile[0].__closure__ is profile[5]
            and len(profile[5] or ()) == len(profile[6])
            and all(cell.cell_contents is item for cell, item in zip(profile[5] or (), profile[6]))
            and type(profile[2]) is dict and all(type(k) is str for k in dict.copy(profile[2]))
            and dict.get(profile[2], profile[1].co_name) is profile[0]) for profile in readers):
        raise ValueError('source_claim_original_input_not_current')
    ticket = readers[0][0](value.outcome)
    if ticket is None or ticket is not value.ticket:
        raise ValueError('source_claim_original_input_not_current')
    receipt = readers[1][0](ticket, 'receipt')
    if type(receipt) is not binding[3]:
        raise ValueError('source_claim_original_input_not_current')
    raw = binding[4].__get__(receipt, binding[3])
    if (type(raw) is not dict or any(type(k) is not str for k in dict.copy(raw))
            or raw.get('runtime') is not value.controller
            or raw.get('unit_lease') is not value.unit_lease
            or raw.get('origin') is not value.origin or raw.get('owner') is not value.owner
            or value.unit_lease is None or type(value.pipeline) is not binding[5]):
        raise ValueError('source_claim_original_input_not_current')
    # Pipeline source and output must be this original controller's exact values;
    # an ACK for one run is never authority for another pipeline or every fact.
    pipeline_layout = next((row for row in binding[10] if row[0] is binding[5]), None)
    if pipeline_layout is None or pipeline_layout[2] is None:
        raise ValueError('source_claim_original_input_not_current')
    pipeline_data = GetSetDescriptorType.__get__(pipeline_layout[2], value.pipeline, binding[5])
    if type(pipeline_data) is not dict or any(type(k) is not str for k in dict.copy(pipeline_data)):
        raise ValueError('source_claim_original_input_not_current')
    path_type, path_mro, path_slot, path_classes = binding[17]
    if (path_type.__mro__ is not path_mro or type(path_slot) is not MemberDescriptorType
            or any(len(cls.__dict__) != len(items)
                or any(type(k) is not str for k in cls.__dict__)
                or any(cls.__dict__.get(name) is not member for name, member in items)
                for cls, items in path_classes)):
        raise ValueError('source_claim_original_input_not_current')
    # Read original C path slots only AFTER exact class admission. No instance
    # property, __fspath__, __str__ or equality method participates in this join.
    for pipeline_name, receipt_name in (('target_path', 'target_value'), ('out_dir', 'out_value')):
        actual_path = dict.get(pipeline_data, pipeline_name)
        expected_path = dict.get(raw, receipt_name)
        if type(actual_path) is not path_type or type(expected_path) is not path_type:
            raise ValueError('source_claim_original_input_not_current')
        actual_parts = MemberDescriptorType.__get__(path_slot, actual_path, path_type)
        expected_parts = MemberDescriptorType.__get__(path_slot, expected_path, path_type)
        if (type(actual_parts) is not list or type(expected_parts) is not list
                or len(actual_parts) > 512 or len(expected_parts) > 512
                or any(type(part) is not str for part in actual_parts)
                or any(type(part) is not str for part in expected_parts)
                or tuple(actual_parts) != tuple(expected_parts)):
            raise ValueError('source_claim_original_input_not_current')
    publication_lock = dict.get(pipeline_data, '_lock')
    publication_list = dict.get(pipeline_data, '_source_claim_publications')
    transition_list = dict.get(pipeline_data, '_source_claim_transitions')
    if (type(publication_lock) is not type(binding[16]) or type(publication_list) is not list
            or type(transition_list) is not list):
        raise ValueError('source_claim_original_input_not_current')
    if type(dict.get(raw, 'source')) is not binding[18][6]:
        raise ValueError('source_claim_not_original_source_family')
    context = raw.get('context')
    original = None
    files = None
    for phase in range(2):
        # No Python delegate follows the second pass. Native C storage and bounded
        # primitive traversal repeat AFTER the final lifetime/G delegate RETURN.
        if (binding is not _BINDING or type(binding[13]) is not dict
                or any(type(k) is not str for k in dict.copy(binding[13]))
                or binding[13].get('_SOURCE_CLAIM_CUSTODY') is not binding
                or _ISSUED is not binding[15] or _LOCK is not binding[16]):
            raise ValueError('source_claim_original_input_not_current')
        if GetSetDescriptorType.__get__(pipeline_layout[2], value.pipeline, binding[5]) is not pipeline_data:
            raise ValueError('source_claim_original_input_not_current')
        for profile in (*readers, *binding[11]):
            fn, code, namespace, defaults, keywords, closure, contents = profile
            if (type(fn) is not FunctionType or fn.__code__ is not code
                    or fn.__globals__ is not namespace or fn.__defaults__ is not defaults
                    or fn.__kwdefaults__ is not keywords or fn.__closure__ is not closure
                    or len(closure or ()) != len(contents)
                    or any(cell.cell_contents is not item for cell, item in zip(closure or (), contents))):
                raise ValueError('source_claim_original_input_not_current')
            if any(type(k) is not str for k in dict.copy(namespace)):
                raise ValueError('source_claim_original_input_not_current')
            owner = namespace if dict.get(namespace, code.co_name) is fn else None
            if owner is None and not any(cls.__dict__.get(code.co_name) is fn
                                         for cls, *_ in binding[10]):
                raise ValueError('source_claim_original_input_not_current')
        if any(type(namespace) is not dict
                or any(type(key) is not str for key in dict.copy(namespace))
                or dict.get(namespace, name) is not original_item
                for namespace, name, original_item in binding[18][1]):
            raise ValueError('source_claim_original_input_not_current')
        for name, state in binding[12]:
            if dict.get(binding[13], name) is not state:
                raise ValueError('source_claim_original_input_not_current')
        # Only the actual consumed envelope is read, never client state/secrets.
        roots = [receipt, value, value.outcome, value.acknowledgement, value.gap,
                 ticket, value.owner, value.unit_lease, context, dict.get(raw, 'config'), snapshot, transition]
        receipt_values = binding[4].__get__(receipt, binding[3])
        if type(receipt_values) is not dict or any(type(k) is not str for k in dict.copy(receipt_values)):
            raise ValueError('source_claim_original_input_not_current')
        for field in ('runtime', 'unit_lease', 'origin', 'owner', 'source', 'context'):
            roots.append(dict.get(receipt_values, field))
        # Capture field contents through original native descriptors, not current
        # properties. Opaque leaves retain identity only; they grant no evidence.
        envelopes = []
        if (path_type.__mro__ is not path_mro
                or any(len(cls.__dict__) != len(items)
                    or any(type(k) is not str for k in cls.__dict__)
                    or any(cls.__dict__.get(name) is not member for name, member in items)
                    for cls, items in path_classes)):
            raise ValueError('source_claim_original_input_not_current')
        for path_value in (dict.get(pipeline_data, 'target_path'), dict.get(pipeline_data, 'out_dir'),
                           dict.get(raw, 'target_value'), dict.get(raw, 'out_value')):
            if type(path_value) is not path_type:
                raise ValueError('source_claim_original_input_not_current')
            raw_parts = MemberDescriptorType.__get__(path_slot, path_value, path_type)
            if type(raw_parts) is not list or len(raw_parts) > 512 or any(type(part) is not str for part in raw_parts):
                raise ValueError('source_claim_original_input_not_current')
            envelopes.append(('native-path', id(path_value), tuple(raw_parts)))
        source_captures = []
        queue = list(roots)
        seen = set()
        while queue:
            child = queue.pop()
            if id(child) in seen:
                continue
            seen.add(id(child))
            if len(seen) > 512:
                raise ValueError('source_claim_original_input_not_current')
            layout = next((row for row in binding[10] if type(child) is row[0]), None)
            if layout is None:
                envelopes.append(child)
                continue
            cls, mro, dictionary, slots, names, cache = layout
            if (cls.__mro__ is not mro or len(cls.__dict__) != len(names)
                    or any(type(k) is not str for k in cls.__dict__)
                    or any(cls.__dict__.get(name) is not original_value for name, original_value in names)
                    or (cache is None and '__slotnames__' in cls.__dict__)
                    or (cache is not None and (type(cls.__dict__.get('__slotnames__')) is not list
                        or any(type(item) is not str for item in cls.__dict__['__slotnames__'])
                        or tuple(cls.__dict__['__slotnames__']) != cache))):
                raise ValueError('source_claim_original_input_not_current')
            values = []
            if dictionary is not None:
                data = GetSetDescriptorType.__get__(dictionary, child, cls)
                if type(data) is not dict or any(type(k) is not str for k in dict.copy(data)):
                    raise ValueError('source_claim_original_input_not_current')
                # Never recurse through whole runtime/config/pipeline objects.
                if child is value.controller:
                    owner_layout = binding[10][3]
                    if type(value.owner) is not owner_layout[0] or owner_layout[2] is None:
                        raise ValueError('source_claim_original_input_not_current')
                    owner_data = GetSetDescriptorType.__get__(owner_layout[2], value.owner, owner_layout[0])
                    if (type(owner_data) is not dict or any(type(key) is not str for key in dict.copy(owner_data))
                            or dict.get(data, '_assessment_owners') is not dict.get(owner_data, 'registry')):
                        raise ValueError('source_claim_original_input_not_current')
                    fields = ('_closed', '_assessment_owners', '_lock')
                elif type(child) is binding[10][4][0]:
                    # Occurrence maps are pinned by the owner block below;
                    # do not feed their tuple keys into the generic DATA pin.
                    fields = ('active', 'lock')
                    envelopes.append(('registry', id(child), id(data)))
                elif type(child) is binding[1]['OrchestratorConfig']:
                    fields = ('target_path', 'out_dir', 'llm_budget_client', '_verdicts_finalized')
                elif child is value.pipeline:
                    fields = ('target_path', 'out_dir', '_lock')
                else:
                    fields = tuple(dict.keys(dict.copy(data)))
                values.extend((name, dict.get(data, name)) for name in fields)
            values.extend((name, MemberDescriptorType.__get__(slot, child, cls)) for name, slot in slots)
            if type(child) is binding[18][7]:
                record = dict(values).get('values')
                if (type(record) is not tuple or len(record) != 9
                        or type(record[0]) is not tuple or len(record[0]) != 6
                        or type(record[1]) is not tuple or len(record[1]) != 6
                        or record[0][0] is not binding[10][5][0]
                        or record[1][0] is not binding[10][4][0]
                        or record[2] is not value.controller
                        or type(record[2]) is not binding[10][5][0]
                        or type(record[3]) is not binding[10][4][0]
                        or type(record[4]) is not set
                        or type(record[5]) is not dict or type(record[6]) is not dict):
                    raise ValueError('source_claim_original_input_not_current')
                runtime_data = GetSetDescriptorType.__get__(binding[10][5][2], record[2], binding[10][5][0])
                registry_data = GetSetDescriptorType.__get__(binding[10][4][2], record[3], binding[10][4][0])
                if (type(runtime_data) is not dict or type(registry_data) is not dict
                        or any(type(key) is not str for key in dict.copy(runtime_data))
                        or any(type(key) is not str for key in dict.copy(registry_data))
                        or dict.get(runtime_data, '_assessment_owners') is not record[3]
                        or dict.get(runtime_data, '_unknown_calls') is not record[4]
                        or dict.get(registry_data, 'primary_publications') is not record[5]
                        or dict.get(registry_data, 'published') is not record[6]
                        or dict.get(runtime_data, '_lock') is not record[7]
                        or dict.get(registry_data, 'lock') is not record[8]):
                    raise ValueError('source_claim_original_input_not_current')
                owner_layout = binding[10][3]
                if type(value.owner) is not owner_layout[0] or owner_layout[2] is None:
                    raise ValueError('source_claim_original_input_not_current')
                owner_data = GetSetDescriptorType.__get__(owner_layout[2], value.owner, owner_layout[0])
                if (type(owner_data) is not dict or any(type(key) is not str for key in dict.copy(owner_data))
                        or dict.get(owner_data, 'registry') is not record[3]):
                    raise ValueError('source_claim_original_input_not_current')
                occurrence = dict.get(owner_data, 'occurrence')
                if (type(occurrence) is not tuple or len(occurrence) != 3
                        or type(occurrence[0]) is not str or type(occurrence[1]) is not str
                        or type(occurrence[2]) is not int):
                    raise ValueError('source_claim_original_input_not_current')
                for container in (record[4], record[5], record[6]):
                    if len(container) > 65536:
                        raise ValueError('source_claim_original_input_not_current')
                    keys = tuple(set.__iter__(container)) if type(container) is set else tuple(dict.keys(dict.copy(container)))
                    if any(type(key) is not tuple or len(key) != 3 or type(key[0]) is not str
                           or type(key[1]) is not str or type(key[2]) is not int for key in keys):
                        raise ValueError('source_claim_original_input_not_current')
                unknown_current = set.__contains__(record[4], occurrence)
                if unknown_current:
                    raise ValueError('source_claim_original_input_not_current')
                publication = dict.get(record[5], occurrence)
                published = dict.get(record[6], occurrence)
                # Original G still authenticates this exact issued record. Only
                # the consumed occurrence enters the final DATA snapshot.
                values = [('values', (id(record), id(record[0]), record[0], id(record[1]), record[1],
                    id(record[2]), id(record[3]), id(runtime_data), id(registry_data), id(owner_data),
                    id(record[4]), unknown_current,
                    id(record[5]), id(publication), publication,
                    id(record[6]), id(published), published, id(record[7]), id(record[8])))]
                queue.extend((publication, published))
            envelopes.append((id(child), tuple(values)))
            if cls.__name__ == 'CapturedReviewInput' and cls.__module__ == 'core.audit.review_input_scope':
                source_captures.append((dict(values).get('root'), dict(values).get('file')))
            if child is value.owner:
                registry = dict(values).get('registry')
                if registry is None:
                    raise ValueError('source_claim_original_input_not_current')
                # Registry is native storage with only consumed occurrence rows.
                registry_layout = next((r for r in binding[10] if type(registry) is r[0]), None)
                if registry_layout is None or registry_layout[2] is None:
                    raise ValueError('source_claim_original_input_not_current')
                rdata = GetSetDescriptorType.__get__(registry_layout[2], registry, type(registry))
                if type(rdata) is not dict or any(type(k) is not str for k in dict.copy(rdata)):
                    raise ValueError('source_claim_original_input_not_current')
                occurrence = dict(values).get('occurrence')
                if type(occurrence) is not tuple or any((type(k) is not str and type(k) is not int) for k in occurrence):
                    raise ValueError('source_claim_original_input_not_current')
                for name in ('primary_publications', 'primary_completions', 'current'):
                    mapping = dict.get(rdata, name)
                    if type(mapping) is not dict or len(mapping) > 65536:
                        raise ValueError('source_claim_original_input_not_current')
                    keys = tuple(dict.keys(dict.copy(mapping)))
                    if any(type(k) is not tuple or any((type(v) is not str and type(v) is not int) for v in k) for k in keys):
                        raise ValueError('source_claim_original_input_not_current')
                    entry = dict.get(mapping, occurrence)
                    envelopes.append((name, id(mapping), id(entry)))
                    queue.append(entry)
                envelopes.append(('registry', id(registry), dict.get(rdata, 'active'), id(dict.get(rdata, 'lock'))))
            # Only explicitly enrolled envelope classes are followed. Primitive
            # containers are pinned below, and arbitrary objects stay opaque.
            for name, item in values:
                if name not in ('config', 'client', 'pipeline', 'runtime', 'registry', 'deliveries'):
                    if any(type(item) is row[0] for row in binding[10]):
                        queue.append(item)
                    elif (type(item) is tuple or type(item) is list) and len(item) <= 512:
                        queue.extend(x for x in item if any(type(x) is row[0] for row in binding[10]))
        for name, mapping in binding[12]:
            if name not in ('_TICKETS', '_COMMITS', '_DERIVED'):
                continue
            if type(mapping) is not dict or len(mapping) > 65536:
                raise ValueError('source_claim_original_input_not_current')
            keys = tuple(dict.keys(dict.copy(mapping)))
            if any(type(k) is not int for k in keys):
                raise ValueError('source_claim_original_input_not_current')
            for key in sorted(seen):
                g_row = dict.get(mapping, key)
                envelopes.append((name, id(mapping), key, id(g_row), g_row))
        # Bound the physical files to the actual original source capture, before
        # delegates, and reread the same names after them. No source is executed.
        if phase == 0:
            source = dict.get(receipt_values, 'source')
            source_layout = next((r for r in binding[10] if type(source) is r[0]), None)
            if source_layout is None or source_layout[2] is None:
                raise ValueError('source_claim_original_input_not_current')
            source_data = GetSetDescriptorType.__get__(source_layout[2], source, type(source))
            root, filename = dict.get(source_data, 'root'), dict.get(source_data, 'file')
            if type(filename) is not str or not filename or filename.startswith('/') or '..' in filename.split('/'):
                raise ValueError('source_claim_original_input_not_current')
            source_captures.append((root, filename))
            if len(source_captures) > 512:
                return False
            names = []
            for source_root, source_file in source_captures:
                if type(source_file) is not str or not source_file or source_file.startswith('/') or '..' in source_file.split('/'):
                    return False
                if type(source_root) is not path_type:
                    raise ValueError('source_claim_original_input_not_current')
                root_parts = MemberDescriptorType.__get__(path_slot, source_root, path_type)
                if (type(root_parts) is not list or len(root_parts) != 1
                        or type(root_parts[0]) is not str or not root_parts[0].startswith('/')):
                    raise ValueError('source_claim_original_input_not_current')
                names.append(root_parts[0].rstrip('/') + '/' + source_file)
            snapshot_layout = next((row for row in binding[10] if type(snapshot) is row[0]), None)
            if snapshot_layout is None or snapshot_layout[2] is None:
                raise ValueError('source_claim_snapshot_layout_changed')
            snapshot_data = GetSetDescriptorType.__get__(snapshot_layout[2], snapshot, snapshot_layout[0])
            if type(snapshot_data) is not dict or any(type(key) is not str for key in dict.copy(snapshot_data)):
                raise ValueError('source_claim_snapshot_dictionary_changed')
            facts = dict.get(snapshot_data, 'facts')
            if type(facts) is not tuple or len(facts) > 1024:
                raise ValueError('source_claim_snapshot_facts_changed')
            out_path = dict.get(pipeline_data, 'out_dir')
            if type(out_path) is not path_type:
                raise ValueError('source_claim_result_root_changed')
            out_parts = MemberDescriptorType.__get__(path_slot, out_path, path_type)
            if type(out_parts) is not list or len(out_parts) > 512 or any(type(part) is not str for part in out_parts):
                raise ValueError('source_claim_result_root_changed')
            out_name = ''
            for component in out_parts:
                if component.startswith('/'):
                    out_name = component
                elif out_name and not out_name.endswith('/'):
                    out_name += '/' + component
                else:
                    out_name += component
            if not out_name.startswith('/'):
                raise ValueError('source_claim_result_root_not_absolute')
            for fact in facts:
                fact_layout = next((row for row in binding[10] if type(fact) is row[0]), None)
                if fact_layout is None or fact_layout[2] is None:
                    raise ValueError('source_claim_fact_layout_changed')
                fact_data = GetSetDescriptorType.__get__(fact_layout[2], fact, fact_layout[0])
                if type(fact_data) is not dict or any(type(key) is not str for key in dict.copy(fact_data)):
                    raise ValueError('source_claim_fact_dictionary_changed')
                reference = dict.get(fact_data, 'raw_reference')
                if (type(reference) is not str or not reference.startswith('prepared-smt-results/')
                        or not reference.endswith('.json') or len(reference) != len('prepared-smt-results/') + 37
                        or any(char not in '0123456789abcdef' for char in reference[len('prepared-smt-results/'):-5])):
                    raise ValueError('source_claim_retained_result_reference_changed')
                names.append(out_name.rstrip('/') + '/' + reference)
            files = tuple(sorted(set(names)))
        physical = []
        total_bytes = 0
        open_fd, read_fd, stat_fd, close_fd, hash_bytes = binding[14]
        for filename in files:
            fd = open_fd(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
            try:
                stat = stat_fd(fd)
                if stat.st_mode & 0o170000 != 0o100000:
                    raise ValueError('source_claim_physical_input_not_regular')
                chunks = []
                count = 0
                while True:
                    chunk = read_fd(fd, 65536)
                    if not chunk:
                        break
                    count += len(chunk)
                    total_bytes += len(chunk)
                    if total_bytes > 64 * 1024 * 1024:
                        return False
                    if count > 8 * 1024 * 1024:
                        raise ValueError('source_claim_original_input_not_current')
                    chunks.append(chunk)
                after = stat_fd(fd)
                stamp = tuple(getattr(stat, key) for key in ('st_dev', 'st_ino', 'st_mode', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))
                if stamp != tuple(getattr(after, key) for key in ('st_dev', 'st_ino', 'st_mode', 'st_size', 'st_mtime_ns', 'st_ctime_ns')):
                    raise ValueError('source_claim_original_input_not_current')
                physical.append((filename, stamp, hash_bytes(b''.join(chunks)).digest()))
            finally:
                close_fd(fd)
        native_data = []
        for original_object in (value.origin, value.owner, value.outcome):
            original_layout = next((row for row in binding[10] if type(original_object) is row[0]), None)
            if original_layout is None or original_layout[2] is None:
                raise ValueError('source_claim_consumer_native_layout_changed')
            actual_dict = GetSetDescriptorType.__get__(original_layout[2], original_object, original_layout[0])
            if type(actual_dict) is not dict or any(type(key) is not str for key in dict.copy(actual_dict)):
                raise ValueError('source_claim_consumer_native_dictionary_changed')
            native_data.append(actual_dict)
        origin_data, owner_data, outcome_data = native_data
        review_data = dict.get(outcome_data, 'review_result')
        if type(review_data) is not dict or any(type(key) is not str for key in dict.copy(review_data)):
            raise ValueError('source_claim_consumer_native_history_changed')
        data_metadata = ((dict.get(origin_data, 'file'), dict.get(origin_data, 'function'), dict.get(origin_data, 'line_start')),
            dict.get(origin_data, 'source_identity'), dict.get(origin_data, 'pass_id'), dict.get(owner_data, 'pass_id'))
        data_value = (data_metadata, snapshot, dict.get(review_data, 'review_claims'), transition)
        layouts = binding[18][0]
        _primitives = binding[18][4]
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
        pending = [(False, (), data_value, 0)]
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
                    dto_data = CGetSet.__get__(dictionary, current, cls)
                    if CType(dto_data) is not CDict or CLen(dto_data) != CLen(names):
                        raise CError("source_claim_pin_data_dictionary")
                    pairs = CTuple(CDict.items(dto_data))
                    if CAny(CType(key) is not CStr for key, _ in pairs):
                        raise CError("source_claim_pin_foreign_key")
                    if CSet(key for key, _ in pairs) != CSet(names):
                        raise CError("source_claim_pin_data_fields")
                    closed = CDict(pairs)
                    rows = CTuple((name, closed[name]) for name in names)
                tokens.append((path, "dto", (index, names)))
            for name, child in CReversed(rows):
                pending.append((False, (*path, name), child, depth + 1))
        if CTuple(tokens) != checkpoint:
            raise CError('source_claim_transition_changed_after_final_delegate')

        # Native storage is read again after FD cleanup so last-reader mutations
        # cannot be adopted as a new baseline. Full deep primitive content is
        # compared; mutable objects are never compared through __eq__ callbacks.
        pending = [(tuple(envelopes), 0)]
        pin = []
        count = size = 0
        while pending:
            item, depth = pending.pop()
            count += 1
            if count > 32768 or depth > 64:
                raise ValueError('source_claim_original_input_not_current')
            kind = type(item)
            if (kind is str or kind is bytes):
                size += len(item)
                if size > 8 * 1024 * 1024:
                    raise ValueError('source_claim_original_input_not_current')
                pin.append((kind, item))
            elif item is None or (kind is bool or kind is int):
                pin.append((kind, item))
            elif kind is float:
                pin.append((kind, item.hex()))
            elif (kind is tuple or kind is list):
                children = tuple(item)
                if len(children) > 32768:
                    raise ValueError('source_claim_original_input_not_current')
                pin.append((kind, id(item) if kind is list else 0, len(children)))
                pending.extend((x, depth + 1) for x in reversed(children))
            elif kind is dict:
                copied = dict.copy(item)
                if len(copied) > 32768 or any(type(k) is not str for k in copied):
                    raise ValueError('source_claim_original_input_not_current')
                keys = sorted(copied)
                pin.append((dict, id(item), tuple(keys)))
                pending.extend((copied[k], depth + 1) for k in reversed(keys))
            elif (kind is set or kind is frozenset):
                if len(item) > 256 or any(type(x) is not str for x in item):
                    raise ValueError('source_claim_original_input_not_current')
                pin.append((kind, id(item), tuple(sorted(item))))
            elif kind is ref:
                pin.append((ref, id(item), id(item())))
            else:
                pin.append((id(kind), id(item)))
        observed = tuple(pin), tuple(physical)
        if phase == 0:
            original = observed
            lifetime = binding[6]
            if (not lifetime[0](receipt, context)
                    or not readers[2][0](value.outcome, value.acknowledgement, value.gap)
                    or not lifetime[0](receipt, context)):
                raise ValueError('source_claim_original_input_not_current')
        elif observed != original:
            raise ValueError('source_claim_original_input_not_current')

    # No Python validator/reader, file operation or serializer under these locks.
    publication_row = (value, snapshot)
    transition_row = (ref(value), transition)
    consumed_row = (row[0], row[1], True)
    with binding[16], publication_lock:
        if (type(_ISSUED) is not dict or _ISSUED is not binding[15]
                or len(_ISSUED) > 1024 or any(type(k) is not int for k in dict.copy(_ISSUED))
                or dict.get(_ISSUED, id(value)) is not row or row[0]() is not value
                or row[2] is not False
                or GetSetDescriptorType.__get__(pipeline_layout[2], pipeline, binding[5]) is not pipeline_data
                or dict.get(pipeline_data, '_lock') is not publication_lock
                or dict.get(pipeline_data, '_source_claim_publications') is not publication_list
                or dict.get(pipeline_data, '_source_claim_transitions') is not transition_list):
            raise ValueError('source_claim_ACK_input_already_consumed')
        publications = publication_list
        if (type(publications) is not list or len(publications) >= 1024
                or type(transition_list) is not list or len(transition_list) >= 1024):
            raise ValueError('source_claim_publication_budget')
        publication_count = len(publications)
        transition_count = len(transition_list)
        try:
            list.append(publications, publication_row)
            list.append(transition_list, transition_row)
            _ISSUED[id(value)] = consumed_row
        except BaseException:
            # Only undo this exact attempted append; never remove newer rows.
            if len(transition_list) == transition_count + 1 and transition_list[-1] is transition_row:
                list.pop(transition_list)
            if len(publications) == publication_count + 1 and publications[-1] is publication_row:
                list.pop(publications)
            raise


def _prepare_original_source_claim_material(outcome, ticket, binding, original_material):
    """Compute source-only DATA at the actual original pre-G processing seam."""
    if (binding is None or type(binding) is not tuple or len(binding) != 21
        or type(binding[13]) is not dict
        or any(type(_sc_key) is not str for _sc_key in dict.copy(binding[13]))
        or dict.get(binding[13], '_SOURCE_CLAIM_CUSTODY') is not binding
        or any(type(_sc_ns) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
            or dict.get(_sc_ns, _sc_name) is not _sc_original
            for _sc_ns, _sc_name, _sc_original in binding[18][1])
        or any(type(_sc_fn) is not FunctionType or _sc_fn.__code__ is not _sc_code
            or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
            or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
            or len(_sc_closure or ()) != len(_sc_contents)
            or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
            or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
            or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in binding[10]))
            for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
            in (*binding[2], *binding[11]))):
        raise ValueError('source_claim_pipeline_definition_changed')
    frame = sys._getframe(1)
    parent = frame.f_back
    if (frame.f_code is not binding[2][3][1] or frame.f_globals is not binding[13]
            or frame.f_locals.get('ticket') is not ticket or frame.f_locals.get('outcome') is not outcome
            or frame.f_locals.get('_sc_original_material') is not original_material
            or parent is None or parent.f_code is not binding[0] or parent.f_globals is not binding[1]
            or parent.f_locals.get('_source_claim_binding') is not binding):
        raise ValueError('source_claim_material_not_original_preseal')
    receipt = binding[2][1][0](ticket, 'receipt')
    if type(receipt) is not binding[3]:
        return None  # Native/binary and other receipt families are not admitted.

    def native_dictionary(child):
        row = next((row for row in binding[10] if type(child) is row[0]), None)
        if row is None or row[2] is None:
            raise ValueError('source_claim_material_native_layout_changed')
        data = GetSetDescriptorType.__get__(row[2], child, row[0])
        if type(data) is not dict or any(type(key) is not str for key in dict.copy(data)):
            raise ValueError('source_claim_material_native_dictionary_changed')
        return data

    receipt_data = native_dictionary(receipt)
    if type(dict.get(receipt_data, 'source')) is not binding[18][6]:
        return None
    config_data = native_dictionary(dict.get(receipt_data, 'config'))
    policy = dict.get(config_data, 'source_claim_material_policy')
    if type(policy) is not str or policy not in ('source-claim-material-v1', 'unresolved-v1'):
        raise ValueError('source_claim_material_policy_invalid')
    if policy == 'unresolved-v1':
        return None
    # Existing projection/retry/failure families keep their own immutable
    # material contract; no key stripping or generic currentness exemption.
    for name in ('postprocessing', 'generation_projection', 'past', 'failure'):
        if binding[2][1][0](ticket, name) is not None:
            return None
    pipeline = dict.get(config_data, 'prepared_claim_pipeline')
    if type(pipeline) is not binding[5]:
        return None
    pipeline_data = native_dictionary(pipeline)
    path_type, path_mro, path_slot, path_classes = binding[17]
    if (path_type.__mro__ is not path_mro or type(path_slot) is not MemberDescriptorType
            or any(len(cls.__dict__) != len(items)
                or any(type(key) is not str for key in cls.__dict__)
                or any(cls.__dict__.get(name) is not original for name, original in items)
                for cls, items in path_classes)):
        raise ValueError('source_claim_material_path_definition_changed')
    for pipeline_name, receipt_name in (('target_path', 'target_value'), ('out_dir', 'out_value')):
        actual = dict.get(pipeline_data, pipeline_name)
        expected = dict.get(receipt_data, receipt_name)
        if type(actual) is not path_type or type(expected) is not path_type:
            raise ValueError('source_claim_material_path_type_changed')
        actual_parts = MemberDescriptorType.__get__(path_slot, actual, path_type)
        expected_parts = MemberDescriptorType.__get__(path_slot, expected, path_type)
        if (type(actual_parts) is not list or type(expected_parts) is not list
                or len(actual_parts) > 512 or len(expected_parts) > 512
                or any(type(part) is not str for part in actual_parts)
                or any(type(part) is not str for part in expected_parts)):
            raise ValueError('source_claim_material_path_storage_changed')
        if tuple(actual_parts) != tuple(expected_parts):
            return None
    origin_data = native_dictionary(dict.get(receipt_data, 'origin'))
    owner_data = native_dictionary(dict.get(receipt_data, 'owner'))
    outcome_data = native_dictionary(outcome)
    review = dict.get(outcome_data, 'review_result')
    if type(review) is not dict or any(type(key) is not str for key in dict.copy(review)):
        raise ValueError('source_claim_material_review_shape')
    history = dict.get(review, 'review_claims')
    if type(history) is not dict:
        return None
    if any(type(key) is not str for key in dict.copy(history)):
        raise ValueError('source_claim_material_history_shape')
    historical_review = dict.get(history, 'review')
    if type(historical_review) is not dict or any(type(key) is not str for key in dict.copy(historical_review)):
        return None
    historical_origin = dict.get(historical_review, 'origin')
    if type(historical_origin) is not dict or any(type(key) is not str for key in dict.copy(historical_origin)):
        return None
    if 'source_claim_material' in history:
        raise ValueError('source_claim_material_not_original_first_projection')
    metadata = ((dict.get(origin_data, 'file'), dict.get(origin_data, 'function'), dict.get(origin_data, 'line_start')),
        dict.get(origin_data, 'source_identity'), dict.get(origin_data, 'pass_id'), dict.get(owner_data, 'pass_id'))
    if dict.get(pipeline_data, 'target_path') is None or dict.get(pipeline_data, 'out_dir') is None:
        return None
    if not binding[6][0](receipt, dict.get(receipt_data, 'context')):
        raise ValueError('source_claim_material_original_lifetime_unavailable')
    if (binding is None or type(binding) is not tuple or len(binding) != 21
        or type(binding[13]) is not dict
        or any(type(_sc_key) is not str for _sc_key in dict.copy(binding[13]))
        or dict.get(binding[13], '_SOURCE_CLAIM_CUSTODY') is not binding
        or any(type(_sc_ns) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
            or dict.get(_sc_ns, _sc_name) is not _sc_original
            for _sc_ns, _sc_name, _sc_original in binding[18][1])
        or any(type(_sc_fn) is not FunctionType or _sc_fn.__code__ is not _sc_code
            or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
            or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
            or len(_sc_closure or ()) != len(_sc_contents)
            or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
            or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
            or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in binding[10]))
            for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
            in (*binding[2], *binding[11]))):
        raise ValueError('source_claim_pipeline_definition_changed')
    if (binding is None or type(binding) is not tuple or len(binding) != 21
        or type(binding[13]) is not dict
        or any(type(_sc_key) is not str for _sc_key in dict.copy(binding[13]))
        or dict.get(binding[13], '_SOURCE_CLAIM_CUSTODY') is not binding
        or any(type(_sc_ns) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
            or dict.get(_sc_ns, _sc_name) is not _sc_original
            for _sc_ns, _sc_name, _sc_original in binding[18][1])
        or any(type(_sc_fn) is not FunctionType or _sc_fn.__code__ is not _sc_code
            or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
            or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
            or len(_sc_closure or ()) != len(_sc_contents)
            or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
            or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
            or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in binding[10]))
            for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
            in (*binding[2], *binding[11]))):
        raise ValueError('source_claim_pipeline_definition_changed')
    try:
        snapshot = binding[11][7][0](pipeline)
        if (binding is None or type(binding) is not tuple or len(binding) != 21
            or type(binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(binding[13]))
            or dict.get(binding[13], '_SOURCE_CLAIM_CUSTODY') is not binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in binding[18][1])
            or any(type(_sc_fn) is not FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*binding[2], *binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        before = binding[18][3]((metadata, snapshot, review), binding[18][0])
        if (binding is None or type(binding) is not tuple or len(binding) != 21
            or type(binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(binding[13]))
            or dict.get(binding[13], '_SOURCE_CLAIM_CUSTODY') is not binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in binding[18][1])
            or any(type(_sc_fn) is not FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*binding[2], *binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        transition = binding[18][2](snapshot, history, occurrence=metadata[0], source=metadata[1],
            origin_pass_id=metadata[2], owner_pass_id=metadata[3])
        if (binding is None or type(binding) is not tuple or len(binding) != 21
            or type(binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(binding[13]))
            or dict.get(binding[13], '_SOURCE_CLAIM_CUSTODY') is not binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in binding[18][1])
            or any(type(_sc_fn) is not FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*binding[2], *binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        after = binding[18][3]((metadata, snapshot, review), binding[18][0])
        if before != after:
            raise ValueError('source_claim_material_inputs_changed_after_reduction')
        if (binding is None or type(binding) is not tuple or len(binding) != 21
            or type(binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(binding[13]))
            or dict.get(binding[13], '_SOURCE_CLAIM_CUSTODY') is not binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in binding[18][1])
            or any(type(_sc_fn) is not FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*binding[2], *binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        try:
            projected = binding[18][5](history, transition)
        except ValueError as error:
            args = BaseException.args.__get__(error, ValueError)
            if (type(args) is tuple and len(args) == 1 and type(args[0]) is str
                    and args[0] in ('source_claim_material_contributor_unmapped',
                        'source_claim_material_reference_ambiguous', 'source_claim_material_history_byte_bound',
                        'source_claim_material_origin_mismatch')):
                return None
            raise
        if (binding is None or type(binding) is not tuple or len(binding) != 21
            or type(binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(binding[13]))
            or dict.get(binding[13], '_SOURCE_CLAIM_CUSTODY') is not binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in binding[18][1])
            or any(type(_sc_fn) is not FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*binding[2], *binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        transition_pin = binding[18][3](transition, binding[18][0])
        if (binding is None or type(binding) is not tuple or len(binding) != 21
            or type(binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(binding[13]))
            or dict.get(binding[13], '_SOURCE_CLAIM_CUSTODY') is not binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in binding[18][1])
            or any(type(_sc_fn) is not FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*binding[2], *binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        projected_pin = binding[18][3](projected, binding[18][0])
        if (binding is None or type(binding) is not tuple or len(binding) != 21
            or type(binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(binding[13]))
            or dict.get(binding[13], '_SOURCE_CLAIM_CUSTODY') is not binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in binding[18][1])
            or any(type(_sc_fn) is not FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*binding[2], *binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        repeated = binding[18][5](history, transition)
        if (binding is None or type(binding) is not tuple or len(binding) != 21
            or type(binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(binding[13]))
            or dict.get(binding[13], '_SOURCE_CLAIM_CUSTODY') is not binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in binding[18][1])
            or any(type(_sc_fn) is not FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*binding[2], *binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        repeated_pin = binding[18][3](repeated, binding[18][0])
        if projected_pin != repeated_pin:
            raise ValueError('source_claim_material_projection_changed')
        if (binding is None or type(binding) is not tuple or len(binding) != 21
            or type(binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(binding[13]))
            or dict.get(binding[13], '_SOURCE_CLAIM_CUSTODY') is not binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in binding[18][1])
            or any(type(_sc_fn) is not FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*binding[2], *binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        refreshed = binding[11][7][0](pipeline)
        if (binding is None or type(binding) is not tuple or len(binding) != 21
            or type(binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(binding[13]))
            or dict.get(binding[13], '_SOURCE_CLAIM_CUSTODY') is not binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in binding[18][1])
            or any(type(_sc_fn) is not FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*binding[2], *binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        refreshed_pin = binding[18][3]((metadata, refreshed, review), binding[18][0])
        if refreshed_pin != before:
            raise ValueError('source_claim_material_current_facts_changed')
        if (binding is None or type(binding) is not tuple or len(binding) != 21
            or type(binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(binding[13]))
            or dict.get(binding[13], '_SOURCE_CLAIM_CUSTODY') is not binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in binding[18][1])
            or any(type(_sc_fn) is not FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*binding[2], *binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        if not binding[6][0](receipt, dict.get(receipt_data, 'context')):
            raise ValueError('source_claim_material_original_lifetime_changed')
        if (binding is None or type(binding) is not tuple or len(binding) != 21
            or type(binding[13]) is not dict
            or any(type(_sc_key) is not str for _sc_key in dict.copy(binding[13]))
            or dict.get(binding[13], '_SOURCE_CLAIM_CUSTODY') is not binding
            or any(type(_sc_ns) is not dict
                or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_ns))
                or dict.get(_sc_ns, _sc_name) is not _sc_original
                for _sc_ns, _sc_name, _sc_original in binding[18][1])
            or any(type(_sc_fn) is not FunctionType or _sc_fn.__code__ is not _sc_code
                or _sc_fn.__globals__ is not _sc_globals or _sc_fn.__defaults__ is not _sc_defaults
                or _sc_fn.__kwdefaults__ is not _sc_keywords or _sc_fn.__closure__ is not _sc_closure
                or len(_sc_closure or ()) != len(_sc_contents)
                or any(_sc_cell.cell_contents is not _sc_item for _sc_cell, _sc_item in zip(_sc_closure or (), _sc_contents))
                or type(_sc_globals) is not dict or any(type(_sc_key) is not str for _sc_key in dict.copy(_sc_globals))
                or not (dict.get(_sc_globals, _sc_code.co_name) is _sc_fn
                    or any(_sc_cls.__dict__.get(_sc_code.co_name) is _sc_fn for _sc_cls, *_ in binding[10]))
                for _sc_fn, _sc_code, _sc_globals, _sc_defaults, _sc_keywords, _sc_closure, _sc_contents
                in (*binding[2], *binding[11]))):
            raise ValueError('source_claim_pipeline_definition_changed')
        if not binding[2][5][0](outcome, original_material):
            raise ValueError('source_claim_material_original_outcome_changed')
        # Expected immutable pins predate the final refresh delegate. Never bless
        # freshly mutated view/transition as an after-return baseline.
        expected = (((), 'tuple', 5), *before[1:],
            *((((3, *path), tag, data)) for path, tag, data in transition_pin),
            *((((4, *path), tag, data)) for path, tag, data in projected_pin))
        return (review, projected, metadata, snapshot, transition, expected, original_material)
    except (ValueError, UnicodeEncodeError) as error:
        args = BaseException.args.__get__(error, type(error))
        if type(error) is UnicodeEncodeError:
            return None
        if (type(args) is tuple and len(args) == 1 and type(args[0]) is str
                and args[0] in ('source_claim_pin_text_bound', 'source_claim_pin_bound',
                    'source_claim_pin_container_bound', 'source_claim_pin_integer_bound')):
            return None
        raise

def _capture_original_source_claim_input(outcome, acknowledgement, gap, pipeline):
    """Called only by the actual original initial source controller after ACK."""
    caller = sys._getframe(1)
    binding = caller.f_locals.get('_source_claim_binding')
    if binding is None or caller.f_code is not binding[0] or caller.f_globals is not binding[1]:
        raise ValueError('source_claim_not_original_processing_return')
    _, _, readers, receipt_type, dictionary, pipeline_type, lifetime, input_type, descriptors, record_code = binding[:10]
    if pipeline is None:
        return None
    if type(pipeline) is not pipeline_type or not all((type(p[0]) is FunctionType and p[0].__code__ is p[1]
            and p[0].__globals__ is p[2] and p[0].__defaults__ is p[3]
            and p[0].__kwdefaults__ is p[4] and p[0].__closure__ is p[5]
            and len(p[5] or ()) == len(p[6])
            and all(cell.cell_contents is item for cell, item in zip(p[5] or (), p[6]))
            and type(p[2]) is dict and all(type(k) is str for k in dict.copy(p[2]))
            and dict.get(p[2], p[1].co_name) is p[0]) for p in readers):
        raise ValueError('source_claim_original_binding_changed')
    ticket = readers[0][0](outcome)
    if ticket is None:
        return None  # Existing ungoverned/caller-managed families gain no capability.
    receipt = readers[1][0](ticket, 'receipt')
    if type(receipt) is not receipt_type:
        return None  # Native/binary receipt families are explicitly out of scope.
    if readers[1][0](ticket, 'past') is not None:
        return None  # As before the publication, a reused answer gets no claim record of its own.
    raw = dictionary.__get__(receipt, receipt_type)
    if type(raw) is not dict or any(type(key) is not str for key in dict.keys(dict.copy(raw))):
        raise ValueError('source_claim_receipt_storage_changed')
    if type(dict.get(raw, 'source')) is not binding[18][6]:
        return None
    value = object.__new__(input_type)
    values = (raw.get('runtime'), raw.get('unit_lease'), raw.get('origin'), raw.get('owner'),
              outcome, acknowledgement, ticket, pipeline, gap)
    for (_name, descriptor), child in zip(descriptors, values):
        if type(descriptor) is not MemberDescriptorType:
            raise ValueError('source_claim_input_layout_changed')
        MemberDescriptorType.__set__(descriptor, value, child)
    if not all((type(profile[0]) is FunctionType and profile[0].__code__ is profile[1]
            and profile[0].__globals__ is profile[2] and profile[0].__defaults__ is profile[3]
            and profile[0].__kwdefaults__ is profile[4] and profile[0].__closure__ is profile[5]
            and len(profile[5] or ()) == len(profile[6])
            and all(cell.cell_contents is item for cell, item in zip(profile[5] or (), profile[6]))
            and type(profile[2]) is dict and all(type(k) is str for k in dict.copy(profile[2]))
            and dict.get(profile[2], profile[1].co_name) is profile[0]) for profile in binding[11][:6]):
        raise ValueError('source_claim_own_reader_changed')
    if not binding[11][3][0](value, binding):
        raise ValueError('source_claim_original_ACK_not_current')
    identities = (value.controller, value.unit_lease, value.origin, value.owner, outcome,
                  acknowledgement, ticket, pipeline, gap)
    key = id(value)

    original_registry = binding[15]
    original_lock = binding[16]

    def gone(weak):
        with original_lock:
            if (_ISSUED is not original_registry or type(_ISSUED) is not dict
                    or len(_ISSUED) > 1024 or any(type(k) is not int for k in dict.copy(_ISSUED))):
                return
            row = dict.get(_ISSUED, key)
            if row is not None and row[0] is weak:
                _ISSUED.pop(key, None)

    with binding[16]:
        if (type(_ISSUED) is not dict or len(_ISSUED) >= 1024
                or any(type(item) is not int for item in dict.keys(dict.copy(_ISSUED)))):
            raise ValueError('source_claim_input_budget')
        _ISSUED[key] = (ref(value, gone), tuple(id(item) for item in identities), False)
    return value
