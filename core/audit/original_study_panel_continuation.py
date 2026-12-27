"""Exact source-study selection for the original context-panel transaction.

This module issues no owner, receipt, lease, completion or publication. The
original registered continuation producer retains native/G/CAS/close custody.
A study packet receives its own generation kind and signed disposition, while
using that same original physical transaction instead of a copied panel DTO.
"""
from types import FunctionType, GetSetDescriptorType
import sys

from . import ordinary_primary_publication as g
from .review_cycle import KnowledgeContinuation, KnowledgeCycle
from core.concepts.subject_study import SubjectExplanation
from core.language_reference.resolver import ReferenceAnswer
from .study_job_ledger import SourceDispatchLedger, SemanticStudyJobLedger

_LAYOUTS = None


def packet_family(packet):
    """Select disjoint original caller or source-study packet material."""
    if type(packet) is not KnowledgeContinuation:
        return None
    if any(type(value) is not tuple for value in (
            packet.references, packet.explanations, packet.caller_contexts,
            packet.external_context_ids)):
        return None
    if packet.external_context_ids:
        return None
    if packet.caller_contexts and not packet.explanations and not packet.references:
        return 'caller-panel-continuation'
    if not packet.explanations and not packet.references:
        return None
    identifiers = []
    for answer in packet.references:
        if (type(answer) is not ReferenceAnswer or type(answer.request_id) is not str
                or not answer.request_id or answer.request_id in identifiers):
            return None
        identifiers.append(answer.request_id)
    for answer in packet.explanations:
        if (type(answer) is not SubjectExplanation
                or type(answer.request_id) is not str or not answer.request_id
                or answer.request_id in identifiers
                or answer.status not in ('answered', 'partial')
                or not answer.materials or not answer.inputs):
            return None
        identifiers.append(answer.request_id)
    return 'study-panel-continuation'


def _read_policy_fields(obj, layout):
    """Only this family's authentic inherited semantic dictionary needs this path."""
    if _LAYOUTS is None or layout is not _LAYOUTS[4]:
        return g._read_g_fields(obj, layout)
    cls, names, mro, dictionary, slots, observed = layout
    if (type(obj) is not cls or cls is not SemanticStudyJobLedger
            or type.__getattribute__(cls, '__mro__') is not mro
            or len(mro) != 3 or mro[1] is not SourceDispatchLedger
            or type(dictionary) is not GetSetDescriptorType
            or (dictionary.__objclass__ is not mro[1]
                and not (dictionary.__objclass__ is object
                    and type.__getattribute__(mro[1],'__dict__').get('__dict__') is dictionary))
            or dictionary.__name__ != '__dict__' or slots is not None
            or names != ('_job_call_limit',)):
        raise ValueError('original_study_panel_semantic_layout_changed')
    absent = g._read_g_fields.__globals__['_ABSENT']
    for base, name, original in observed:
        namespace = type.__getattribute__(base, '__dict__')
        if (any(type(key) is not str for key in namespace)
                or namespace.get(name, absent) is not original):
            raise ValueError('original_study_panel_semantic_layout_changed')
    raw = GetSetDescriptorType.__get__(dictionary, obj, cls)
    if (type(raw) is not dict or len(raw) > 512
            or not frozenset(map(id,map(type,dict.keys(raw)))).issubset((id(str),))):
        raise ValueError('original_study_panel_semantic_dictionary_changed')
    value = dict.get(raw, '_job_call_limit', absent)
    if type(value) is not int or value <= 0:
        raise ValueError('original_study_panel_semantic_ceiling_changed')
    return {'_job_call_limit': value}


def _capture_policy_views(runtime, config, cycle):
    """Read original C layouts; physical custody exists with either cap mode.

    Returned views are retained in allocator issuance and repeated by the
    original reservation/currentness and final publication CAS. No ledger is
    created, renewed, replaced, released or inferred from optional policy.
    """
    if _LAYOUTS is None:
        raise ValueError('original_study_panel_policy_not_sealed')
    runtime_layout, config_layout, cycle_layout, physical_layout, semantic_layout = _LAYOUTS
    runtime_values = g._read_g_fields(runtime, runtime_layout)
    config_values = g._read_g_fields(config, config_layout)
    cycle_values = g._read_g_fields(cycle, cycle_layout)
    cap = config_values['study_job_call_limit']
    unit_cap=config_values['unit_model_call_limit']
    if type(unit_cap) is not int or unit_cap<=0 or cycle_values['max_model_calls']!=unit_cap:
        raise ValueError('original_study_panel_unit_policy_changed')
    if cap is not None and (type(cap) is not int or cap <= 0):
        raise ValueError('original_study_panel_semantic_policy_shape')
    if type(runtime_values['_ordinary_dispatch_custody']) is not SourceDispatchLedger:
        raise ValueError('original_study_panel_physical_dispatch_required')
    semantic = runtime_values['_study_jobs']
    if ((cap is None and semantic is not None)
            or (cap is not None and type(semantic) is not SemanticStudyJobLedger)):
        raise ValueError('original_study_panel_semantic_policy_identity')
    physical=runtime_values['_ordinary_dispatch_custody']
    physical_values=g._read_g_fields(physical,physical_layout)
    if physical_values['_job_call_limit'] is not None:
        raise ValueError('original_study_panel_physical_ceiling_changed')
    ledger_views=[(physical,physical_layout,physical_values)]
    if semantic is not None:
        semantic_values=_read_policy_fields(semantic,semantic_layout)
        if semantic_values['_job_call_limit'] != cap:
            raise ValueError('original_study_panel_semantic_ceiling_changed')
        ledger_views.append((semantic,semantic_layout,semantic_values))
    if (type(cycle_values['max_model_calls']) is not int
            or cycle_values['max_model_calls'] < 2
            or type(cycle_values['max_continuations']) is not int
            or cycle_values['max_continuations'] < 1):
        raise ValueError('original_study_panel_reserved_width_policy')
    return tuple((obj, layout, tuple((name, values[name]) for name in layout[1]))
        for obj, layout, values in ((runtime, runtime_layout, runtime_values),
            (config, config_layout, config_values), (cycle, cycle_layout, cycle_values), *ledger_views))


def seal_original_study_panel_policy(runtime_type, config_type):
    """Definition epoch only, called by the original shared producer sealer."""
    global _LAYOUTS
    frame = sys._getframe(1)
    module = sys.modules.get('core.audit.original_caller_panel_continuation')
    if (module is None or frame.f_globals is not vars(module)
            or frame.f_code is not vars(module)['seal_original_caller_panel'].__code__
            or _LAYOUTS is not None):
        raise ValueError('original_study_panel_policy_not_original_definition')
    physical_layout = g._capture_g_layout(SourceDispatchLedger, ('_job_call_limit',))
    semantic_empty = g._capture_g_layout(SemanticStudyJobLedger, ())
    semantic_cls, _, semantic_mro, semantic_dictionary, _, semantic_observed = semantic_empty
    dictionary = physical_layout[3]
    if (semantic_dictionary is not dictionary
            or (type.__getattribute__(semantic_cls,'__dict__').get('__dict__') is not None
                and not (type(dictionary) is GetSetDescriptorType
                    and dictionary.__objclass__ is object
                    and type.__getattribute__(semantic_cls,'__dict__').get('__dict__') is dictionary)) or len(semantic_mro) != 3
            or semantic_mro[1] is not SourceDispatchLedger
            or type(dictionary) is not GetSetDescriptorType
            or (dictionary.__objclass__ is not SourceDispatchLedger
                and not (dictionary.__objclass__ is object
                    and type.__getattribute__(SourceDispatchLedger,'__dict__').get('__dict__') is dictionary))
            or dictionary.__name__ != '__dict__'):
        raise ValueError('original_study_panel_semantic_inheritance_changed')
    absent = g._read_g_fields.__globals__['_ABSENT']
    inherited_observed = tuple((base, name, type.__getattribute__(base, '__dict__').get(name, absent))
        for base in semantic_mro for name in ('_job_call_limit', '__dict__'))
    semantic_layout = (semantic_cls, ('_job_call_limit',), semantic_mro,
        dictionary, None, (*semantic_observed, *inherited_observed))
    _LAYOUTS = (
        g._capture_g_layout(runtime_type, ('deadline', '_accounting_config',
            '_ordinary_dispatch_custody', '_study_jobs', 'bindings')),
        g._capture_g_layout(config_type, ('study_job_call_limit','unit_model_call_limit')),
        g._capture_g_layout(KnowledgeCycle, ('deadline', 'max_model_calls',
            'max_continuations', 'origin','started')),
        physical_layout,
        semantic_layout,
    )
    result = []
    for name in ('packet_family', '_capture_policy_views', '_raise_study_terminal', '_read_policy_fields'):
        function = globals()[name]
        if type(function) is not FunctionType:
            raise ValueError('original_study_panel_policy_function')
        result.append((globals(), name, function, function.__code__,
            function.__defaults__, function.__kwdefaults__))
    return tuple(result)


def _raise_study_terminal(error):
    """Use the maintained structural classifier, never model text alone.

    Task-admission and JSON/schema barriers in that classifier remain intact.
    OSError wrappers preserve their actual causal terminal marker; the executor
    requires a RuntimeError-derived terminal, as in the original study design.
    """
    from core.llm.budget_errors import LLMBudgetExceededError, is_budget_exceeded_error
    if is_budget_exceeded_error(error):
        if isinstance(error, RuntimeError):
            raise error
        raise LLMBudgetExceededError('Original study panel governed stop') from error
