"""SOURCE CANDIDATE: normal original runtime bootstrap and advisory task preparation.

No historical origin/request/lease enters a live owner registry. A saved occurrence
can only select a fresh existing checklist row for the unchanged normal TaskGraph.
"""
from types import FunctionType as _BinaryFunctionType, ModuleType as _BinaryModuleType
from .binary_endpoint_registry import SEALED_CHECKER as _BINARY_CHECKER_BINDING, SEALED_ACCESSOR as _BINARY_ACCESSOR_BINDING, PEERS as _BINARY_ENDPOINT_PEERS


from pathlib import Path

from threading import RLock

from weakref import WeakKeyDictionary

from . import knowledge_checkpoint as data

_NORMAL = WeakKeyDictionary()  # type: WeakKeyDictionary[object, dict[str, object]]

_REGISTRATIONS = WeakKeyDictionary()  # type: WeakKeyDictionary[object, dict[int, tuple[object, tuple[str, int]]]]

_SCOPED_DISPATCHES = WeakKeyDictionary()  # type: WeakKeyDictionary[object, dict[int, dict[str, object]]]

_SOURCE_RETURNS = WeakKeyDictionary()  # type: WeakKeyDictionary[object, dict[tuple[int, int], dict[str, object]]]

_ANSWER_DISPATCHES = WeakKeyDictionary()  # type: WeakKeyDictionary[object, dict[int, dict[str, object]]]

_LOCK = RLock()

def _frontier(config):
    from .attempt_reservations import AttemptReservations
    store=getattr(config.llm_budget_client,"_attempt_reservation_store",None)
    identity=_identity(config)
    if (type(store) is not AttemptReservations or store.out_dir!=Path(config.out_dir).resolve()
            or store.identity!={k:identity[k] for k in data._IDENTITY_KEYS} or store.gap):
        raise ValueError("resume_current_original_accounting_unavailable")
    with store._lock:
        # Only a call left open by an earlier, ended segment may stay unknown;
        # its full reservation remains held against the limit.
        if store.open_calls():
            raise ValueError("resume_prior_attempt_settlement_unknown")
    return store

def _identity(config):
    from core.run.metadata import load_run_metadata
    from core.run.report_identity import valid_identity

    metadata = load_run_metadata(Path(config.out_dir))
    value = metadata.get("reporting_identity") if type(metadata) is dict else None
    if not valid_identity(value):
        raise ValueError("resume_lifecycle_identity_unavailable")
    return value

def _bounded_advisory_tree(value):
    nodes, characters = 0, 0
    pending = [(value, 0)]
    while pending:
        current, depth = pending.pop()
        nodes += 1
        if nodes > 4096 or depth > 16:
            raise ValueError("resume_original_reference_tree_budget")
        if type(current) is str:
            characters += len(current)
            if characters > 32768:
                raise ValueError("resume_original_reference_text_budget")
        elif type(current) is dict:
            if len(current) > 256 or any(type(key) is not str for key in current):
                raise ValueError("resume_original_reference_mapping_budget")
            pending.extend((item, depth + 1) for pair in current.items() for item in pair)
        elif type(current) in (list, tuple):
            if len(current) > 256:
                raise ValueError("resume_original_reference_sequence_budget")
            pending.extend((item, depth + 1) for item in current)
        elif current is not None and type(current) not in (bool, int):
            raise ValueError("resume_original_reference_shape_unavailable")

# Explicit policy selection only; never inferred from missing files or errors.
_FULL_POLICY_DOMAIN = "full-v1"
_CORE_POLICY_DOMAIN = "bc63-core-v1"
_FULL_POLICY_NAMES = ('core/audit/knowledge_requests.py', 'core/audit/review_cycle.py', 'core/audit/study_job_ledger.py', 'core/audit/knowledge_runtime.py', 'core/audit/knowledge_resume_journal.py', 'core/audit/knowledge_resume_event_storage.py', 'core/audit/knowledge_resume_runtime_hooks.py', 'core/audit/knowledge_resume_normal.py', 'core/audit/knowledge_calls.py', 'core/audit/knowledge_resume_auxiliary.py', 'core/audit/actual_review_return.py', 'core/audit/panel_review_ownership.py', 'core/audit/assessment_publication.py', 'core/audit/knowledge_checkpoint_mode.py', 'core/llm/client.py', 'core/llm/prepared_admission.py')
_CORE_REQUIRED_POLICY_NAMES = ('core/atomic_fs/__init__.py', 'core/atomic_fs/directory.py', 'core/atomic_fs/fs_lock.py', 'core/audit/accounting_readiness.py', 'core/audit/assessment_publication.py', 'core/audit/attempt_reservations.py', 'core/audit/constructor_definition_input.py', 'core/audit/context.py', 'core/audit/cost_tracker.py', 'core/audit/knowledge_calls.py', 'core/audit/knowledge_checkpoint.py', 'core/audit/knowledge_checkpoint_mode.py', 'core/audit/knowledge_requests.py', 'core/audit/knowledge_resume_auxiliary.py', 'core/audit/knowledge_resume_event_storage.py', 'core/audit/knowledge_resume_journal.py', 'core/audit/knowledge_resume_normal.py', 'core/audit/knowledge_resume_runtime_hooks.py', 'core/audit/knowledge_resume_work_observations.py', 'core/audit/knowledge_runtime.py', 'core/audit/knowledge_study.py', 'core/audit/llm_review.py', 'core/audit/orchestrator.py', 'core/audit/pipeline.py', 'core/audit/primary_review_input.py', 'core/audit/ordinary_primary_native.py', 'core/audit/evidence_grade.py', 'core/audit/python_definition_effects.py', 'core/audit/record.py', 'core/audit/refutation_source.py', 'core/audit/review_cycle.py', 'core/audit/review_input_scope.py', 'core/audit/review_resources.py', 'core/audit/run_lock.py', 'core/audit/study_inputs.py', 'core/audit/study_job_ledger.py', 'core/concepts/study.py', 'core/concepts/subject_study.py', 'core/coverage/journal_mac.py', 'core/hash/__init__.py', 'core/hash/text.py', 'core/json/__init__.py', 'core/json/bounded.py', 'core/json/jsonl.py', 'core/json/utils.py', 'core/language_reference/__init__.py', 'core/language_reference/c_integer.py', 'core/language_reference/python_library.py', 'core/language_reference/security_notes.py', 'core/language_reference/resolver.py', 'core/llm/budget_errors.py', 'core/llm/catalog.py', 'core/llm/cc_adapter.py', 'core/llm/client.py', 'core/llm/coerce.py', 'core/llm/concurrency.py', 'core/llm/config.py', 'core/llm/detection.py', 'core/llm/http_pool.py', 'core/llm/model_capabilities.py', 'core/llm/prepared_admission.py', 'core/llm/prepared_budget.py', 'core/llm/providers.py', 'core/llm/response_validation.py', 'core/llm/telemetry.py', 'core/llm/tool_use/types.py', 'core/llm/transcript.py', 'core/logging/__init__.py', 'core/project/sessions.py', 'core/run/metadata.py', 'core/run/report_identity.py', 'core/run/resume.py', 'core/security/file_policy.py', 'core/security/mac_key.py', 'core/source/__init__.py', 'core/source/beneath.py', 'core/source/streams.py', 'pyproject.toml', 'uv.lock', 'core/audit/original_glance_members.py', 'core/audit/original_member_admission.py', 'core/audit/knowledge_resume_batch_attempts.py', 'core/audit/batch_glance.py', 'core/audit/executor.py', 'core/llm/structured_call.py', 'core/audit/original_full_publication.py', 'core/audit/collector.py', 'core/coverage/journal.py', 'core/audit/review_claims.py', 'core/audit/assessment_basis.py', 'core/audit/review_context_inputs.py', 'core/audit/reference_inputs.py', 'core/audit/original_flow_members.py', 'core/audit/original_flow_admission.py', 'core/audit/deepen_continuation.py', 'core/audit/sweep.py', 'core/audit/verification_results.py', 'core/audit/consistency_verify.py', 'core/audit/callsite_consistency.py', 'core/analysis/typestate.py', 'core/audit/conditional_claim_pipeline.py', 'core/audit/conditional_member_copy.py', 'core/audit/conditional_data.py', 'core/audit/conditional_member_policy.py', 'core/audit/member_copy_observation.py', 'core/audit/conditional_review_context.py', 'core/audit/conditional_review_deferral.py', 'core/audit/prepared_claim_pipeline.py', 'core/audit/ready_review_context.py', 'core/audit/continuation_context.py', 'core/audit/live_sink_continuation.py', 'core/audit/claims.py', 'core/audit/claim_adjudication.py', 'core/audit/ordinary_primary_publication.py', 'core/audit/ordinary_generation_transition.py', 'core/audit/refinement.py', 'core/coverage/ordinary_commit.py', 'core/audit/gaps.py', 'core/audit/verdict_reuse.py', 'core/coverage/journal_compact.py', 'core/audit/resume.py', 'core/audit/ordinary_warm_cache.py', 'core/audit/ordinary_verdict_reuse.py', 'core/llm/cache_integrity.py', 'core/audit/original_flow_publication.py', 'core/audit/original_source_continuation.py', 'core/audit/original_panel_handoff.py', 'core/audit/multi_review.py', 'core/audit/calibrated_merge.py', 'core/llm/multi_model/dispatch.py', 'core/llm/multi_model/adapters.py', 'core/llm/multi_model/types.py', 'core/audit/failed_review_recovery.py', 'core/audit/original_caller_panel_continuation.py', 'core/audit/original_study_panel_continuation.py', 'core/audit/original_study_failure_data.py', 'core/audit/original_panel_publication.py', 'core/audit/original_callee_continuation.py', 'core/audit/callee_assessment_context.py', 'core/audit/callee_review_context.py', 'core/audit/caller_review_context.py', 'core/audit/dark_review_ownership.py', 'core/audit/retained_review_selection.py', 'core/audit/late_observation.py', 'core/audit/original_binary_input.py', 'packages/ghidra/binary_pipeline.py', 'packages/ghidra/headless.py', 'packages/ghidra/export_script_java.py', 'core/audit/binary_context.py', 'core/audit/binary_review_scope.py', 'core/audit/redb_read_scope.py', 'core/audit/binary_integer_inputs.py', 'packages/ghidra/model.py', 'packages/ghidra/project_util.py', 'core/sandbox/__init__.py', 'core/sandbox/context.py', 'core/sandbox/_spawn.py', 'core/audit/integer_abi.py', 'core/audit/integer_abi_context.py', 'core/smt_solver/integer_abi.py', 'core/audit/binary_endpoint_registry.py', 'core/audit/original_differential_ownership.py', 'core/audit/original_differential_admission.py', 'core/audit/differential/__init__.py', 'core/audit/differential/_classify.py', 'core/audit/differential/_gate.py', 'core/audit/differential/_metamorphic.py', 'core/audit/differential/_prompts.py', 'core/audit/differential/_rails.py', 'core/audit/differential/_types.py', 'core/audit/dark_verify/__init__.py', 'core/audit/dark_verify/_admission.py', 'core/audit/dark_verify/_dispatch.py', 'core/audit/dark_verify/_execute.py', 'core/audit/dark_verify/_harness.py', 'core/audit/dark_verify/_prompts.py', 'core/audit/dark_verify/_resolve.py', 'core/audit/dark_verify/_types.py')  # type: tuple[str, ...]
_CORE_UNSUPPORTED_POLICY_NAMES = ('core/audit/actual_review_return.py', 'core/audit/batch_member_publication.py', 'core/audit/binary_initial_assessment.py', 'core/audit/binary_initial_completion.py', 'core/audit/binary_initial_publication.py', 'core/audit/callee_continuation_ownership.py', 'core/audit/constructor_callers.py', 'core/audit/early_dark_ownership.py', 'core/audit/flow_relation_data.py', 'core/audit/flow_review_ownership.py', 'core/audit/full_member_intake.py', 'core/audit/full_member_requests.py', 'core/audit/initial_batch_execution.py', 'core/audit/initial_batch_input.py', 'core/audit/initial_batch_runtime.py', 'core/audit/initial_member_publication_inputs.py', 'core/audit/panel_review_ownership.py', 'core/audit/primary_refinement.py', 'core/audit/scalar_study_ownership.py', 'core/audit/scalar_study_publication.py')


_RUN_VARIABLE_OPTIONS = frozenset({
    "max_cost_usd", "max_cost_usd_provenance",
    "codeql_db_path", "codeql_db_paths", "codeql_db_paths_provenance"})


def _selected_policy_material(config, package_root, read_current, runtime_policy):
    """Versioned source/data binding, never a native permission or resume grant.

    FULL keeps its historical domain and exact list. CORE is an explicit
    intermediate scope: missing selected input refuses, unimplemented families
    are recorded ABSENT and cannot become implicitly available on file presence.
    Original family/lease/source admission remains independently mandatory.
    """
    import os
    domain = getattr(config, "_knowledge_checkpoint_policy", _FULL_POLICY_DOMAIN)
    if type(domain) is not str or domain not in {_FULL_POLICY_DOMAIN, _CORE_POLICY_DOMAIN}:
        raise ValueError("resume_checkpoint_policy_domain_unavailable")
    def digest(name):
        return data.hashlib.sha256(read_current(package_root, name, 2 * 1024 * 1024)).hexdigest()
    if domain == _FULL_POLICY_DOMAIN:
        pairs = [(name, digest(name)) for name in _FULL_POLICY_NAMES]
        return ["knowledge-request-consumption-policy-v1", pairs, runtime_policy]
    def absent(name):
        try:
            os.lstat(package_root / name)
        except FileNotFoundError:
            return [name, "ABSENT_UNIMPLEMENTED_FAMILY"]
        # Permission/errors/symlinks/present files never become an ABSENT label.
        raise ValueError("resume_core_unsupported_policy_family_present")
    markers = [absent(name) for name in _CORE_UNSUPPORTED_POLICY_NAMES]
    pairs = [(name, digest(name)) for name in _CORE_REQUIRED_POLICY_NAMES]
    # Recheck every unsupported marker after the selected source reads.
    if markers != [absent(name) for name in _CORE_UNSUPPORTED_POLICY_NAMES]:
        raise ValueError("resume_core_policy_presence_changed")
    return ["knowledge-request-consumption-policy-bc63-core-v1", pairs, markers, runtime_policy]


def current_normal_checkpoint_context(runtime, config, *, files, deadline_monotonic):
    """Strict checkpoint/restoration dependency context; all prior usage settled."""
    from .knowledge_runtime import AuditKnowledgeRuntime
    if type(runtime) is not AuditKnowledgeRuntime or runtime._accounting_config is not config:
        raise ValueError("resume_normal_context_runtime_unavailable")
    _frontier(config)
    return _current_normal_dependency_context(runtime, config, files=files,
        deadline_monotonic=deadline_monotonic)


def current_live_normal_fingerprint_context(runtime, config, *, files, deadline_monotonic):
    """Read policy/input fingerprint DATA for an already original live runtime.

    This does not restore a checkpoint, admit a call, or certify settlement.
    Unrelated in-flight invoices remain reserved in the original shared store;
    the consuming live producer still checks its own owned accounting cohort.
    """
    from .attempt_reservations import AttemptReservations
    from .knowledge_runtime import AuditKnowledgeRuntime
    from .knowledge_resume_runtime_hooks import original_controller
    if (type(runtime) is not AuditKnowledgeRuntime or runtime._accounting_config is not config
            or runtime._closed or original_normal_runtime(config) is not runtime):
        raise ValueError("resume_live_fingerprint_runtime_unavailable")
    def identity_stamp(value):
        if type(value) is not dict or len(value)>16:
            raise ValueError("resume_live_fingerprint_identity_shape")
        pairs=tuple(dict.items(value))
        if len(pairs)!=len(value) or any(type(key) is not str for key,_ in pairs):
            raise ValueError("resume_live_fingerprint_identity_shape")
        snapshot=dict(pairs)
        stamp=tuple(snapshot.get(key) for key in data._IDENTITY_KEYS)
        if any(type(item) is not str or not 0<len(item)<=512 for item in stamp):
            raise ValueError("resume_live_fingerprint_identity_shape")
        return stamp
    controller=original_controller(runtime)
    store=getattr(config.llm_budget_client,"_attempt_reservation_store",None)
    identity_pin=identity_stamp(_identity(config))
    if (controller is None or type(store) is not AttemptReservations
            or store.out_dir!=Path(config.out_dir).resolve()
            or identity_stamp(store.identity)!=identity_pin
            or identity_stamp(controller.identity)!=identity_pin or store.gap):
        raise ValueError("resume_live_fingerprint_accounting_unavailable")
    value=_current_normal_dependency_context(runtime,config,files=files,
        deadline_monotonic=deadline_monotonic)
    current_identity_pin=identity_stamp(_identity(config))
    if (runtime._closed or original_normal_runtime(config) is not runtime
            or original_controller(runtime) is not controller
            or getattr(config.llm_budget_client,"_attempt_reservation_store",None) is not store
            or store.gap or current_identity_pin!=identity_pin
            or identity_stamp(store.identity)!=identity_pin
            or identity_stamp(controller.identity)!=identity_pin):
        raise ValueError("resume_live_fingerprint_binding_changed")
    return value


def _current_normal_dependency_context(runtime, config, *, files, deadline_monotonic):
    """Current dependency identities from normal run config, inputs and typed pack.

    Fingerprints detect changes; they never certify target facts, owner freshness,
    native completion, or budget authority. No credential/config values are emitted.
    The existing normal pipeline must already have bound its real budget store.
    """
    _bc=_BINARY_CHECKER_BINDING
    _bf=_bc[0]
    if (type(_bf) is not _BinaryFunctionType or _bf.__code__ is not _bc[1]
            or _bf.__globals__ is not _bc[2] or _bf.__defaults__ is not None
            or _bf.__kwdefaults__ is not None or _bf.__closure__ is not _bc[9]
            or tuple(id(_bcell.cell_contents) for _bcell in _bc[9])!=_bc[10]
            or type(_bc[2]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[2])))).issubset((id(str),))
            or dict.get(_bc[2],'binding_current') is not _bf
            or type(_bc[5]) is not _BinaryModuleType
            or _BinaryModuleType.__getattribute__(_bc[5],'__dict__') is not _bc[2]
            or type(_bc[7]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[7])))).issubset((id(str),))
            or dict.get(_bc[7],'modules') is not _bc[8]
            or type(_bc[8]) is not dict or not frozenset(map(id,map(type,dict.keys(dict.copy(_bc[8]))))).issubset((id(str),))
            or dict.get(_bc[8],_bc[6]) is not _bc[5]
            or type(_BINARY_ENDPOINT_PEERS) is not dict
            or not frozenset(map(id,map(type,dict.keys(_BINARY_ENDPOINT_PEERS)))).issubset((id(str),))):
        raise ValueError('original_binary_endpoint_checker_changed')
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_dependency_snapshot', 'binary_occurrence_label')):
        raise ValueError('original_binary_endpoint_definition_changed')
    import math
    import os
    import stat
    from dataclasses import asdict
    from core.language_reference.resolver import reference_packs
    from core.language_reference.resolver import ReferenceEntry
    from .refutation_source import source_place
    from core.source import open_regular_beneath
    from .knowledge_runtime import AuditKnowledgeRuntime

    if type(runtime) is not AuditKnowledgeRuntime or runtime._accounting_config is not config:
        raise ValueError("resume_normal_context_runtime_unavailable")
    _bc=_BINARY_CHECKER_BINDING
    _bf=_bc[0]
    if (type(_bf) is not _BinaryFunctionType or _bf.__code__ is not _bc[1]
            or _bf.__globals__ is not _bc[2] or _bf.__defaults__ is not None
            or _bf.__kwdefaults__ is not None or _bf.__closure__ is not _bc[9]
            or tuple(id(_bcell.cell_contents) for _bcell in _bc[9])!=_bc[10]
            or type(_bc[2]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[2])))).issubset((id(str),))
            or dict.get(_bc[2],'binding_current') is not _bf
            or type(_bc[5]) is not _BinaryModuleType
            or _BinaryModuleType.__getattribute__(_bc[5],'__dict__') is not _bc[2]
            or type(_bc[7]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[7])))).issubset((id(str),))
            or dict.get(_bc[7],'modules') is not _bc[8]
            or type(_bc[8]) is not dict or not frozenset(map(id,map(type,dict.keys(dict.copy(_bc[8]))))).issubset((id(str),))
            or dict.get(_bc[8],_bc[6]) is not _bc[5]
            or type(_BINARY_ENDPOINT_PEERS) is not dict
            or not frozenset(map(id,map(type,dict.keys(_BINARY_ENDPOINT_PEERS)))).issubset((id(str),))):
        raise ValueError('original_binary_endpoint_checker_changed')
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_dependency_snapshot', 'binary_occurrence_label')):
        raise ValueError('original_binary_endpoint_definition_changed')
    binary_target=Path(config.target_path).is_file()
    _bc=_BINARY_CHECKER_BINDING
    _bf=_bc[0]
    if (type(_bf) is not _BinaryFunctionType or _bf.__code__ is not _bc[1]
            or _bf.__globals__ is not _bc[2] or _bf.__defaults__ is not None
            or _bf.__kwdefaults__ is not None or _bf.__closure__ is not _bc[9]
            or tuple(id(_bcell.cell_contents) for _bcell in _bc[9])!=_bc[10]
            or type(_bc[2]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[2])))).issubset((id(str),))
            or dict.get(_bc[2],'binding_current') is not _bf
            or type(_bc[5]) is not _BinaryModuleType
            or _BinaryModuleType.__getattribute__(_bc[5],'__dict__') is not _bc[2]
            or type(_bc[7]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[7])))).issubset((id(str),))
            or dict.get(_bc[7],'modules') is not _bc[8]
            or type(_bc[8]) is not dict or not frozenset(map(id,map(type,dict.keys(dict.copy(_bc[8]))))).issubset((id(str),))
            or dict.get(_bc[8],_bc[6]) is not _bc[5]
            or type(_BINARY_ENDPOINT_PEERS) is not dict
            or not frozenset(map(id,map(type,dict.keys(_BINARY_ENDPOINT_PEERS)))).issubset((id(str),))):
        raise ValueError('original_binary_endpoint_checker_changed')
    if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_occurrence_label',)):
        raise ValueError('original_binary_endpoint_definition_changed')
    if (type(files) not in (list, tuple) or len(files) > data.MAX_REQUESTS
            or any(not (((_binary_call_args:=(file,)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','binary_occurrence_label') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4] if binary_target else data._path(file)) for file in files)
            or len(set(files)) != len(files)):
        raise ValueError("resume_current_source_inventory_invalid")
    consumed = 0
    def read_current(root, name, maximum):
        nonlocal consumed
        data._check_commit_deadline(deadline_monotonic)
        stream = open_regular_beneath(root, name, "rb")
        if stream is None:
            raise ValueError("resume_current_dependency_unreadable")
        with stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or not 0 <= before.st_size <= maximum:
                raise ValueError("resume_current_dependency_byte_budget")
            if consumed + before.st_size > 32 * 1024 * 1024:
                raise ValueError("resume_current_dependency_total_budget")
            chunks, count = [], 0
            while count <= before.st_size:
                data._check_commit_deadline(deadline_monotonic)
                raw = stream.read(min(65536, before.st_size + 1 - count))
                if not raw:
                    break
                count += len(raw)
                if count > before.st_size:
                    raise ValueError("resume_current_dependency_grew")
                chunks.append(raw)
            after = os.fstat(stream.fileno())
        stamp = lambda value: (value.st_dev, value.st_ino, value.st_size,
                               value.st_mtime_ns, value.st_ctime_ns)
        if count != before.st_size or stamp(before) != stamp(after):
            raise ValueError("resume_current_dependency_changed")
        consumed += count
        return b"".join(chunks)
    target = Path(config.target_path).resolve()
    if target != runtime.target_root.resolve():
        raise ValueError("resume_current_target_mismatch")
    target_info = target.stat()
    if stat.S_ISREG(target_info.st_mode):
        _bc=_BINARY_CHECKER_BINDING
        _bf=_bc[0]
        if (type(_bf) is not _BinaryFunctionType or _bf.__code__ is not _bc[1]
                or _bf.__globals__ is not _bc[2] or _bf.__defaults__ is not None
                or _bf.__kwdefaults__ is not None or _bf.__closure__ is not _bc[9]
            or tuple(id(_bcell.cell_contents) for _bcell in _bc[9])!=_bc[10]
                or type(_bc[2]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[2])))).issubset((id(str),))
                or dict.get(_bc[2],'binding_current') is not _bf
                or type(_bc[5]) is not _BinaryModuleType
                or _BinaryModuleType.__getattribute__(_bc[5],'__dict__') is not _bc[2]
                or type(_bc[7]) is not dict or not frozenset(map(id,map(type,dict.keys(_bc[7])))).issubset((id(str),))
                or dict.get(_bc[7],'modules') is not _bc[8]
                or type(_bc[8]) is not dict or not frozenset(map(id,map(type,dict.keys(dict.copy(_bc[8]))))).issubset((id(str),))
                or dict.get(_bc[8],_bc[6]) is not _bc[5]
                or type(_BINARY_ENDPOINT_PEERS) is not dict
                or not frozenset(map(id,map(type,dict.keys(_BINARY_ENDPOINT_PEERS)))).issubset((id(str),))):
            raise ValueError('original_binary_endpoint_checker_changed')
        if not _bf(dict.get(_BINARY_ENDPOINT_PEERS,'core.audit.original_binary_input'),('binary_dependency_snapshot',)):
            raise ValueError('original_binary_endpoint_definition_changed')
        binary_material=((_binary_call_args:=(target,files)),(_binary_call_kwargs:={}),(_binary_ib:=_BINARY_ACCESSOR_BINDING),(_binary_profiles:=(_binary_ib[0]('core.audit.original_binary_input','binary_dependency_snapshot') if (type(_binary_ib) is tuple and len(_binary_ib)==11 and type(_binary_ib[0]) is _BinaryFunctionType and type(_binary_ib[2]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[2])))).issubset((id(str),)) and type(_binary_ib[5]) is _BinaryModuleType and _BinaryModuleType.__getattribute__(_binary_ib[5],'__dict__') is _binary_ib[2] and type(_binary_ib[7]) is dict and frozenset(map(id,map(type,dict.keys(_binary_ib[7])))).issubset((id(str),)) and dict.get(_binary_ib[7],'modules') is _binary_ib[8] and type(_binary_ib[8]) is dict and frozenset(map(id,map(type,dict.keys(dict.copy(_binary_ib[8]))))).issubset((id(str),)) and dict.get(_binary_ib[8],_binary_ib[6]) is _binary_ib[5] and _binary_ib[0].__closure__ is _binary_ib[9] and tuple([id(_binary_ic.cell_contents) for _binary_ic in _binary_ib[9]])==_binary_ib[10] and dict.get(_binary_ib[2],'get_original_endpoint') is _binary_ib[0] and _binary_ib[0].__code__ is _binary_ib[1] and _binary_ib[0].__globals__ is _binary_ib[2] and _binary_ib[0].__defaults__ is _binary_ib[3] and _binary_ib[0].__kwdefaults__ is _binary_ib[4]) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_accessor_changed')))),(_binary_profiles[0][2](*_binary_call_args,**_binary_call_kwargs) if (type(_binary_profiles) is tuple and 0<len(_binary_profiles)<=16 and all([(type(_binary_pr) is tuple and len(_binary_pr)==11 and type(_binary_pr[2]) is _BinaryFunctionType and type(_binary_pr[4]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[4])))).issubset((id(str),)) and (_binary_pr[0] is None or (type(_binary_pr[0]) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[0])))).issubset((id(str),)) and dict.get(_binary_pr[0],_binary_pr[1]) is _binary_pr[2])) and (_binary_pr[6] is None or (type(_binary_pr[6]) is dict and len(_binary_pr[6])==len(_binary_pr[7]) and frozenset(map(id,map(type,dict.keys(_binary_pr[6])))).issubset((id(str),)) and all([dict.__contains__(_binary_pr[6],_binary_pk) and dict.__getitem__(_binary_pr[6],_binary_pk) is _binary_pv for _binary_pk,_binary_pv in _binary_pr[7]]))) and (_binary_pr[8] is None or (len(_binary_pr[8])==len(_binary_pr[9]) and all([_binary_pc.cell_contents is _binary_pv for _binary_pc,_binary_pv in zip(_binary_pr[8],_binary_pr[9])]))) and type(_binary_pr[2].__dict__) is dict and frozenset(map(id,map(type,dict.keys(_binary_pr[2].__dict__)))).issubset((id(str),)) and dict.get(_binary_pr[2].__dict__,'__wrapped__') is _binary_pr[10] and _binary_pr[2].__code__ is _binary_pr[3] and _binary_pr[2].__globals__ is _binary_pr[4] and _binary_pr[2].__defaults__ is _binary_pr[5] and _binary_pr[2].__kwdefaults__ is _binary_pr[6] and _binary_pr[2].__closure__ is _binary_pr[8]) for _binary_pr in _binary_profiles])) else (_ for _ in ()).throw(ValueError('original_binary_endpoint_definition_changed'))))[4]
        target_fingerprint=data._digest(binary_material)
    elif stat.S_ISDIR(target_info.st_mode):
        binary_material=None
        # The place, not the folder object: an identical copy may replace it.
        # Changed files are found by the hash of each reviewed function.
        target_fingerprint = data._digest(["audit-target-location-v2", str(target)])
    else:
        raise ValueError("resume_current_target_unavailable")
    raw_options = read_current(Path(config.out_dir), "audit-run-config.json", 1024 * 1024)
    # NaN is refused below by the digest, except as a limit: that is not identity.
    options = data.loads(raw_options, max_bytes=1024 * 1024, object_pairs_hook=data._unique,
                         allow_non_finite=True)
    if (type(options) is not dict or type(options.get("target_path")) is not str
            or Path(options["target_path"]).resolve() != target):
        raise ValueError("resume_normal_pinned_options_mismatch")
    if binary_material is not None and (
            type(options.get("binary_native_backend_path")) is not str
            or options["binary_native_backend_path"] != binary_material[5][0]):
        raise ValueError("resume_original_binary_backend_options_mismatch")
    def cap(value):
        if value is None or type(value) in (bool, str, int):
            return value
        if type(value) is float:
            if math.isfinite(value):
                return value
            if value == float("inf"):
                return "positive_infinity_uncapped_existing_policy"
        raise ValueError("resume_normal_cap_identity_unavailable")
    if (type(config.unit_model_call_limit) is not int or config.unit_model_call_limit<=0
            or runtime._policy["max_model_calls"]!=config.unit_model_call_limit):
        raise ValueError("resume_normal_unit_model_call_policy_changed")
    # A resume may allow more calls for itself. The limit of the audit stays its
    # identity, so that finished reviews and stored answers still fit.
    unit_limit = options.get("unit_model_call_limit", 6)
    if type(unit_limit) is not int or not 0 < unit_limit <= config.unit_model_call_limit:
        unit_limit = config.unit_model_call_limit
    unit_policy = {**runtime._policy, "max_model_calls": unit_limit}
    client_config = config.llm_budget_client.config
    # The money and time limits of one segment are not identity: a resume gets what
    # is left, or the operator's new value. The client enforces them.
    actual_caps = {key: cap(getattr(client_config, key, None)) for key in (
        "max_calls_per_scan", "max_tokens_per_scan")}
    from .knowledge_resume_runtime_hooks import checkpoint_io_budget_seconds
    from .failed_review_recovery import recovery_allowance, effective_recovery_allowance
    # Settings that change honestly within one run have their own rule instead:
    # the spending limit is checked by the resume command (an unverified one can
    # only lower it), and database paths are signed and used only if they verify.
    options = {key: value for key, value in options.items() if key not in _RUN_VARIABLE_OPTIONS}
    configuration_fingerprint = data._digest({"original_normal_options": options,
        "actual_checkpoint_io_timeout_s": checkpoint_io_budget_seconds(config),
        "actual_caps": actual_caps, "actual_cycle_policy": unit_policy,
        "actual_job_cap": runtime._study_jobs.job_call_limit if runtime._study_jobs else None,
        "actual_models": config.models, "actual_multi_model": config.multi_model,
        "actual_review_passes": config.review_passes,
        "actual_unit_model_call_limit": unit_limit,
        "actual_failed_recovery_attempts": recovery_allowance(config),
        "actual_failed_recovery_calls": effective_recovery_allowance(config)})
    packs = reference_packs()
    if (type(packs) is not tuple or len(packs) > 32
            or any(type(entries) is not tuple or len(entries) > 256
                   or any(type(entry) is not ReferenceEntry for entry in entries)
                   for _, entries in packs)):
        raise ValueError("resume_current_reference_pack_unavailable")
    # Fingerprint each complete entry, including original examples. Keep
    # checkpoint material compact instead of concatenating every language's
    # prose under one text budget. Both entries and the digest tree retain
    # the existing shape/text/node bounds; no target facts are inferred.
    pack = []
    for label, entries in packs:
        identities = []
        for entry in entries:
            material = asdict(entry)
            _bounded_advisory_tree(material)
            identities.append(data._digest(material))
        pack.append({"pack_version": label, "entries": identities})
    _bounded_advisory_tree(pack)
    package_root = Path(__file__).resolve().parents[2]
    resolver_bytes = read_current(package_root, "core/language_reference/resolver.py", 1024 * 1024)
    policy_material = _selected_policy_material(config, package_root, read_current, unit_policy)
    dependency_fingerprints = {"reference_pack": data._digest(pack),
        "resolver": data.hashlib.sha256(resolver_bytes).hexdigest(),
        "policy": data._digest(policy_material)}
    source_inputs = (["binary-occurrences-v1",binary_material,sorted(files)]
        if binary_material is not None else
        [(file, data.hashlib.sha256(read_current(*source_place(target, file), 8 * 1024 * 1024)).hexdigest())
         for file in sorted(files)])
    return {"target_fingerprint": target_fingerprint,
        "configuration_fingerprint": configuration_fingerprint,
        "source_fingerprint": data._digest(source_inputs),
        "dependency_fingerprints": dependency_fingerprints}
    _binary_call_kwargs: dict[str, object]


def _record_raptor_version(out_dir, identity, dependencies, workers):
    """Sign which RAPTOR files and how many workers this segment uses.

    Says so if the files changed. The number of workers is what a later resume
    expects of unconfirmed reviews; the settings file is not signed.
    """
    from .resume import RAPTOR_VERSION_ACTION
    from core.coverage import journal_mac

    from .record import append_audit_log, load_audit_log_disclosed
    binding = journal_mac.audit_log_run_binding(out_dir)
    earlier = earlier_workers = None
    for row in load_audit_log_disclosed(out_dir)[0]:
        if (row.get("action") == RAPTOR_VERSION_ACTION and row.get("run_binding") == binding
                and journal_mac.verify_audit_log_row(row, row.get(journal_mac.TOKEN_KEY), binding)):
            earlier, earlier_workers = row.get("dependencies"), row.get("workers")
    if earlier == dependencies and earlier_workers == workers:
        return
    append_audit_log(out_dir, {"action": RAPTOR_VERSION_ACTION, "run_binding": binding,
                               "segment": identity["segment"], "dependencies": dependencies,
                               "workers": workers})
    if earlier not in (None, dependencies):
        print("note: RAPTOR itself changed since this audit was interrupted. The audit goes on "
              "with the new version; this is recorded in the audit log.", flush=True)


def initialize_original_normal_runtime(config, *, deadline_monotonic):
    from .knowledge_checkpoint_mode import select_original_checkpoint_requirement
    disposition=select_original_checkpoint_requirement(config,deadline_monotonic=deadline_monotonic)
    if disposition=="caller_managed_checkpoint_unavailable":
        # Pre-factory legacy API disposition, NOT a fallback from SDK/auth or
        # checkpoint failure and NOT an assertion about callback model usage.
        config._knowledge_checkpoint_unavailable=("typed knowledge checkpoint unavailable: "
            "caller-managed review callback has no configured SDK or existing typed state; "
            "legacy verdict resume remains separate")
        data._check_commit_deadline(deadline_monotonic)
        return None
    config._knowledge_checkpoint_unavailable=None
    from .failed_review_recovery import effective_recovery_allowance
    retry_allowance = effective_recovery_allowance(config)
    if config.out_dir is None:raise ValueError("resume_original_run_directory_missing")
    if config.llm_budget_client is None:raise ValueError("resume_original_sdk_required")
    from core.llm.client import LLMClient
    if type(config.llm_budget_client) is not LLMClient:
        raise ValueError("resume_original_sdk_type_unavailable")
    identity=_identity(config)
    config.llm_budget_client._ensure_cost_ceiling()
    _frontier(config)
    from .orchestrator import StudyQueue, _resolve_max_workers
    from .knowledge_runtime import AuditKnowledgeRuntime
    from .knowledge_resume_journal import OriginalJournal
    from .knowledge_resume_runtime_hooks import original_controller
    existing=original_normal_runtime(config)
    if existing is not None:
        return existing  # No second zero-counter owner after successful binding.
    if type(config.unit_model_call_limit) is not int or config.unit_model_call_limit<=0:
        raise ValueError("unit_model_call_limit must be a positive integer")
    queue=StudyQueue()
    runtime=AuditKnowledgeRuntime(config.target_path,queue,
        deadline=config.run_deadline_monotonic if config.run_deadline_monotonic is not None else float("inf"),
        caller_inventory=None,study_job_call_limit=config.study_job_call_limit,
        max_model_calls=config.unit_model_call_limit,
        required_review_calls=max(1,config.review_passes,len(config.models or []) if config.multi_model else 1)
            + retry_allowance,
        accounting_config=config)
    try:
        context=current_normal_checkpoint_context(runtime,config,files=[],deadline_monotonic=deadline_monotonic)
        # Current target/config identity, never old JSON authority. RAPTOR's own
        # files may be updated between two segments: they are recorded instead.
        fingerprint=data._digest([context["configuration_fingerprint"],context["target_fingerprint"]])
        # Before the first progress event: a journal without this row is older.
        _record_raptor_version(Path(config.out_dir), identity, context["dependency_fingerprints"],
                               _resolve_max_workers(config))
        from .resume import record_raised_call_limit
        record_raised_call_limit(Path(config.out_dir), identity["segment"], config.unit_model_call_limit)
        controller=OriginalJournal.from_original_runtime(runtime,config,
            configuration_fingerprint=fingerprint,deadline_monotonic=deadline_monotonic)
        if original_controller(runtime) is not controller:
            raise ValueError("resume_original_controller_not_registered")
        from .knowledge_resume_work_observations import unresolved_original_work
        recovery=unresolved_original_work(config,identity,deadline_monotonic=deadline_monotonic)
        with _LOCK:
            _NORMAL[runtime]={"config":config,"context":context,"fingerprint":fingerprint,"blocked":recovery.blocked,"known_issuers":recovery.known_issuers,"unresolved_issuers":recovery.unresolved_issuers}
        config._knowledge_resume_runtime=runtime
        from .ordinary_primary_publication import _PANEL_LOOKUP_BINDING, _original_scalar_function_binding_current
        if not _original_scalar_function_binding_current(_PANEL_LOOKUP_BINDING,None):
            raise ValueError('original_panel_lookup_binding_changed')
        _PANEL_LOOKUP_BINDING[2]('record_original_panel_configuration')(runtime,config,context)
        return runtime
    except BaseException as primary:
        # A genuine factory bootstrap terminal must survive retirement faults.
        # No reservation/counter is refunded and all original close work runs.
        from core.llm.budget_errors import LLMBudgetExceededError
        try:
            runtime.close("resume_bootstrap_failed")
        except BaseException as cleanup:
            preserve = (isinstance(primary, LLMBudgetExceededError)
                        or not isinstance(primary, Exception)
                        or isinstance(cleanup, Exception))
            selected = primary if preserve else cleanup
            try:
                BaseException.add_note(selected, "Original runtime bootstrap retirement also failed")
            except BaseException:
                pass  # Diagnostics cannot replace the chosen real terminal.
            if selected is not primary:
                raise
        raise

def original_normal_runtime(config):
    runtime=getattr(config,"_knowledge_resume_runtime",None)
    with _LOCK:
        record=_NORMAL.get(runtime) if runtime is not None else None
    return runtime if record is not None and record["config"] is config and runtime._accounting_config is config else None

def record_original_requests(runtime,requests,*,deadline_monotonic):
    from .knowledge_requests import KnowledgeRequest,KnowledgeOrigin
    from .knowledge_resume_runtime_hooks import original_controller
    controller=original_controller(runtime)
    if controller is None:
        return
    with _LOCK:
        normal=_NORMAL.get(runtime)
        existing=_REGISTRATIONS.setdefault(runtime,{})
    if normal is None:
        raise ValueError("resume_original_dependency_producer_unavailable")
    if type(requests) is not tuple or len(requests)>32:
        raise ValueError("resume_original_request_batch_budget")
    from .knowledge_resume_runtime_hooks import maintain_original_checkpoint
    maintain_original_checkpoint(runtime,deadline_monotonic=deadline_monotonic)
    rows,originals=[],[]
    with runtime._lock:
        for request in requests:
            if (type(request) is not KnowledgeRequest or type(request.origin) is not KnowledgeOrigin
                    or runtime._requests.get(request.request_id) is not request or request.origin.source_identity is None):
                raise ValueError("resume_original_live_request_unavailable")
            previous=existing.get(id(request))
            if previous is not None and previous[0] is request:
                continue  # Same original accepted registration already acknowledged.
            origin=request.origin
            value={"file":origin.file,"function":origin.function,"line_start":origin.line_start,
                "line_end":origin.line_end,"kind":request.kind,"subject":request.subject,"context":request.context,
                "priority":request.priority,"resolution":request.resolution,"entry_id":request.entry_id,
                "source_line":request.source_line,
                "dependencies":{"source":origin.source_identity.sha256,**normal["context"]["dependency_fingerprints"]},
                "request_id":request.request_id,"pass_id":origin.pass_id}
            value["intent_id"]=data.request_identity(value)
            rows.append(value);originals.append(request)
    if rows:
        with controller.write_turn(deadline_monotonic) as deadline_monotonic:
            registration=[controller.namespace,controller.cursor.sequence+1]
            for value in rows:
                value["registration_occurrence"]=registration
            if len(existing)+len(originals)>196608:
                raise ValueError("resume_original_registration_history_budget")
            receipt=controller._append("intent_registered",{"requests":rows},deadline_monotonic)
            if receipt.sequence!=registration[1]:
                raise ValueError("resume_original_registration_cursor_changed")
            with _LOCK:
                for request in originals:
                    existing[id(request)]=(request,tuple(registration))

def _original_registration(runtime,request):
    with _LOCK:
        value=_REGISTRATIONS.get(runtime,{}).get(id(request))
    if value is None or value[0] is not request:
        raise ValueError("resume_original_registration_not_acknowledged")
    return list(value[1])

_LIVE_DISPATCHES = WeakKeyDictionary()  # type: WeakKeyDictionary[object, dict[str, dict[str, object]]]

_REVIEW_WORKS = WeakKeyDictionary()  # type: WeakKeyDictionary[object, dict[str, dict[str, object]]]

def _intent_for_original_request(runtime,request,normal):
    from .knowledge_requests import KnowledgeRequest,KnowledgeOrigin
    if (type(request) is not KnowledgeRequest or type(request.origin) is not KnowledgeOrigin
            or runtime._requests.get(request.request_id) is not request or request.origin.source_identity is None):
        raise ValueError("resume_original_dispatch_request_unavailable")
    origin=request.origin
    return data.request_identity({"file":origin.file,"function":origin.function,"line_start":origin.line_start,
        "line_end":origin.line_end,"kind":request.kind,"subject":request.subject,"context":request.context,
        "priority":request.priority,"resolution":request.resolution,"entry_id":request.entry_id,
        "source_line":request.source_line,
        "dependencies":{"source":origin.source_identity.sha256,**normal["context"]["dependency_fingerprints"]}})

def record_dispatch_intent(runtime,requests,dispatch_lease,work_id,*,deadline_monotonic):
    """Real owned admission only: unresolved result and billing precede wire.

    Original work/lease identity is retained as descriptive data, not a paid
    attempt ID or a restorable invocation. No new identity is synthesized.
    """
    from .knowledge_resume_runtime_hooks import original_controller
    controller=original_controller(runtime)
    if controller is None:
        return
    if not data._text(work_id,512) or type(requests) is not tuple or not 1<=len(requests)<=32:
        raise ValueError("resume_actual_dispatch_work_unavailable")
    from .knowledge_calls import _current,_Scope
    scope=_current.get()
    if type(scope) is not _Scope or scope.closed.is_set() or scope.work_id!=work_id:
        raise ValueError("resume_actual_original_call_scope_unavailable")
    with _LOCK:
        normal=_NORMAL.get(runtime)
    if normal is None:
        raise ValueError("resume_actual_dispatch_bootstrap_missing")
    with runtime._lock:
        if dispatch_lease is not None and (runtime._source_dispatch_tokens.get(dispatch_lease.lease_id) is not dispatch_lease
                or dispatch_lease.lease_id!=work_id):
            raise ValueError("resume_actual_dispatch_lease_work_mismatch")
        projected=[(_intent_for_original_request(runtime,r,normal),r) for r in requests]
    # Always use logical uncertainty flags. A known cost alone never clears a
    # missing outcome, and neither saved flag authorizes a replay.
    for intent_id,request in projected:
        if "i:"+intent_id not in controller.state.items:
            raise ValueError("resume_dispatch_without_original_intent")
        with controller._lock:
            previous_answer=controller.state.items["i:"+intent_id]["answer"]
        controller._append("intent_dispatch_intent",{"intent_id":intent_id,"request_id":request.request_id,
            "pass_id":request.origin.pass_id,"registration_occurrence":_original_registration(runtime,request),
            "dispatch_occurrence":scope.invocation_id,"work_id":work_id,"status":"dispatch_intent",
            "answer":previous_answer,"outcome_unknown":True,"billing_unknown":True},deadline_monotonic)
    with _LOCK:
        jobs=_LIVE_DISPATCHES.setdefault(runtime,{})
        if len(jobs)>=4096 and work_id not in jobs:
            raise ValueError("resume_live_dispatch_history_budget")
        prior=jobs.get(work_id)
        if prior is not None and (prior["lease"] is not dispatch_lease or prior["requests"]!=requests):
            raise ValueError("resume_original_work_identity_collision")
        job={"lease":dispatch_lease,"requests":requests,"intents":dict((r.request_id,i) for i,r in projected),
            "answered":set(),"scope":scope,"occurrence":scope.invocation_id,"work_id":work_id,"last_sequence":None}
        jobs[work_id]=job
        scoped=_SCOPED_DISPATCHES.setdefault(runtime,{})
        if len(scoped)>=4096 and id(scope) not in scoped:
            raise ValueError("resume_actual_call_scope_capture_budget")
        scoped[id(scope)]=job

def record_review_dispatch_intent(runtime,key,*,deadline_monotonic):
    """Original actual review work and optional typed context before model wire."""
    from .knowledge_calls import _current
    from .assessment_publication import _RUN_OWNER_LOCK,AssessmentOwner
    from .knowledge_resume_runtime_hooks import original_controller
    if original_controller(runtime) is None:
        return
    scope=_current.get()
    work=scope.work_id if scope is not None else None
    if not data._text(work,512):
        raise ValueError("resume_actual_review_work_missing")
    with _RUN_OWNER_LOCK,runtime._assessment_owners.lock,runtime._lock:
        owner=runtime._assessment_owners.current.get(key)
        if type(owner) is not AssessmentOwner or owner.registry is not runtime._assessment_owners:
            raise ValueError("resume_actual_review_owner_missing")
        reservation=runtime._active_units.get(key)
        if reservation is not None and not runtime._owned_reservation(reservation):
            raise ValueError("resume_actual_review_reservation_unavailable")
        requests=tuple(runtime._requests[rid] for rid in reservation.packet.delta_ids if rid in runtime._requests) if reservation else ()
    with _LOCK:
        works=_REVIEW_WORKS.setdefault(runtime,{})
        if len(works)>=4096 and work not in works:
            raise ValueError("resume_actual_review_work_budget")
        prior=works.get(work)
        if prior is not None and (prior["owner"] is not owner or prior["unit"]!=key):
            raise ValueError("resume_actual_review_work_collision")
        works[work]={"owner":owner,"unit":key,"reservation":reservation,"scope":scope,
                     "occurrence":scope.invocation_id,"last_sequence":None}
    if requests:
        record_dispatch_intent(runtime,requests,None,work,deadline_monotonic=deadline_monotonic)
        with _LOCK:
            job=_LIVE_DISPATCHES[runtime][work]
            job["review_owner"],job["reservation"]=owner,reservation

def original_work_blocked(runtime,key):
    with _LOCK:
        record=_NORMAL.get(runtime)
        return record is not None and tuple(key) in record["blocked"]

def remember_current_scope_admission(runtime,receipt):
    """Retain only the actual acknowledged counter event for this live scope."""
    from .knowledge_resume_auxiliary import capture_original_auxiliary_admission
    capture_original_auxiliary_admission(runtime,receipt)
    from .knowledge_calls import _current,_Scope
    scope=_current.get()
    if type(scope) is not _Scope or scope.closed.is_set():
        raise ValueError("resume_actual_admission_call_scope_missing")
    with _LOCK:
        job=_SCOPED_DISPATCHES.get(runtime,{}).get(id(scope))
        if job is not None and job["scope"] is scope:
            job["last_sequence"]=receipt.sequence
        review=_REVIEW_WORKS.get(runtime,{}).get(scope.work_id)
        if review is not None and review["scope"] is scope:
            review["last_sequence"]=receipt.sequence

def retire_original_normal_metadata(runtime):
    """Detach this original CLOSED runtime, including failed bootstrap only.

    Durable floors/accounting and other runtimes remain unchanged. Every own
    metadata cleanup is attempted; missing NORMAL registration is not a reason
    to leave an already-registered genuine controller live.
    """
    from .knowledge_runtime import AuditKnowledgeRuntime
    from . import knowledge_resume_journal as journal
    if type(runtime) is not AuditKnowledgeRuntime:
        raise ValueError("resume_original_closed_runtime_required")
    with runtime._lock:
        if not runtime._closed:
            raise ValueError("resume_live_runtime_metadata_cannot_retire")
    with _LOCK:
        record = _NORMAL.get(runtime)
    errors = []
    try:
        from .failed_review_recovery import retire_original_failed_recoveries
        retire_original_failed_recoveries(runtime)
    except BaseException as error:
        errors.append(error)
    try:
        from .ordinary_primary_publication import retire_original_G_epochs
        retire_original_G_epochs(runtime)
    except BaseException as error:
        errors.append(error)
    try:
        with journal._REGISTRY_LOCK:
            controller = journal._CONTROLLERS.get(runtime)
        if controller is not None:
            if (type(controller) is not journal.OriginalJournal
                    or controller.runtime() is not runtime
                    or controller.config is not runtime._accounting_config):
                raise ValueError("resume_closed_runtime_controller_identity_mismatch")
            # Metadata wait/I/O is never under a semantic owner/store lock.
            with controller._lock:
                with journal._REGISTRY_LOCK:
                    if journal._CONTROLLERS.get(runtime) is controller:
                        journal._CONTROLLERS.pop(runtime, None)
                        controller._poisoned = True
            with runtime._lock:
                controller._pending_unit_debits.clear()
                controller._committed_unit_debits.clear()
    except BaseException as error:
        errors.append(error)
    finally:
        with _LOCK:
            for registry in (_NORMAL, _REGISTRATIONS, _SCOPED_DISPATCHES,
                             _SOURCE_RETURNS, _ANSWER_DISPATCHES,
                             _LIVE_DISPATCHES, _REVIEW_WORKS):
                try:
                    registry.pop(runtime, None)
                except BaseException as error:
                    errors.append(error)
            try:
                config = record["config"] if record is not None else runtime._accounting_config
                if config is not None and getattr(config, "_knowledge_resume_runtime", None) is runtime:
                    del config._knowledge_resume_runtime
            except BaseException as error:
                errors.append(error)
    if errors:
        selected = next((error for error in errors if not isinstance(error, Exception)), errors[0])
        for error in errors:  # type: ignore[misc]  # Valid reused exception target; preserve original cleanup frame.
            if error is not selected:
                try:
                    BaseException.add_note(selected, "Another original runtime metadata retirement failed")
                except BaseException:
                    pass
        raise selected


def record_admitted_source_answers(runtime,answers,*,deadline_monotonic):
    """Data projection only AFTER original current-source settlement succeeded.

    This never loads old answers into a native owner or clears another live
    issuer's unresolved work. Ambiguous work/result association remains unknown.
    """
    from .knowledge_resume_runtime_hooks import original_controller
    from .knowledge_resume_journal import _immutable
    from core.concepts.subject_study import SubjectExplanation
    controller=original_controller(runtime)
    if controller is None:
        return
    store=controller.config.llm_budget_client._attempt_reservation_store
    for answer in answers:
        if type(answer) is not SubjectExplanation or answer.status not in {"answered","partial"}:
            continue
        with runtime._lock:
            original=runtime._requests.get(answer.request_id)
            if (original is None or not any(value is answer for value in runtime._source_answers.get(answer.request_id,()))
                    or not runtime._study_answer_scope_owned(answer)):
                continue
        binding=original_answer_dispatch(runtime,answer)
        if binding is None:
            continue
        job=binding["job"];work=job["work_id"]
        intent=job["intents"][answer.request_id]
        with store._lock:
            # Real accounting rows, never advisory cost/counter fields. One
            # successful current answer does not erase earlier accounting rows.
            rows=[row for row in store._rows.values() if row["work_id"]==work]
            billing_unknown=not rows or any(row["billing_state"]!="reported" for row in rows)
        from .knowledge_resume_work_observations import record_genuine_study_response
        if not record_genuine_study_response(runtime,answer,work,job,binding,
                deadline_monotonic=deadline_monotonic):
            continue
        with controller._lock:
            current=controller.state.items.get("i:"+intent)
            if (current is None or current["request"]["request_id"]!=answer.request_id
                    or current["request"]["pass_id"]!=original.origin.pass_id
                    or current["request"]["registration_occurrence"]!=_original_registration(runtime,original)
                    or current["dispatch_occurrence"]!=binding["occurrence"] or current["work_id"]!=work):
                continue
        if not data._text(answer.explanation,32768,empty=False):
            continue
        payload={"role":"saved_context_not_native_proof","request_id":answer.request_id,
            "original_pass_id":original.origin.pass_id,"work_id":work,"status":answer.status,
            "explanation":answer.explanation,"authority":False,"source_verified":False,
            "fresh_rebind_required":True}
        reference=_immutable(controller.config.out_dir,"knowledge-resume-answer-",payload,65536)
        controller._append("intent_answered",{"intent_id":intent,"request_id":original.request_id,"pass_id":original.origin.pass_id,
            "registration_occurrence":_original_registration(runtime,original),
            "dispatch_occurrence":job["occurrence"],"work_id":work,"status":"answer_saved","answer":reference,
            "outcome_unknown":False,"billing_unknown":billing_unknown},deadline_monotonic)
        if not billing_unknown:
            with _LOCK:
                live=_LIVE_DISPATCHES.get(runtime,{}).get(work)
                if live is job:
                    live["answered"].add(answer.request_id)
                    if set(live["intents"])<=live["answered"]:
                        _LIVE_DISPATCHES[runtime].pop(work,None)

def _response_fingerprint(value):
    import math
    from .knowledge_resume_journal import _canonical,_sha
    pending=[(value,0)];nodes=characters=0
    while pending:
        item,depth=pending.pop();nodes+=1
        if nodes>16384 or depth>20:
            raise ValueError("resume_response_tree_budget")
        if type(item) is dict:
            if any(type(key) is not str for key in item):
                raise ValueError("resume_response_key_type")
            pending.extend((part,depth+1) for pair in item.items() for part in pair)
        elif type(item) is list:
            pending.extend((part,depth+1) for part in item)
        elif type(item) is str:
            characters+=len(item)
            if characters>512*1024:raise ValueError("resume_response_text_budget")
        elif type(item) is float:
            if not math.isfinite(item):raise ValueError("resume_response_nonfinite")
        elif type(item) is int:
            if item.bit_length()>64:raise ValueError("resume_response_integer_budget")
        elif item is not None and type(item) is not bool:
            raise ValueError("resume_response_nondata_value")
    raw=_canonical(value)
    if len(raw)>512*1024:raise ValueError("resume_response_byte_budget")
    return _sha(raw)

def capture_original_source_return(runtime,subjects,packet,response,lease,scope):
    """Actual StudyClient return, before its original scope/lease finally closes."""
    from core.llm.coerce import structured_result
    from .knowledge_calls import _Scope
    value=structured_result(response)
    if type(scope) is not _Scope or scope.closed.is_set() or type(value) is not dict:
        return False
    fingerprint=_response_fingerprint(value)
    with _LOCK:
        job=_SCOPED_DISPATCHES.get(runtime,{}).get(id(scope))
        if (job is None or job["scope"] is not scope or job["lease"] is not lease
                or job["last_sequence"] is None or job["work_id"]!=scope.work_id):
            return False
    with runtime._lock:
        if lease is not None and (runtime._source_dispatch_tokens.get(lease.lease_id) is not lease
                or runtime._source_dispatch_packets.get(lease.lease_id) is not packet):
            return False
    with _LOCK:
        returns=_SOURCE_RETURNS.setdefault(runtime,{})
        key=(id(subjects),id(value))
        if len(returns)>=128 and key not in returns:
            raise ValueError("resume_actual_source_return_budget")
        returns[key]={"subjects":subjects,"packet":packet,"response":value,"fingerprint":fingerprint,
            "job":job,"sequence":job["last_sequence"],"occurrence":scope.invocation_id}
    return True

def bind_original_source_answers(runtime,subjects,packet,response,answers):
    """Bind actual produced objects BEFORE SubjectSubjects exposes/notifies them.

    No matching-material guess, latest-work lookup, model field or saved owner
    can issue this association. The actual result object/packet is one-use.
    """
    with _LOCK:
        returns=_SOURCE_RETURNS.get(runtime,{})
        captured=returns.get((id(subjects),id(response)))
        if (captured is None or captured["subjects"] is not subjects or captured["response"] is not response
                or captured["packet"] is not packet):
            return False
    if _response_fingerprint(response)!=captured["fingerprint"]:
        return False
    with _LOCK:
        current=returns.pop((id(subjects),id(response)),None)
        if current is not captured:
            return False
        associations=_ANSWER_DISPATCHES.setdefault(runtime,{})
        if len(associations)+len(answers)>4096:
            raise ValueError("resume_actual_answer_association_budget")
        for answer in answers:
            if answer.request_id in captured["job"]["intents"]:
                associations[id(answer)]={"answer":answer,"job":captured["job"],
                    "sequence":captured["sequence"],"occurrence":captured["occurrence"]}
        scoped=_SCOPED_DISPATCHES.get(runtime,{})
        scope=captured["job"]["scope"]
        if scoped.get(id(scope)) is captured["job"]:
            scoped.pop(id(scope),None)
    return True

def original_answer_dispatch(runtime,answer):
    with _LOCK:
        value=_ANSWER_DISPATCHES.get(runtime,{}).get(id(answer))
    return value if value is not None and value["answer"] is answer else None

_CORE_REQUIRED_POLICY_NAMES += ('core/audit/original_binary_archive.py',)

_CORE_REQUIRED_POLICY_NAMES += ('core/audit/original_binary_callee_continuation.py',)

_CORE_REQUIRED_POLICY_NAMES += ('core/audit/late_joern_continuation.py', 'core/audit/follow_up_resume.py')
