"""Legacy contextual binary callback DATA only; no native SDK or engine proof."""
from copy import copy
from types import SimpleNamespace
import pytest
from core.audit import assessment_record as records
from core.audit.context import _defend_identifier
from core.audit.continuation_context import context_version
from core.audit.disagreement_review_context import render_disagreement_context
from core.audit.llm_review import make_review_fn
from core.audit.orchestrator import OrchestratorConfig
from core.audit.record import load_verified_audit_log
from core.audit.tests.test_binary_review_origin import binary_inputs as binary_inputs
from core.llm.providers import StructuredResponse


from contextlib import contextmanager
import json
import sys
from types import FunctionType


@contextmanager
def actual_binary_archive_trace():
    from core.audit import knowledge_runtime as module
    roots = [module._begin_original_binary_archive_return,
             module._finish_original_binary_archive_return,
             module._consume_original_binary_archive_return,
             module._original_binary_archive_return_current,
             records._BinaryAssessmentInputs.__init__, records._BinaryAssessmentInputs.current]
    names = {"begin","finish","consume","current","stable","input_pin","real_frame",
             "values","identity","material","model_fields","__init__"}
    todo, visited, selected = list(roots), set(), set()
    while todo:
        function = todo.pop()
        if type(function) is not FunctionType or id(function) in visited:
            continue
        visited.add(id(function))
        if function.__code__.co_name in names:
            selected.add(function.__code__)
        todo.extend(cell.cell_contents for cell in function.__closure__ or ()
                    if type(cell.cell_contents) is FunctionType)
    rows = []
    previous = sys.gettrace()
    def observe(frame,event,arg):
        prior_local = previous(frame,event,arg) if previous is not None else None
        chosen = frame.f_code in selected
        if chosen and len(rows) < 256:
            rows.append({"code":frame.f_code.co_qualname[:160],"event":event,"line":frame.f_lineno})
        if not chosen and prior_local is None:
            return None
        def local(current,kind,value):
            nonlocal prior_local
            if prior_local is not None:
                prior_local = prior_local(current,kind,value)
            if chosen and kind in ("return","exception") and len(rows) < 256:
                try:
                    row = {"code":current.f_code.co_qualname[:160],"event":kind,"line":current.f_lineno}
                    if kind == "return":
                        row["return_type"] = type(value).__name__[:80]
                        if value is None or type(value) is bool:
                            row["value"] = value
                    else:
                        row["error_type"] = type(value[1]).__name__[:80]
                    rows.append(row)
                except BaseException:
                    pass
            return local if chosen or prior_local is not None else None
        return local
    sys.settrace(observe)
    try:
        yield rows
    finally:
        sys.settrace(previous)


@pytest.fixture
def archived(binary_inputs, tmp_path, monkeypatch):
    from core.config import RaptorConfig
    monkeypatch.setattr(RaptorConfig, "LOG_DIR", tmp_path / "private-logs")
    target, runtime, context = binary_inputs
    config = OrchestratorConfig(target, tmp_path / "out", immediate_verify=False)
    config.out_dir.mkdir(mode=0o700)  # The rooted writer requires an existing owned run root.
    assert runtime._accounting_config is None
    calls = []
    class LegacyCallback:
        _attempt_admission_protocol = 1
        def generate_structured(self, prompt, schema, **kwargs):
            assert kwargs.pop("accounting_attempt_admission")() is True
            calls.append(prompt)
            return StructuredResponse(result={"status": "clean", "body": "Historical binary reasoning. " * 240},
                                      raw="", cost=0, model="legacy-local")
    schema = {"type": "object", "properties": {"status": {"type": "string"}, "body": {"type": "string"}},
              "required": ["status", "body"]}
    review = runtime.wrap_review(make_review_fn(LegacyCallback(), schema=schema, escalate_clean=False))
    ctx = context()
    initial = review(ctx, config)
    assert "assessment_record" not in initial.review_result["review_claims"]["review"]
    ctx["disagreement_override"] = {"resolution": "independent advisory reasoning requested"}
    text = render_disagreement_context(ctx["disagreement_override"], defend_identifier=_defend_identifier)
    version = context_version(text)
    assert runtime.offer_context_delta(ctx, kind="disagreement", version=version)
    reservation = runtime.reserve_context_continuation(ctx, admission=lambda: True,
        required_context_id="context:disagreement:" + version)
    assert reservation is not None and runtime.enrich_context(ctx, reservation)
    try:
        with actual_binary_archive_trace() as trace:
            outcome = review(ctx, config)
        history = outcome.review_result["review_claims"]
        descriptor = history["review"]["assessment_record"]
        assert descriptor["state"] == "recorded" and len(calls) == 2, json.dumps(
            {"descriptor":descriptor,"original_binary_producer_trace":trace},sort_keys=True,indent=2)
        yield SimpleNamespace(target=target, runtime=runtime, config=config, ctx=ctx,
            outcome=outcome, descriptor=descriptor, review=history["review"], history=history, calls=calls)
    finally:
        runtime.fail(reservation, "legacy binary DATA archive control", ctx=ctx)


def test_actual_contextual_callback_archive_readback_and_intake_are_non_authoritative(archived):
    c = archived
    from core.audit.review_claims import read_history
    durable_history = read_history(c.history)
    assert durable_history is not None
    # Match the actual central reader's bounded JSON history projection.
    # The live producer retains its tuples/identity; durable arrays grant none.
    assert type(durable_history["review"]["origin"]["binary_identity"]["module_version"]) is list
    row = records.load_record(c.config.out_dir, c.descriptor, durable_history["review"])
    assert row["state"] == "recorded" and len(row["body"]) > 4000
    assert row["authoritative"] is row["native_sdk_attested"] is False
    assert row["origin"]["source_identity"] is None
    assert row["binary_inputs"] == durable_history["binary_inputs"]
    assert not row["source_inputs"]
    records.link_assessment_intake(c.config.out_dir, c.outcome, [])
    events = [x for x in load_verified_audit_log(c.config.out_dir) if x.get("action") == "returned_assessment_intake"]
    assert len(events) == 1 and events[0]["claims"] == []
    assert len(c.calls) == 2


@pytest.mark.parametrize("mutation", ["module", "view", "context_owner", "history", "scope"])
def test_binary_archive_intake_refuses_changed_original_inputs(archived, mutation):
    c = archived
    if mutation == "module":
        c.target.write_bytes(c.target.read_bytes() + b"changed")
    elif mutation == "view":
        c.ctx["source"] += " changed"
    elif mutation == "context_owner":
        c.ctx["disagreement_override"] = dict(c.ctx["disagreement_override"])
    elif mutation == "history":
        c.history["binary_inputs"]["contexts"][0]["version"] = "0" * 64
    else:
        c.outcome.binary_publication_scope = copy(c.outcome.binary_publication_scope)
    records.link_assessment_intake(c.config.out_dir, c.outcome, [])
    assert not any(x.get("action") == "returned_assessment_intake"
                   for x in load_verified_audit_log(c.config.out_dir))
    assert len(c.calls) == 2


def test_copied_return_cannot_inherit_binary_archive_intake_owner(archived):
    c = archived
    records.link_assessment_intake(c.config.out_dir, copy(c.outcome), [])
    assert not any(x.get("action") == "returned_assessment_intake"
                   for x in load_verified_audit_log(c.config.out_dir))
    records.link_assessment_intake(c.config.out_dir, c.outcome, [])
    assert len([x for x in load_verified_audit_log(c.config.out_dir)
                if x.get("action") == "returned_assessment_intake"]) == 1


@pytest.mark.parametrize("fault", ["missing", "tampered", "oversized"])
def test_contextual_binary_archive_readback_refuses_damaged_data(archived, fault):
    c = archived
    path = c.config.out_dir / c.descriptor["path"]
    if fault == "missing":
        path.unlink()
    elif fault == "tampered":
        path.write_bytes(b"{}")
    else:
        path.write_bytes(b"x" * (records.MAX_BYTES + 1))
    assert records.load_record(c.config.out_dir, c.descriptor, c.review)["state"] == "unavailable"
    assert len(c.calls) == 2


@pytest.mark.parametrize("forgery", ["missing_ticket", "copied_ticket", "stolen_ticket", "wrong_attempt"])
def test_foreign_outcome_cannot_be_reretained_as_an_actual_binary_callback(archived, forgery):
    c = archived
    owner = c.outcome._returned_assessment_owner
    original = owner.binary
    foreign = copy(c.outcome)
    foreign.body = "Forged bounded returned callback body"
    token = (None if forgery == "missing_ticket" else
             copy(original.binary_return) if forgery == "copied_ticket" else original.binary_return)
    attempt = "b" * 32 if forgery == "wrong_attempt" else c.review["attempt_id"]
    descriptor = records.retain_assessment(c.config.out_dir, foreign,
        origin=owner.origin, attempt_id=attempt, history=c.history, inputs=(), observed=True,
        binary_runtime=c.runtime,binary_scope=original.scope,binary_target=c.target,binary_return=token)
    assert descriptor["state"] == "unavailable"
    assert not hasattr(foreign, "_returned_assessment_owner") or foreign._returned_assessment_owner is owner
    assert len(c.calls) == 2


@pytest.mark.parametrize("field", ["module_version", "origin_version", "view_hash"])
def test_original_nested_binary_pins_cannot_be_rebaselined_in_place(archived, field):
    c = archived
    binary = c.outcome._returned_assessment_owner.binary
    scope = binary.scope
    if field == "module_version":
        object.__setattr__(scope.module,"version", tuple(scope.module.version[:-1]) + (0,))
    elif field == "origin_version":
        identity = binary.origin.binary_identity
        object.__setattr__(identity,"module_version", tuple(identity.module_version[:-1]) + (0,))
    else:
        object.__setattr__(scope.view_identity,"view_sha256", "0" * 64)
    records.link_assessment_intake(c.config.out_dir,c.outcome,[])
    assert not any(row.get("action") == "returned_assessment_intake"
        for row in load_verified_audit_log(c.config.out_dir))


@pytest.mark.parametrize("change", ["module", "view"])
def test_same_pointer_rebaseline_that_passes_physical_scope_still_refuses_archive(archived, change):
    from hashlib import sha256
    from core.audit.binary_review_scope import capture_binary_module
    c = archived
    binary = c.outcome._returned_assessment_owner.binary
    scope, origin = binary.scope, binary.origin
    if change == "module":
        c.target.write_bytes(c.target.read_bytes() + b"changed after genuine callback")
        refreshed = capture_binary_module(c.target)
        assert refreshed is not None
        for key in ("sha256", "version"):
            object.__setattr__(scope.module, key, getattr(refreshed, key))
        for identity in (scope.view_identity, origin.binary_identity):
            object.__setattr__(identity, "module_sha256", refreshed.sha256)
            object.__setattr__(identity, "module_version", refreshed.version)
    else:
        c.ctx["source"] += " /* changed view */"
        digest = sha256(c.ctx["source"].encode()).hexdigest()
        for identity in (scope.view_identity, origin.binary_identity):
            object.__setattr__(identity, "view_sha256", digest)
    assert scope.current(c.target), "exercise equal/current rebaseline, not ordinary stale input"
    records.link_assessment_intake(c.config.out_dir,c.outcome,[])
    assert not any(row.get("action") == "returned_assessment_intake"
        for row in load_verified_audit_log(c.config.out_dir))


@pytest.mark.parametrize('mutation', ['runtime_property', 'scope_property', 'equality', 'hash'])
def test_return_registry_layout_mutation_never_calls_foreign_code(archived, monkeypatch, mutation):
    c = archived
    binary = c.outcome._returned_assessment_owner.binary
    ticket = binary.binary_return
    producer = binary.producer_current
    captures = dict(zip(producer.__code__.co_freevars,
        (cell.cell_contents for cell in producer.__closure__ or ())))
    lock = captures['lock']
    callbacks = []
    def foreign(*args):
        callbacks.append(lock._is_owned())
        raise AssertionError('foreign ticket property/equality/hash must not execute')
    cls = type(ticket)
    if mutation.endswith('_property'):
        monkeypatch.setattr(cls, mutation.removesuffix('_property'), property(foreign))
    else:
        monkeypatch.setattr(cls, '__eq__' if mutation == 'equality' else '__hash__', foreign)
    records.link_assessment_intake(c.config.out_dir, c.outcome, [])
    assert callbacks == []
    assert not any(row.get('action') == 'returned_assessment_intake'
        for row in load_verified_audit_log(c.config.out_dir))
    assert len(c.calls) == 2


@pytest.mark.parametrize('key', ['cwe', 'cwe_class'])
def test_actual_postreturn_new_model_key_refuses_first_archive(
        binary_inputs, tmp_path, monkeypatch, key):
    from core.config import RaptorConfig
    monkeypatch.setattr(RaptorConfig, 'LOG_DIR', tmp_path / 'private-logs')
    target, runtime, context = binary_inputs
    config = OrchestratorConfig(target, tmp_path / 'out', immediate_verify=False)
    config.out_dir.mkdir(mode=0o700)  # The rooted writer requires an existing owned run root.
    assert runtime._accounting_config is None
    calls = []
    class LegacyCallback:
        _attempt_admission_protocol = 1
        def generate_structured(self, prompt, schema, **kwargs):
            assert kwargs.pop('accounting_attempt_admission')() is True
            calls.append(prompt)
            return StructuredResponse(result={'status': 'clean', 'body': 'Original callback DATA.'},
                                      raw='', cost=0, model='legacy-local')
    schema = {'type': 'object', 'properties': {'status': {'type': 'string'}, 'body': {'type': 'string'}},
              'required': ['status', 'body']}
    review = runtime.wrap_review(make_review_fn(LegacyCallback(), schema=schema, escalate_clean=False))
    ctx = context()
    initial = review(ctx, config)
    assert 'assessment_record' not in initial.review_result['review_claims']['review']
    ctx['disagreement_override'] = {'resolution': 'independent advisory reasoning requested'}
    text = render_disagreement_context(ctx['disagreement_override'], defend_identifier=_defend_identifier)
    version = context_version(text)
    assert runtime.offer_context_delta(ctx, kind='disagreement', version=version)
    reservation = runtime.reserve_context_continuation(ctx, admission=lambda: True,
        required_context_id='context:disagreement:' + version)
    assert reservation is not None and runtime.enrich_context(ctx, reservation)
    original = records.retain_assessment
    changed = []
    def after_actual_return(out_dir, outcome, **kwargs):
        assert kwargs['binary_return'] is not None and key not in outcome.review_result
        outcome.review_result[key] = 'CWE-999 injected after actual returned producer'
        changed.append(key)
        return original(out_dir, outcome, **kwargs)
    monkeypatch.setattr(records, 'retain_assessment', after_actual_return)
    try:
        outcome = review(ctx, config)
        descriptor = outcome.review_result['review_claims']['review']['assessment_record']
        assert changed == [key] and len(calls) == 2
        assert descriptor['state'] == 'unavailable'
        assert not hasattr(outcome, '_returned_assessment_owner')
        assert not list((config.out_dir / 'review-assessments').glob('*.json'))
        records.link_assessment_intake(config.out_dir, outcome, [])
        assert not any(row.get('action') == 'returned_assessment_intake'
            for row in load_verified_audit_log(config.out_dir))
    finally:
        runtime.fail(reservation, 'postreturn model-key archive control', ctx=ctx)


@pytest.mark.parametrize("field", ["module_version", "view_sha256"])
def test_durable_binary_origin_readback_requires_exact_original_data(archived, field):
    from core.audit.review_claims import read_history
    c = archived
    durable = read_history(c.history)
    assert durable is not None
    review = durable["review"]
    assert records.load_record(c.config.out_dir,c.descriptor,review)["state"] == "recorded"
    identity = review["origin"]["binary_identity"]
    if field == "module_version":
        identity[field][0] += 1
    else:
        identity[field] = "0" * 64
    assert records.load_record(c.config.out_dir,c.descriptor,review)["state"] == "unavailable"
    # Decoded presentation DATA never mutates the original live input owner.
    assert c.outcome._returned_assessment_owner.binary.current()
    assert len(c.calls) == 2
