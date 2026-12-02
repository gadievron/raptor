"""Inert early-future bookkeeping controls: no provider or witness callbacks."""
import ast
import builtins
import concurrent.futures
from pathlib import Path
from threading import Lock
from types import SimpleNamespace

import pytest


class Executor:
    def __init__(self, fail_submit=None, fail_cleanup=False):
        self.fail_submit = fail_submit
        self.fail_cleanup = fail_cleanup
        self.jobs = []
        self.submits = 0
        self.shutdowns = []

    def submit(self, callback, outcome):
        self.submits += 1
        if self.submits == self.fail_submit:
            raise RuntimeError('submit')
        future = concurrent.futures.Future()
        # Retain but NEVER invoke any production callback.
        self.jobs.append((future, callback, outcome))
        return future

    def shutdown(self, **kwargs):
        self.shutdowns.append(kwargs)
        if self.fail_cleanup:
            raise RuntimeError('cleanup')


def forbidden(*args, **kwargs):
    pytest.fail('provider/parse/execution callback is forbidden')


def load_functions(monkeypatch, save, executor):
    source = Path('core/audit/orchestrator.py').read_text()
    tree = ast.parse(source)
    nodes = [node for node in tree.body if isinstance(node, ast.FunctionDef)
             and node.name in ('_submit_dark_probes_early', '_drain_dark_probes')]
    module = ast.Module(body=[ast.ImportFrom(module='__future__',
        names=[ast.alias(name='annotations')], level=0), *nodes], type_ignores=[])
    modules = {
        'dark_verify': SimpleNamespace(build_witness_prompt=forbidden,
            execute_witness=forbidden, language_for_file=forbidden,
            parse_witness_response=forbidden),
        'cwe_dispatch': SimpleNamespace(dark_verify_applicable=lambda value: False,
            dark_verify_statuses=lambda value: None),
        'core.sandbox': SimpleNamespace(SandboxFloorError=type('Floor', (Exception,), {})),
        'evidence_grade': SimpleNamespace(is_tool_evidence=lambda value: False),
    }
    original_import = builtins.__import__

    def guarded_import(name, globals=None, locals=None, fromlist=(), level=0):
        if name in modules:
            return modules[name]
        if name not in ('__future__', 'concurrent.futures', 'copy'):
            pytest.fail(f'unexpected import: {name}')
        return original_import(name, globals, locals, fromlist, level)

    namespace = {'__builtins__': dict(vars(builtins), __import__=guarded_import),
        '__package__': 'core.audit', 'Path': Path, 'save_json': save,
        'SANITIZER_RECEIPT': 'sanitizer', 'witness_can_confirm': lambda value, **kw: True,
        'logger': SimpleNamespace(info=lambda *args: None)}
    monkeypatch.setattr(concurrent.futures, 'ThreadPoolExecutor', lambda **kwargs: executor)
    exec(compile(ast.fix_missing_locations(module), '<inert-bookkeeping>', 'exec'), namespace)
    return namespace['_submit_dark_probes_early'], namespace['_drain_dark_probes']


def bundle():
    outcome = SimpleNamespace(file='a.c', function='f', line=1, body='body',
        hypothesis='claim', status='dark', evidence_tool='', review_result={})
    result = SimpleNamespace(outcomes=[outcome], _lock=Lock(), findings=0,
        suspicious=0, dormant=1, clean=0, errors=0)
    config = SimpleNamespace(out_dir=Path('/unused'), target_path=Path('/source'))
    return outcome, result, config


def submit_inert(submit, result, config, attempted):
    return submit(result, config, llm_client=forbidden,
                  include_diagnostics=True, attempted=attempted)


def completed():
    future = concurrent.futures.Future()
    future.set_result(SimpleNamespace(verdict='confirmed'))
    return future


def test_raw_futures_contract_and_submission_snapshot(monkeypatch):
    executor = Executor()
    submit, drain = load_functions(monkeypatch, forbidden, executor)
    outcome, result, config = bundle()
    attempted = set()
    outcomes, futures, returned_executor = submit_inert(submit, result, config, attempted)
    assert returned_executor is executor and outcomes == [outcome]
    assert isinstance(futures[0], concurrent.futures.Future)
    assert attempted == {id(outcome)}
    outcome.body = 'changed after submission'
    futures[0].set_result(SimpleNamespace(verdict='confirmed'))
    drain(result, config, outcomes, futures, executor, attempted=attempted)
    assert outcome.status == 'dark' and result.findings == 0
    state = futures[0]._raptor_dark_probe_state
    assert state['completed'] and state['abandoned'] and not state['persisted']


def test_partial_submit_failure_retains_ownership_and_cleans_up(monkeypatch):
    executor = Executor(fail_submit=2, fail_cleanup=True)
    submit, _ = load_functions(monkeypatch, forbidden, executor)
    outcome, result, config = bundle()
    second = SimpleNamespace(**dict(vars(outcome), function='g'))
    result.outcomes.append(second)
    attempted = set()
    with pytest.raises(RuntimeError, match='submit') as caught:
        submit_inert(submit, result, config, attempted)
    assert attempted == {id(outcome), id(second)}
    assert executor.submits == 2 and len(executor.jobs) == 1
    assert executor.jobs[0][0]._raptor_dark_probe_state['abandoned']
    assert executor.shutdowns == [{'wait': False, 'cancel_futures': True}]
    assert any('cleanup' in note for note in caught.value.__notes__)
    # Both the accepted and ambiguous failed submit remain ineligible.
    assert submit_inert(submit, result, config, attempted) == ([], [], None)
    assert executor.submits == 2


def test_wait_failure_retains_attempt_and_prevents_later_apply(monkeypatch):
    executor = Executor()
    _, drain = load_functions(monkeypatch, forbidden, executor)
    outcome, result, config = bundle()
    future = completed()
    attempted = set()
    def fail_wait(*args, **kwargs):
        raise OSError('wait')
    with monkeypatch.context() as local:
        local.setattr(concurrent.futures, 'wait', fail_wait)
        with pytest.raises(OSError, match='wait'):
            drain(result, config, [outcome], [future], executor, attempted=attempted)
    assert attempted == {id(outcome)} and executor.shutdowns == [{'wait': False}]
    assert future._raptor_dark_probe_state['abandoned']
    drain(result, config, [outcome], [future], executor, attempted=attempted)
    assert outcome.status == 'dark'


def test_retention_failure_preserves_state_and_attempt(monkeypatch):
    def fail_save(*args):
        raise OSError('storage')
    executor = Executor(fail_cleanup=True)
    _, drain = load_functions(monkeypatch, fail_save, executor)
    outcome, result, config = bundle()
    future = completed()
    attempted = set()
    with pytest.raises(OSError, match='storage') as caught:
        drain(result, config, [outcome], [future], executor, attempted=attempted)
    assert (outcome.status, outcome.evidence_tool, result.findings, result.dormant) == ('dark', '', 0, 1)
    assert attempted == {id(outcome)} and executor.shutdowns == [{'wait': False}]
    state = future._raptor_dark_probe_state
    assert state['completed'] and not state['persisted'] and not state['applied']
    assert state['abandoned'] and any('cleanup' in note for note in caught.value.__notes__)
    executor.fail_cleanup = False
    drain(result, config, [outcome], [future], executor, attempted=attempted)
    assert outcome.status == 'dark'


def test_timeout_keeps_attempt_ownership_and_never_applies_late_result(monkeypatch):
    executor = Executor()
    _, drain = load_functions(monkeypatch, forbidden, executor)
    outcome, result, config = bundle()
    future = concurrent.futures.Future()
    assert future.set_running_or_notify_cancel()
    attempted = set()
    assert drain(result, config, [outcome], [future], executor,
                 timeout=0, attempted=attempted) is attempted
    assert attempted == {id(outcome)} and future.running()
    future.set_result(SimpleNamespace(verdict='confirmed'))
    drain(result, config, [outcome], [future], executor, attempted=attempted)
    assert outcome.status == 'dark' and not future._raptor_dark_probe_state['applied']


@pytest.mark.parametrize('change', ['removed', 'duplicate', 'occurrence', 'body',
                                     'review', 'run', 'result', 'scope'])
def test_stale_submission_never_applies(monkeypatch, change):
    executor = Executor()
    submit, drain = load_functions(monkeypatch, forbidden, executor)
    outcome, result, config = bundle()
    attempted = set()
    outcomes, futures, _ = submit_inert(submit, result, config, attempted)
    if change == 'removed':
        result.outcomes.clear()
    elif change == 'duplicate':
        result.outcomes.append(outcome)
    elif change == 'occurrence':
        result.outcomes.append(SimpleNamespace(**vars(outcome)))
    elif change == 'body':
        outcome.body = 'changed'
    elif change == 'review':
        outcome.review_result['generation'] = 2
    elif change == 'run':
        config.out_dir = Path('/another-run')
    elif change == 'result':
        result = SimpleNamespace(**vars(result))
    elif change == 'scope':
        outcome.review_input_scope = object()
    futures[0].set_result(SimpleNamespace(verdict='confirmed'))
    drain(result, config, outcomes, futures, executor, attempted=attempted)
    assert outcome.status == 'dark' and result.findings == 0


@pytest.mark.parametrize('kind', ['none', 'exception', 'cancelled'])
def test_completed_without_result_never_retries(monkeypatch, kind):
    executor = Executor()
    _, drain = load_functions(monkeypatch, forbidden, executor)
    outcome, result, config = bundle()
    future = concurrent.futures.Future()
    if kind == 'none':
        future.set_result(None)
    elif kind == 'exception':
        future.set_exception(ValueError('future'))
    else:
        future.cancel()
        future.set_running_or_notify_cancel()
    attempted = set()
    drain(result, config, [outcome], [future], executor, attempted=attempted)
    state = future._raptor_dark_probe_state
    assert attempted == {id(outcome)} and state['completed'] and state['abandoned']
    assert not state['persisted'] and not state['applied']


def test_raw_completed_future_retains_before_apply_and_repeated_drain_is_inert(monkeypatch):
    executor = Executor()
    outcome, result, config = bundle()
    saved = []
    def save(*args):
        assert outcome.status == 'dark' and result.findings == 0
        saved.append(args)
    _, drain = load_functions(monkeypatch, save, executor)
    future = completed()
    drain(result, config, [outcome], [future], executor)
    drain(result, config, [outcome], [future], executor)
    assert len(saved) == 1 and result.findings == 1 and result.dormant == 0
    state = future._raptor_dark_probe_state
    assert state['attempted'] and state['completed'] and state['persisted'] and state['applied']
    assert not state['abandoned']


def test_storage_callback_change_is_persisted_but_not_applied(monkeypatch):
    executor = Executor()
    outcome, result, config = bundle()
    def save(*args):
        outcome.body = 'changed during storage'
    _, drain = load_functions(monkeypatch, save, executor)
    future = completed()
    drain(result, config, [outcome], [future], executor)
    state = future._raptor_dark_probe_state
    assert state['persisted'] and not state['applied'] and state['abandoned']
    assert outcome.status == 'dark' and result.findings == 0


def test_ambiguous_occurrence_is_not_submitted(monkeypatch):
    executor = Executor()
    submit, _ = load_functions(monkeypatch, forbidden, executor)
    outcome, result, config = bundle()
    result.outcomes.append(SimpleNamespace(**vars(outcome)))
    assert submit_inert(submit, result, config, set()) == ([], [], None)
    assert executor.submits == 0
