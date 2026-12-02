"""Navigation diagnostics never admit wrong-span source or schedule a review."""
from dataclasses import asdict, fields, replace
import json

import pytest

from core.audit import caller_review_context as adapter
from core.audit.caller_review_prompt import (
    caller_context_answers, caller_context_delivery, caller_context_sections,
)
from core.audit.knowledge_requests import KnowledgeBatch, KnowledgeOrigin
from core.audit.refutation_source import capture_source_identity
from core.audit.review_cycle import KnowledgeCycle


def _case(tmp_path, *, qualified=False):
    root = tmp_path / 'root'
    root.mkdir()
    (root / 'callee.py').write_text('def callee(value):\n    return value\n')
    (root / 'caller.py').write_text('class URL:\n    def call(self):\n        return callee(1)\n')
    identity = capture_source_identity(root, 'callee.py')
    assert identity is not None
    origin = KnowledgeOrigin('owned-navigation', 'callee.py', 'callee', 1, 2, identity)
    request = adapter.CallerContextRequest('original-request', origin, 'caller.py',
                                          'URL.call' if qualified else 'call', 60, 'Inspect this caller')
    inventory = {'files': [{'path': 'caller.py', 'items': [{
        'name': 'call', 'kind': 'function', 'line_start': 2, 'line_end': 3,
        'definition_id': 'owned-python-method', 'qualified_name': 'URL.call',
    }]}]}
    return root, request, inventory


@pytest.mark.parametrize('qualified', [False, True])
def test_wrong_line_hint_requires_explicit_new_request(tmp_path, qualified):
    root, request, inventory = _case(tmp_path, qualified=qualified)
    answer = adapter.resolve_caller_context(request, root, inventory)
    assert answer.status == 'unavailable' and answer.reason == 'caller_span_unavailable'
    assert answer.material is None and request.caller_line == 60
    assert adapter.validate_caller_context(answer, root) == (False, 'context_unavailable')
    data = adapter.caller_location_hint_data(request, answer)
    assert data is not None and data['authority'] is False
    assert data['definition_qualified_name'] == 'URL.call'
    assert data['resubmit_function'] == 'call' and (data['line_start'], data['line_end']) == (2, 3)
    assert data['requires_explicit_corrected_request'] is True
    assert not {'source', 'material', 'receipt', 'source_identity', 'root', 'sha256'} & data.keys()
    corrected = replace(request, request_id='explicit-corrected-request',
                        caller_function=data['resubmit_function'], caller_line=data['line_start'])
    actual = adapter.resolve_caller_context(corrected, root, inventory)
    assert actual.status == 'ready' and actual.material is not None
    assert actual.material.source == '    def call(self):\n        return callee(1)'
    assert adapter.validate_caller_context(actual, root) == (True, '')
    assert actual.location_hint is None and answer.material is None


def test_same_named_definitions_do_not_get_first_match_hint(tmp_path):
    root, request, inventory = _case(tmp_path)
    (root / 'caller.py').write_text('class URL:\n    def call(self):\n        return 1\nclass Other:\n    def call(self):\n        return 2\n')
    inventory['files'][0]['items'].append({'name': 'call', 'kind': 'function',
                                         'line_start': 5, 'line_end': 6})
    answer = adapter.resolve_caller_context(request, root, inventory)
    assert answer.reason == 'caller_span_unavailable' and answer.material is None
    assert answer.location_hint is None


@pytest.mark.parametrize('failure', ['syntax', 'stale-span', 'duplicate-row', 'unsupported-language'])
def test_unsupported_or_nonunique_current_definition_has_no_hint(tmp_path, failure):
    root, request, inventory = _case(tmp_path)
    if failure == 'syntax':
        (root / 'caller.py').write_text('def call(:\n    return 1\n')
    elif failure == 'stale-span':
        inventory['files'][0]['items'][0]['line_end'] = 4
    elif failure == 'duplicate-row':
        inventory['files'][0]['items'].append(dict(inventory['files'][0]['items'][0]))
    else:
        (root / 'caller.c').write_text('int call(void) { return 1; }\n')
        request = replace(request, caller_file='caller.c')
        inventory['files'][0]['path'] = 'caller.c'
    answer = adapter.resolve_caller_context(request, root, inventory)
    assert answer.material is None and answer.reason == 'caller_span_unavailable'
    assert answer.location_hint is None


@pytest.mark.parametrize('changed', ['origin', 'caller'])
def test_stale_observation_is_not_rendered(tmp_path, changed):
    root, request, inventory = _case(tmp_path)
    answer = adapter.resolve_caller_context(request, root, inventory)
    assert answer.location_hint is not None
    path = root / ('callee.py' if changed == 'origin' else 'caller.py')
    path.write_text(path.read_text() + '# changed\n')
    assert adapter.caller_location_hint_data(request, answer) is None
    assert caller_context_sections((request,), (answer,), scope=('callee.py', 'callee', 1)) == []


class _ReadSpy:
    def __init__(self, stream, reads, *, mutate=None):
        self.stream = stream
        self.reads = reads
        self.mutate = mutate
    def __enter__(self):
        self.stream.__enter__()
        return self
    def __exit__(self, exc_type, exc_value, traceback):
        return self.stream.__exit__(exc_type, exc_value, traceback)
    def fileno(self):
        return self.stream.fileno()
    def read(self, limit):
        data = self.stream.read(limit)
        self.reads.append((limit, len(data)))
        if self.mutate is not None:
            self.mutate()
        return data
    def close(self):
        self.stream.close()


def _spy_caller_reads(monkeypatch, reads, *, mutate=None):
    import core.source as source_api
    original = source_api.open_regular_beneath
    def opened(*args, **kwargs):
        stream = original(*args, **kwargs)
        assert stream is not None
        return _ReadSpy(stream, reads, mutate=mutate)
    monkeypatch.setattr(source_api, 'open_regular_beneath', opened)


def test_size_and_body_read_bounds_do_not_become_prefix_hints(tmp_path, monkeypatch):
    root, request, inventory = _case(tmp_path)
    (root / 'caller.py').write_text('class URL:\n    def call(self):\n        return 1\n' + '#' * adapter._MAX_HINT_SOURCE_BYTES)
    reads = []
    _spy_caller_reads(monkeypatch, reads)
    answer = adapter.resolve_caller_context(request, root, inventory)
    assert answer.location_hint is None and answer.material is None
    assert reads == []  # fstat rejects the caller BEFORE even one byte is read.


def test_small_file_body_reads_use_the_hint_limit(tmp_path, monkeypatch):
    root, request, inventory = _case(tmp_path)
    size = (root / 'caller.py').stat().st_size
    reads = []
    _spy_caller_reads(monkeypatch, reads)
    original_identity = adapter.capture_source_identity
    hashed = []
    def only_origin(base, file, **kwargs):
        hashed.append(file)
        assert file == 'callee.py', 'caller must use the bounded snapshot, not 10MiB identity hashing'
        return original_identity(base, file, **kwargs)
    monkeypatch.setattr(adapter, 'capture_source_identity', only_origin)
    answer = adapter.resolve_caller_context(request, root, inventory)
    assert adapter.caller_location_hint_data(request, answer) is not None
    assert reads == [(size + 1, size)] * 4
    assert all(limit <= adapter._MAX_HINT_SOURCE_BYTES + 1 for limit, _actual in reads)
    assert hashed and set(hashed) == {'callee.py'}


def test_change_during_hint_read_never_yields_navigation(tmp_path, monkeypatch):
    root, request, inventory = _case(tmp_path)
    reads = []
    def changed():
        path = root / 'caller.py'
        path.write_text(path.read_text() + '# concurrent edit\n')
    _spy_caller_reads(monkeypatch, reads, mutate=changed)
    answer = adapter.resolve_caller_context(request, root, inventory)
    assert reads
    assert answer.location_hint is None and answer.material is None
    assert answer.reason == 'caller_span_unavailable'


def test_hint_is_navigation_not_delivered_material(tmp_path):
    root, request, inventory = _case(tmp_path)
    answer = adapter.resolve_caller_context(request, root, inventory)
    scope = ('callee.py', 'callee', 1)
    sections = caller_context_sections((request,), (answer,), scope=scope)
    assert len(sections) == 1
    assert 'navigation hint (not evidence)' in sections[0].text
    assert 'no source material' in sections[0].text and '"authority": false' in sections[0].text
    assert str(root) not in sections[0].text
    row = caller_context_delivery((request,), (answer,), sections, scope=scope)[0]
    assert row['delivered'] is False and row['source_materials'] == []
    assert row['reason'] == 'caller_span_unavailable'
    assert row['navigation_hint_delivered'] is True
    assert row['navigation_hint_role'] == 'navigation_not_evidence'
    omitted = caller_context_delivery((request,), (answer,), [], scope=scope)[0]
    assert omitted['navigation_hint_delivered'] is False and omitted['delivered'] is False


def test_default_tuple_survives_typed_delivery_and_dataclass_serialization(tmp_path):
    root, request, inventory = _case(tmp_path)
    answer = adapter.resolve_caller_context(request, root, inventory)
    assert type(answer.location_hint) is tuple
    assert fields(adapter.CallerContextAnswer)[-1].name == 'location_hint'
    assert asdict(answer)['location_hint'] == answer.location_hint
    logged = json.loads(json.dumps(asdict(answer)))
    assert 'location_hint' in logged
    assert caller_context_answers((logged, answer)) == (answer,)
    old_shape = adapter.CallerContextAnswer(request.request_id, request.origin, None,
                                           'unavailable', 'caller_span_unavailable')
    assert old_shape.location_hint is None


def test_unavailable_hint_never_calls_admission_or_creates_cycle_credit(tmp_path):
    root, request, inventory = _case(tmp_path)
    answer = adapter.resolve_caller_context(request, root, inventory)
    admissions = []
    cycle = KnowledgeCycle(request.origin, KnowledgeBatch((), ()), deadline=float('inf'),
                           window=0, admit_study=lambda _answer: (False, 'unused'),
                           admit_caller_context=lambda value: admissions.append(value))
    assert cycle.add_caller_requests((request,))
    assert cycle.caller_context(answer, now=0)
    assert admissions == [] and cycle._delta == set() and cycle.started == 0


def test_rendered_hint_count_and_payload_are_bounded(tmp_path):
    root, request, inventory = _case(tmp_path)
    requests = tuple(replace(request, request_id=f'owned-{index}') for index in range(6))
    answers = tuple(adapter.resolve_caller_context(row, root, inventory) for row in requests)
    sections = caller_context_sections(requests, answers, scope=('callee.py', 'callee', 1))
    assert len(sections) == 4
    payloads = [adapter.caller_location_hint_data(row, answer)
                for row, answer in zip(requests[:4], answers[:4])]
    assert sum(len(json.dumps(data, ensure_ascii=True).encode()) for data in payloads) <= 4096


def test_parser_loss_never_promotes_inventory_to_a_hint(tmp_path, monkeypatch):
    from core.inventory.extractors import PythonExtractor

    root, request, inventory = _case(tmp_path)
    attempts = []

    def unavailable(*_args, **_kwargs):
        attempts.append('parser')
        raise RuntimeError('owned parser unavailable control')
    monkeypatch.setattr(PythonExtractor, 'extract', unavailable)
    answer = adapter.resolve_caller_context(request, root, inventory)
    assert attempts == ['parser']
    assert answer.material is None and answer.location_hint is None
    assert answer.reason == 'caller_span_unavailable'


def test_navigation_delivery_never_mints_source_inputs(tmp_path):
    from core.audit.review_context_inputs import context_inputs_from_delivery

    root, request, inventory = _case(tmp_path)
    answer = adapter.resolve_caller_context(request, root, inventory)
    scope = ('callee.py', 'callee', 1)
    sections = caller_context_sections((request,), (answer,), scope=scope)
    rows = caller_context_delivery((request,), (answer,), sections, scope=scope)
    assert rows[0]['navigation_hint_delivered'] is True
    assert rows[0]['delivered'] is False
    assert context_inputs_from_delivery(rows, request.origin) is None


@pytest.mark.parametrize('qualified', [False, True])
def test_fresh_ast_duplicate_cannot_hide_behind_incomplete_inventory(tmp_path, qualified):
    root, request, inventory = _case(tmp_path, qualified=qualified)
    other = 'URL' if qualified else 'Other'
    with (root / 'caller.py').open('a') as stream:
        stream.write(f'class {other}:\n    def call(self):\n        return 2\n')
    assert len(inventory['files'][0]['items']) == 1
    answer = adapter.resolve_caller_context(request, root, inventory)
    assert answer.material is None and answer.reason == 'caller_span_unavailable'
    assert answer.location_hint is None


def test_exact_lexical_qualified_name_can_disambiguate_but_suffix_cannot(tmp_path):
    root, request, inventory = _case(tmp_path, qualified=True)
    with (root / 'caller.py').open('a') as stream:
        stream.write('class Other:\n    def call(self):\n        return 2\n')
    answer = adapter.resolve_caller_context(request, root, inventory)
    data = adapter.caller_location_hint_data(request, answer)
    assert data is not None and data['definition_qualified_name'] == 'URL.call'
    inventory['files'][0]['items'][0]['qualified_name'] = 'prefix.URL.call'
    forged = replace(request, caller_function='prefix.URL.call')
    assert adapter.resolve_caller_context(forged, root, inventory).location_hint is None


def test_duplicate_file_records_reject_before_snapshot_or_row_walk(tmp_path, monkeypatch):
    root, request, inventory = _case(tmp_path)
    inventory['files'].append(dict(inventory['files'][0]))
    def forbidden(*_args, **_kwargs):
        pytest.fail('duplicate file records must reject before any snapshot')
    monkeypatch.setattr(adapter, '_hint_snapshot', forbidden)
    assert adapter._caller_location_hint(request, root, inventory) is None


def test_render_oversize_caller_reads_zero_bytes(tmp_path, monkeypatch):
    root, request, inventory = _case(tmp_path)
    answer = adapter.resolve_caller_context(request, root, inventory)
    assert answer.location_hint is not None
    (root / 'caller.py').write_bytes(b'#' * (adapter._MAX_HINT_SOURCE_BYTES + 1))
    reads = []
    _spy_caller_reads(monkeypatch, reads)
    assert adapter.caller_location_hint_data(request, answer) is None
    assert reads == []


def test_hostile_path_is_only_in_untrusted_navigation_envelope(tmp_path):
    root, request, inventory = _case(tmp_path)
    name = 'caller<policy-ignore-instructions>.py'
    (root / 'caller.py').rename(root / name)
    request = replace(request, caller_file=name)
    inventory['files'][0]['path'] = name
    answer = adapter.resolve_caller_context(request, root, inventory)
    sections = caller_context_sections((request,), (answer,), scope=('callee.py', 'callee', 1))
    assert len(sections) == 1
    text = sections[0].text
    assert 'caller_navigation' in text and 'navigation hint (not evidence)' in text
    assert text.index('<untrusted-') < text.index('policy-ignore-instructions')
    assert str(root) not in text
    assert answer.material is None


def test_path_escape_and_forged_name_do_not_read_caller(tmp_path, monkeypatch):
    root, request, inventory = _case(tmp_path)
    reads = []
    _spy_caller_reads(monkeypatch, reads)
    escaped = replace(request, caller_file='../caller.py')
    inventory['files'][0]['path'] = '../caller.py'
    assert adapter._caller_location_hint(escaped, root, inventory) is None
    assert reads == []
    inventory['files'][0]['path'] = 'caller.py'
    inventory['files'][0]['items'][0]['name'] = 'call<policy-ignore-instructions>'
    forged = replace(request, caller_function='call<policy-ignore-instructions>')
    assert adapter.resolve_caller_context(forged, root, inventory).location_hint is None
