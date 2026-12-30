"""Unicode lookup subjects retain exact current-source binding and limits."""

import time

import pytest

from core.audit.knowledge_requests import KnowledgeOrigin, register_requests
from core.audit.knowledge_runtime import AuditKnowledgeRuntime
from core.audit.knowledge_study import _prepare
from core.audit.orchestrator import OrchestratorConfig, StudyQueue
from core.audit.refutation_source import capture_source_identity
from core.concepts.subject_study import StudySubject, StudySubjects
from core.inventory import build_inventory
from core.inventory.extractors import _ts_parser_for

pytestmark = pytest.mark.fresh_process(whole_file=True)

_GO = 'package owned\nfunc Δοκιμή() int { return 1 }\nfunc Caller() { Δοκιμή() }\n'
_PYTHON = 'def δοκιμή():\n    return 1\ndef Caller():\n    return δοκιμή()\n'


def _case(tmp_path, source=_PYTHON, file='owned.py'):
    if file.endswith('.go') and _ts_parser_for('go') is None:
        pytest.skip('Go grammar required for exact origin spans')
    root = tmp_path / 'target'
    root.mkdir()
    (root / file).write_text(source)
    inventory = build_inventory(str(root), str(tmp_path / 'inventory'), parallel=False)
    entry = next(entry for entry in inventory['files'] if entry['path'] == file)
    caller = next(item for item in entry['items']
                  if item['name'] == 'Caller' and item['kind'] == 'function')
    excerpt = '\n'.join(source.splitlines()[caller['line_start'] - 1:caller['line_end']])
    identity = capture_source_identity(root, file, excerpt=excerpt, line_start=caller['line_start'])
    assert identity is not None
    origin = KnowledgeOrigin('unicode-study-review', file, 'Caller',
                             caller['line_start'], caller['line_end'], identity)
    runtime = AuditKnowledgeRuntime(root, StudyQueue(), deadline=time.monotonic() + 30,
                                    max_model_calls=2, study_job_call_limit=2)
    config = OrchestratorConfig(target_path=root, out_dir=tmp_path / 'audit', study_root=root)
    return root, origin, runtime, config


def _requests(origin, names):
    batch = register_requests({'reading_list': [
        {'subject': name, 'resolution': 'identifier', 'context': 'Understand this exact implementation.'}
        for name in names
    ]}, origin)
    assert not batch.rejected
    assert len(batch.accepted) == len(names)
    return batch.accepted


def _packet(requests, runtime, plan):
    subjects = StudySubjects(tuple(StudySubject(r.request_id, r.subject, r.context,
                                               r.resolution, r.origin.file) for r in requests),
        bind_packet=lambda packet: runtime.bindings.bind(packet, expected=plan.expected),
        request_items=plan.request_items, material_roots=plan.material_roots,
        request_context=plan.request_context)
    return subjects.prepare(plan.items, [])


@pytest.mark.parametrize('file,source,name', [
    pytest.param('owned.go', _GO, 'Δοκιμή', id='go'),
    pytest.param('owned.py', _PYTHON, 'δοκιμή', id='python'),
    pytest.param('owned.go', 'package owned\ntype Δομή struct {}\n'
                 'func (δ *Δομή) Μέθοδος() {}\nfunc Caller() {}\n',
                 'Δομή.Μέθοδος', id='qualified-method'),
])
def test_unicode_subject_reaches_current_bound_source(tmp_path, file, source, name):
    root, origin, runtime, config = _case(tmp_path, source, file)
    requests = _requests(origin, [name])
    plan = _prepare(requests, runtime, config)
    assert not plan.unavailable
    assert plan.request_items[requests[0].request_id]
    assert plan.jobs[requests[0].request_id]
    packet = _packet(requests, runtime, plan)
    assert [subject.subject for subject in packet.subjects] == [name]
    assert packet.materials and all(material.binding_id for material in packet.materials)
    assert runtime.bindings.admit_inputs(packet.materials) == (
        True, 'source_fragments_unchanged; explanation_remains_untrusted')
    assert name in packet.prompt()
    assert (root / file).read_text() == source
    (root / file).write_text(source + '\n')
    assert runtime.bindings.admit_inputs(packet.materials) == (False, 'study_material_changed')


def test_unicode_confusables_retain_distinct_source_jobs(tmp_path):
    source = 'package owned\nfunc K() {}\nfunc K() {}\nfunc Caller() {}\n'
    _root, origin, runtime, config = _case(tmp_path, source, 'owned.go')
    requests = _requests(origin, ['K', 'K'])
    plan = _prepare(requests, runtime, config)
    assert not plan.unavailable
    first, second = (plan.jobs[request.request_id] for request in requests)
    assert first and second and first != second
    packet = _packet(requests, runtime, plan)
    assert {subject.subject for subject in packet.subjects} == {'K', 'K'}
    assert {item.name for item in plan.items} == {'K', 'K'}


def test_unicode_subject_with_ambiguous_source_remains_unavailable(tmp_path):
    source = _GO.replace('func Caller()', 'func Δοκιμή() int { return 2 }\nfunc Caller()')
    _root, origin, runtime, config = _case(tmp_path, source, 'owned.go')
    requests = _requests(origin, ['Δοκιμή'])
    plan = _prepare(requests, runtime, config)
    assert plan.unavailable[requests[0].request_id] == 'ambiguous_identifier_material'
    assert not plan.request_items[requests[0].request_id]


@pytest.mark.parametrize('subject', [
    'Δοκιμή()', 'Δοκιμή + other', 'Δοκιμή?', 'Δοκιμή\x00', 'Δοκιμή\nother',
    'Δοκιμή..other', 'Δοκιμή:::other', '1Δοκιμή', '²Δοκιμή', 'Δοκιμή' * 30,
])
def test_unicode_admission_preserves_request_rejections(tmp_path, subject):
    _root, origin, _runtime, _config = _case(tmp_path)
    batch = register_requests({'reading_list': [{'subject': subject}]}, origin)
    assert not batch.accepted and batch.rejected


def test_go_letter_outside_python_shape_keeps_exact_request(tmp_path):
    _root, origin, _runtime, _config = _case(tmp_path)
    name = '\u037aName'
    assert not name.isidentifier()
    requests = _requests(origin, [name])
    assert requests[0].subject == name
