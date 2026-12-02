"""Go error recovery must not bind a shorter, different subject name."""

from core.audit.knowledge_study import _prepare
from core.audit.tests.test_unicode_study_requests import _case, _requests


def test_partial_go_name_does_not_bind_an_ascii_study_subject(tmp_path):
    source = 'package owned\nfunc \u037aName() {}\nfunc Caller() { \u037aName() }\n'
    _root, origin, runtime, config = _case(tmp_path, source, 'owned.go')
    requests = _requests(origin, ['Name'])
    plan = _prepare(requests, runtime, config)
    key = requests[0].request_id
    assert plan.unavailable[key] == 'source_subject_unresolved_in_bounded_scope'
    assert not plan.request_items[key]
    assert key not in plan.jobs
    assert not plan.items
