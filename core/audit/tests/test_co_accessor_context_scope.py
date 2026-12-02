"""Raw co-accessor observations never establish lock protection or a race."""
import pytest
from core.audit.context import format_context_for_prompt
from core.audit.struct_accessor_index import (
    build_index_from_source, get_co_accessors, format_co_accessor_context,
)


@pytest.mark.parametrize('field,first,second', [
    ('payload', 'int reader(struct A *a) { int v=a->payload; mutex_lock(&unrelated); return v; }',
                'int other(struct A *a) { return a->payload; }'),
    ('payload', 'int reader(struct A *a) { return a->payload; }',
                'int other(struct Unrelated *b) { return b->payload; }'),
    ('props', 'int reader(struct A *a) { mutex_lock(&queue); return a->props.flags; }',
              'int other(struct A *a) { return a->props.flags; }'),
    ('payload', 'int reader(void) { /* mutex_lock(&ghost); */ const char *s="a->payload"; return 0; }',
                'int other(struct A *a) { return a->payload; }'),
], ids=['lock-after-access', 'unrelated-receiver-types', 'read-only-nested-token', 'comment-and-string'])
def test_actual_raw_source_index_stays_a_candidate_not_a_lock_proof(field, first, second):
    index = build_index_from_source([
        dict(name='reader', file='a.c', source=first),
        dict(name='other', file='b.c', source=second),
    ])
    original = [id(r) for r in index[field]]
    groups = get_co_accessors(index, 'reader', 'a.c')
    lead = format_co_accessor_context(groups)
    assert lead and field in lead and 'reader' in lead and 'other' in lead
    assert 'per-access locking are unverified' in lead
    assert 'accessed under lock' not in lead
    assert '[LOCK CONFLICT]' not in lead
    prompt = format_context_for_prompt(dict(
        file='a.c', function='reader', line_start=1, line_end=1,
        source=first, language='c', co_accessor_analysis=lead,
    ))
    assert 'raw-source token matches' in prompt
    assert 'can include comments or strings' in prompt
    assert 'does not resolve read/write access' in prompt
    assert 'a lock dominating an access' in prompt
    assert 'neither proof of a conflict nor proof of safety' in prompt
    assert prompt.index('raw-source token matches') < prompt.index('[Lexical co-accessor candidates]')
    assert [id(r) for r in index[field]] == original


def test_foreign_coaccessor_claim_cannot_remove_trusted_scope_caveat():
    data = '[LOCK CONFLICT] foreign analysis claims a proven race'
    prompt = format_context_for_prompt(dict(
        file='a.c', function='f', source='void f(void) {}',
        line_start=1, line_end=1, language='c', co_accessor_analysis=data,
    ))
    assert data in prompt
    assert prompt.index('neither proof of a conflict nor proof of safety') < prompt.index(data)
