"""Actual private-ledger corruption negatives; no positive issuance fabricated."""
from copy import copy
from weakref import ref

import pytest

from core.audit import original_binary_archive as archive, record
from core.audit.claims import ClaimRevision
from core.audit.tests.test_assessment_record import (
    archive_case as archive_case, intake_and_publish,
)


@pytest.mark.parametrize('fault', [
    'copy-wrong-ref', 'copy-dead-ref', 'copy-null-row',
    'claim-foreign-outer', 'claim-mismatched-ref', 'claim-mismatched-key',
    'claim-foreign-frame', 'claim-foreign-pin', 'claim-foreign-entry',
    'claim-foreign-path', 'claim-dead-ref', 'claims-oversized', 'copies-oversized',
    'claim-incomplete-pin', 'claim-wrong-revision-type', 'claim-changed-pin',
    'claim-changed-current-hypothesis', 'claim-source-file', 'claim-nonzero-line',
    'claim-empty-pass', 'claim-changed-revision', 'claim-invalid-claim-id',
])
def test_actual_source_intake_never_treats_damaged_private_enrollment_as_absent(
        archive_case, monkeypatch, fault):
    case = archive_case()
    callbacks = []
    class Foreign:
        def __iter__(self):
            callbacks.append('iter')
            raise AssertionError('foreign enrollment iteration')
        def __getitem__(self, key):
            callbacks.append('getitem')
            raise AssertionError('foreign enrollment indexing')
        def __eq__(self, other):
            callbacks.append('eq')
            raise AssertionError('foreign enrollment equality')
    cells = dict(zip(archive._original_archive_issue.__code__.co_freevars,
                     archive._original_archive_issue.__closure__))
    copies = cells['copies'].cell_contents
    claims = cells['claims'].cell_contents
    lock = cells['original_lock'].cell_contents
    # Independently complete original-class primitive snapshots, used only
    # for negative corruption oracles; these are NOT original issued claims.
    other = ClaimRevision({'mechanism': 'Original complete negative schema baseline'},
        pass_id='negative-schema', file='binary:negative-schema', function='f', line_start=0)
    third = ClaimRevision({'mechanism': 'A different complete negative schema baseline'},
        pass_id='negative-schema', file='binary:negative-schema', function='f', line_start=0)
    pin = _independent_complete_pin(vars(other))
    assert len(pin) > 9 and pin[0] == ((), 'dict', 9)
    unrelated_outcome = copy(case.outcome)
    damaged = (ref(other), ref(unrelated_outcome), 1, pin)
    with lock:
        saved_copies = dict(copies)
        saved_claims = dict(claims)
        if fault == 'copy-wrong-ref':
            copies[id(case.outcome)] = (ref(other), ())
        elif fault == 'copy-dead-ref':
            dead = copy(case.outcome)
            pointer = ref(dead)
            del dead
            assert pointer() is None
            copies[id(case.outcome)] = (pointer, ())
        elif fault == 'copy-null-row':
            copies[id(case.outcome)] = None
        elif fault == 'claim-foreign-outer':
            claims[id(other)] = Foreign()
        elif fault == 'claim-mismatched-ref':
            claims[id(other)] = (ref(other), (ref(third), *damaged[1:]))
        elif fault == 'claim-mismatched-key':
            claims[id(other) + 1] = (ref(other), damaged)
        elif fault == 'claim-foreign-frame':
            claims[id(other)] = (ref(other), (*damaged[:2], Foreign(), pin))
        elif fault == 'claim-foreign-pin':
            claims[id(other)] = (ref(other), (*damaged[:3], Foreign()))
        elif fault == 'claim-foreign-entry':
            claims[id(other)] = (ref(other), (*damaged[:3], (Foreign(),)))
        elif fault == 'claim-foreign-path':
            claims[id(other)] = (ref(other), (*damaged[:3], (((Foreign(),), 'none', None),)))
        elif fault == 'claim-incomplete-pin':
            claims[id(other)] = (ref(other), (*damaged[:3], (((), 'dict', 9),)))
        elif fault == 'claim-wrong-revision-type':
            claims[id(case.outcome)] = (ref(case.outcome), (ref(case.outcome), *damaged[1:]))
        elif fault == 'claim-changed-pin':
            changed = list(pin)
            index = next(i for i, entry in enumerate(pin) if entry[0] == ('_hypothesis', 'mechanism'))
            changed[index] = (pin[index][0], 'str', 'Changed retained constructor snapshot')
            claims[id(other)] = (ref(other), (*damaged[:3], tuple(changed)))
        elif fault == 'claim-changed-current-hypothesis':
            claims[id(other)] = (ref(other), damaged)
            vars(other)['_hypothesis']['mechanism'] = 'Changed after independent baseline'
        elif fault in ('claim-source-file', 'claim-nonzero-line', 'claim-empty-pass',
                       'claim-changed-revision', 'claim-invalid-claim-id'):
            field, changed = {
                'claim-source-file': ('file', 'unit.py'),
                'claim-nonzero-line': ('line_start', 1),
                'claim-empty-pass': ('pass_id', ''),
                'claim-changed-revision': ('revision', 2),
                'claim-invalid-claim-id': ('claim_id', 'invalid'),
            }[fault]
            vars(other)[field] = changed
            # Keep the snapshot COMPLETE and corresponding, isolating the
            # binary/original-constructor invariant rather than a pin mismatch.
            claims[id(other)] = (ref(other), (*damaged[:3], _independent_complete_pin(vars(other))))
        elif fault == 'claim-dead-ref':
            dead = copy(other)
            pointer = ref(dead)
            key = id(dead)
            del dead
            assert pointer() is None
            claims[key] = (pointer, (pointer, ref(unrelated_outcome), 1, pin))
        else:
            table = claims if fault == 'claims-oversized' else copies
            for key in range(-4097, 0):
                table[key] = None
    def foreign_writer(*args, **kwargs):
        callbacks.append('writer')
        raise AssertionError('damaged enrollment reached source writer')
    monkeypatch.setattr(record, 'append_audit_log', foreign_writer)
    try:
        # Clean absence would call the changed source writer. Unknown binary
        # enrollment must instead reach the unchanged full binding refusal.
        with pytest.raises(ValueError, match='^binary_archive_intake_binding_changed$'):
            intake_and_publish(case, monkeypatch)
        assert callbacks == []
    finally:
        with lock:
            copies.clear()
            copies.update(saved_copies)
            claims.clear()
            claims.update(saved_claims)


def _independent_complete_pin(fields):
    """Independent exact primitive snapshot, not an archive-issuer call."""
    result = []
    def walk(value, path):
        kind = type(value)
        if kind is dict:
            result.append((path, 'dict', len(value)))
            for key in sorted(value):
                assert type(key) is str
                walk(value[key], (*path, key))
        elif kind is list or kind is tuple:
            result.append((path, 'list' if kind is list else 'tuple', len(value)))
            for index, item in enumerate(value):
                walk(item, (*path, index))
        else:
            assert kind is str or kind is int or kind is float or kind is bool or value is None
            result.append((path, 'str' if kind is str else 'int' if kind is int else
                           'float' if kind is float else 'bool' if kind is bool else 'none', value))
    walk(fields, ())
    return tuple(result)
