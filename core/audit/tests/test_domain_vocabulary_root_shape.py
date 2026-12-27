"""Optional domain model roots are objects; other JSON roots are absent."""

import json

import pytest

from core.audit.condition_smt import DomainVocabulary


@pytest.mark.parametrize("payload", [
    '"entry"', '["entry"]', 'true', '1', '1.5',
    'null', 'false', '0', '""', '[]', '{}',
])
def test_nonobject_json_model_cannot_abort_empty_vocabulary(payload: str) -> None:
    record = json.loads(payload)
    vocab = DomainVocabulary.from_domain_model(record)
    assert vocab == DomainVocabulary()
    assert not vocab.has_content


def test_valid_object_keeps_field_vocabulary() -> None:
    record = json.loads('{"security_fields": ["reviewed_field"]}')
    vocab = DomainVocabulary.from_domain_model(record)
    assert vocab.security_fields == frozenset({"reviewed_field"})
    assert vocab.has_content


def test_valid_object_keeps_exact_pairing() -> None:
    record = json.loads('{"paired_operations": [{"acquire": "take_lock", "release": "drop_lock", "kind": "mutex"}]}')
    vocab = DomainVocabulary.from_domain_model(record)
    assert vocab.lock_pairs == frozenset({("take_lock", "drop_lock")})
    assert vocab.has_content
