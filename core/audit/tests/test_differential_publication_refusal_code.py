"""Intrinsic-only bounded publication diagnostic; no provider or executor calls."""
import pytest

from core.audit.orchestrator import _differential_publication_refusal_code


@pytest.mark.parametrize('token', ['ordinary_G_durable_commit_unavailable', 'X', 'a' * 160])
def test_original_intrinsic_refusal_token(token):
    assert _differential_publication_refusal_code(ValueError(token)) == token


@pytest.mark.parametrize('arguments', [(), ('a', 'b'), ('',), ('a' * 161,),
    ('message with body',), ('line\nsecret',), ('a.b',), ('_private',), ('1numeric',),
    ('é',), (123,), ({'prompt': 'never read'},)])
def test_non_token_exception_storage_is_omitted(arguments):
    assert _differential_publication_refusal_code(ValueError(*arguments)) is None


def test_original_C_storage_bypasses_hostile_exception_access():
    touched = []
    class Hostile(ValueError):
        @property
        def args(self):
            touched.append('args')
            raise AssertionError('foreign args property')
        def __getattribute__(self, name):
            touched.append(name)
            raise AssertionError('foreign getter')
        def __str__(self):
            touched.append('str')
            raise AssertionError('foreign formatting')
    error = Hostile('original_refusal')
    assert _differential_publication_refusal_code(error) == 'original_refusal'
    assert touched == []


def test_string_subclass_is_not_inspected():
    touched = []
    class Foreign(str):
        def __len__(self):
            touched.append('len')
            raise AssertionError('foreign length')
        def __getitem__(self, key):
            touched.append('index')
            raise AssertionError('foreign index')
        def __iter__(self):
            touched.append('iter')
            raise AssertionError('foreign iteration')
    assert _differential_publication_refusal_code(ValueError(Foreign('looks_valid'))) is None
    assert touched == []


def test_foreign_object_is_not_probed():
    touched = []
    class Foreign:
        def __getattribute__(self, name):
            touched.append(name)
            raise AssertionError('foreign object getter')
    assert _differential_publication_refusal_code(Foreign()) is None
    assert touched == []
