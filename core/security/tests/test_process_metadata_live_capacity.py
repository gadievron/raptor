"""Closed process-metadata tokens consume no live descriptor capacity."""

import os
import threading

import pytest

from core.security import _journal_child_descriptors as descriptors

pytestmark = [
    pytest.mark.fresh_process,  # Uncertainty stays: every later fork of the process would exit.
    pytest.mark.linux_native,  # macOS keeps no such record: test_key_custody_on_macos.py
]


def _close_original(scope, token):
    scope.begin_original_close(token)
    error = None
    try:
        os.close(token.fd)
    except BaseException as caught:
        error = caught
        raise
    finally:
        scope.finish_original_close(token, error=error)


def test_repeated_closed_metadata_does_not_exhaust_process_capacity(tmp_path):
    path = tmp_path / 'ordinary-data'
    path.write_bytes(b'ordinary')
    scope = descriptors._ProcessMetadataScope().enter()
    try:
        for _ in range(descriptors._MAX_RECORDS + 1):
            token = scope.open(path, os.O_RDONLY)
            scope.adopt(token)
            _close_original(scope, token)
        assert scope.records == []
        assert scope in descriptors._ACTIVE
    finally:
        assert scope.retire() == []


def test_token_remains_owned_until_successful_original_close_finishes(tmp_path):
    path = tmp_path / 'ordinary-data'
    path.write_bytes(b'ordinary')
    scope = descriptors._ProcessMetadataScope().enter()
    token = scope.open(path, os.O_RDONLY)
    scope.adopt(token)
    try:
        assert token in scope.records
        scope.begin_original_close(token)
        assert token.state == 'closing' and token in scope.records
        os.close(token.fd)
        assert token in scope.records
        scope.finish_original_close(token)
        assert token.state == 'closed' and token not in scope.records
        with pytest.raises(descriptors.DescriptorCustodyRefused):
            scope.begin_original_close(token)
        assert scope in descriptors._ACTIVE
    finally:
        assert scope.retire() == []


def test_foreign_thread_cannot_reclaim_original_consumer_token(tmp_path):
    path = tmp_path / 'ordinary-data'
    path.write_bytes(b'ordinary')
    scope = descriptors._ProcessMetadataScope().enter()
    token = scope.open(path, os.O_RDONLY)
    scope.adopt(token)
    failures = []

    def foreign_close():
        try:
            scope.begin_original_close(token)
        except BaseException as error:
            failures.append(error)

    thread = threading.Thread(target=foreign_close)
    thread.start()
    thread.join()
    try:
        assert len(failures) == 1
        assert isinstance(failures[0], descriptors.DescriptorCustodyRefused)
        assert token.state == 'open' and token in scope.records
        assert os.fstat(token.fd).st_ino == path.stat().st_ino
        _close_original(scope, token)
        assert token not in scope.records
    finally:
        assert scope.retire() == []


def test_lexical_material_scope_keeps_existing_record_history(tmp_path):
    path = tmp_path / 'ordinary-data'
    path.write_bytes(b'ordinary')
    scope = descriptors.DescriptorScope().enter()
    token = scope.open(path, os.O_RDONLY)
    scope.adopt(token)
    try:
        _close_original(scope, token)
        assert token in scope.records and token.state == 'closed'
        assert descriptors.active_scope() is scope
    finally:
        assert scope.retire() == []


@pytest.mark.parametrize('error_type', [OSError, KeyboardInterrupt])
def test_uncertain_close_is_never_reclaimed_or_reopened(tmp_path, error_type):
    path = tmp_path / 'ordinary-data'
    path.write_bytes(b'ordinary')
    scope = descriptors._ProcessMetadataScope().enter()
    token = scope.open(path, os.O_RDONLY)
    scope.adopt(token)
    scope.begin_original_close(token)
    os.close(token.fd)
    error = error_type('consumer reported uncertain close outcome')
    scope.finish_original_close(token, error=error)
    try:
        assert token in scope.records and token.state == 'uncertain'
        assert descriptors._UNCERTAIN is True
        with pytest.raises(descriptors.DescriptorCustodyRefused):
            scope.open(path, os.O_RDONLY)
        with pytest.raises(descriptors.DescriptorCustodyRefused):
            scope.begin_original_close(token)
    finally:
        assert scope.retire()
    assert descriptors._UNCERTAIN is True
