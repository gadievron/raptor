"""Bounded progress diagnostics preserve outcomes when records saturate."""
import json

import pytest

from core.testing import pytest_progress as progress



def test_cap_latches_without_more_writes_or_repeated_notices(tmp_path, monkeypatch, capsys):
    module = progress
    path = tmp_path / 'progress.jsonl'
    path.write_bytes(b' ' * 190)
    with monkeypatch.context() as patch:
        patch.setattr(module, '_MAX_BYTES', 200)
        recorder = module._Progress(path, object())
        recorder.record('start', 'test.py::test_case')
        recorder.record('report', 'test.py::test_case', outcome='passed')
        recorder.record('sessionfinish', exitstatus=0)
        assert path.stat().st_size == 190
        assert recorder.truncated is True
        assert recorder.dropped_events == 3
        assert recorder.notice_error_type is None
    assert capsys.readouterr().err.count('diagnostics truncated') == 1


def test_existing_complete_records_remain_byteexact_when_next_record_overflows(tmp_path, monkeypatch):
    module = progress
    path = tmp_path / 'progress.jsonl'
    path.touch()
    recorder = module._Progress(path, object())
    recorder.record('configure')
    prior = path.read_bytes()
    assert json.loads(prior)['event'] == 'configure'
    with monkeypatch.context() as patch:
        patch.setattr(module, '_MAX_BYTES', len(prior))
        recorder.record('start', 'test.py::test_case')
    assert path.read_bytes() == prior
    assert recorder.truncated is True


def test_symlink_output_is_still_refused_without_target_write(tmp_path):
    module = progress
    target = tmp_path / 'target'
    target.write_bytes(b'original')
    link = tmp_path / 'progress.jsonl'
    link.symlink_to(target)
    with pytest.raises(OSError):
        module._Progress(link, object()).record('configure')
    assert target.read_bytes() == b'original'


def test_nonregular_output_is_still_refused(tmp_path):
    module = progress
    with pytest.raises(OSError):
        module._Progress(tmp_path, object()).record('configure')


def test_short_write_remains_failure(tmp_path, monkeypatch):
    module = progress
    path = tmp_path / 'progress.jsonl'
    path.touch()
    with monkeypatch.context() as patch:
        patch.setattr(module.os, 'write', lambda fd, payload: len(payload)-1)
        with pytest.raises(RuntimeError, match='short write'):
            module._Progress(path, object()).record('configure')


def test_truncation_and_notice_failure_preserve_primary_identity(tmp_path, monkeypatch):
    module = progress
    path = tmp_path / 'progress.jsonl'
    path.touch()
    primary = AssertionError('original body outcome')
    with monkeypatch.context() as patch:
        patch.setattr(module, '_MAX_BYTES', 0)
        def fail_notice(*args, **kwargs):
            raise OSError('owned notice sink failure')
        patch.setattr(module, 'print', fail_notice, raising=False)
        recorder = module._Progress(path, object())
        with pytest.raises(AssertionError) as caught:
            try:
                raise primary
            finally:
                recorder.record('report', outcome='failed')
        assert caught.value is primary
        assert recorder.notice_error_type == 'OSError'
        assert recorder.truncated is True
        assert path.stat().st_size == 0
