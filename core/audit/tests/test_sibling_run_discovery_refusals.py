"""Foreign sibling discovery must not abort a selected ordinary audit."""
import errno
import json
import os
from pathlib import Path

import pytest

from core.audit.joern_backend import sibling_run_dirs


def _runs(tmp_path):
    target = tmp_path / 'source'
    target.mkdir()
    parent = tmp_path / 'runs'
    me, good, foreign = [parent / name for name in ('current', 'good', 'foreign')]
    for run in (me, good, foreign):
        run.mkdir(parents=True)
        (run / '.raptor-run.json').write_text(json.dumps({'target_path': str(target)}))
    return target, parent, me, good, foreign


@pytest.mark.parametrize('code', [errno.EACCES, errno.EPERM, errno.ENOENT])
def test_foreign_manifest_refusal_preserves_readable_matching_run(tmp_path, monkeypatch, code):
    target, _, me, good, foreign = _runs(tmp_path)
    marker = foreign / '.raptor-run.json'
    real_exists, real_open = Path.exists, os.open
    def exists(path):
        if path == marker:
            raise OSError(code, 'foreign marker unavailable', str(path))
        return real_exists(path)
    def opened(path, flags, *args, **kwargs):
        if os.fspath(path) == str(marker):
            raise OSError(code, 'foreign marker unavailable', str(path))
        return real_open(path, flags, *args, **kwargs)
    monkeypatch.setattr(Path, 'exists', exists)
    monkeypatch.setattr(os, 'open', opened)
    assert sibling_run_dirs(me, target_path=target) == [good]


@pytest.mark.parametrize('code', [errno.EACCES, errno.EPERM, errno.ENOENT])
def test_foreign_directory_stat_refusal_is_skipped(tmp_path, monkeypatch, code):
    target, _, me, good, foreign = _runs(tmp_path)
    real = Path.is_dir
    def is_dir(path):
        if path == foreign:
            raise OSError(code, 'foreign directory unavailable', str(path))
        return real(path)
    monkeypatch.setattr(Path, 'is_dir', is_dir)
    assert sibling_run_dirs(me, target_path=target) == [good]


def test_foreign_directory_io_error_is_not_silenced(tmp_path, monkeypatch):
    target, _, me, _, foreign = _runs(tmp_path)
    real = Path.is_dir
    def is_dir(path):
        if path == foreign:
            raise OSError(errno.EIO, 'device failure', str(path))
        return real(path)
    monkeypatch.setattr(Path, 'is_dir', is_dir)
    with pytest.raises(OSError) as exc:
        sibling_run_dirs(me, target_path=target)
    assert exc.value.errno == errno.EIO


def test_selected_target_resolution_error_is_not_silenced(tmp_path, monkeypatch):
    target, _, me, _, _ = _runs(tmp_path)
    real = Path.resolve
    def resolve(path, *args, **kwargs):
        if path == target:
            raise OSError(errno.EACCES, 'selected target unavailable', str(path))
        return real(path, *args, **kwargs)
    monkeypatch.setattr(Path, 'resolve', resolve)
    with pytest.raises(OSError) as exc:
        sibling_run_dirs(me, target_path=target)
    assert exc.value.errno == errno.EACCES


def test_parent_enumeration_error_is_not_silenced(tmp_path, monkeypatch):
    target, parent, me, _, _ = _runs(tmp_path)
    real = Path.iterdir
    def iterdir(path):
        if path == parent:
            raise OSError(errno.EACCES, 'owned parent unavailable', str(path))
        return real(path)
    monkeypatch.setattr(Path, 'iterdir', iterdir)
    with pytest.raises(OSError) as exc:
        sibling_run_dirs(me, target_path=target)
    assert exc.value.errno == errno.EACCES


def test_foreign_manifest_io_error_is_not_silenced(tmp_path, monkeypatch):
    target, _, me, _, foreign = _runs(tmp_path)
    marker = foreign / '.raptor-run.json'
    real_open = os.open
    def opened(path, flags, *args, **kwargs):
        if os.fspath(path) == str(marker):
            raise OSError(errno.EIO, 'device failure', str(path))
        return real_open(path, flags, *args, **kwargs)
    monkeypatch.setattr(os, 'open', opened)
    with pytest.raises(OSError) as exc:
        sibling_run_dirs(me, target_path=target)
    assert exc.value.errno == errno.EIO


@pytest.mark.parametrize('content', ['{broken', '[1, 2]', 'x' * (1024 * 1024 + 1)])
def test_foreign_malformed_nonobject_oversize_metadata_is_refused(tmp_path, content):
    target, _, me, good, foreign = _runs(tmp_path)
    (foreign / '.raptor-run.json').write_text(content)
    assert sibling_run_dirs(me, target_path=target) == [good]


def test_foreign_symlink_metadata_is_refused(tmp_path):
    target, _, me, good, foreign = _runs(tmp_path)
    marker = foreign / '.raptor-run.json'
    marker.unlink()
    marker.symlink_to(good / '.raptor-run.json')
    assert sibling_run_dirs(me, target_path=target) == [good]
