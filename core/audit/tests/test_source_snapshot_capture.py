"""Actual owned files/descriptors only; snapshot data never grants a verdict."""
from dataclasses import FrozenInstanceError
from hashlib import sha256
import os

import pytest

from core.audit import refutation_source as source


def _watch_open(monkeypatch, after_read=None):
    real_open = source.open_regular_beneath
    opened, reads = [], []
    class Watched:
        def __init__(self, stream):
            self.stream = stream
        def __enter__(self):
            self.stream.__enter__()
            return self
        def __exit__(self, *args):
            return self.stream.__exit__(*args)
        def fileno(self):
            return self.stream.fileno()
        def read(self, size):
            value = self.stream.read(size)
            reads.append((size, value))
            if after_read is not None:
                after_read()
            return value
    def opening(*args, **kwargs):
        stream = real_open(*args, **kwargs)
        if stream is None:
            return None
        value = Watched(stream)
        opened.append(value)
        return value
    monkeypatch.setattr(source, 'open_regular_beneath', opening)
    return opened, reads


def test_retained_bytes_and_identity_share_one_actual_descriptor_read(tmp_path, monkeypatch):
    path = tmp_path / 'owned.php'
    data = b'<?php\r\nfunction f() { return "\xff"; }\r\n'
    path.write_bytes(data)
    opened, reads = _watch_open(monkeypatch)
    captured = source._capture_source_snapshot(tmp_path, path.name)
    assert captured is not None and type(captured.data) is bytes
    assert captured.data == data and captured.identity.sha256 == sha256(data).hexdigest()
    stamp = path.stat()
    assert captured.identity.version == (stamp.st_dev, stamp.st_ino, stamp.st_size,
                                         stamp.st_mtime_ns, stamp.st_ctime_ns)
    assert len(opened) == len(reads) == 1 and reads[0][0] == len(data) + 1
    assert opened[0].stream.closed
    with pytest.raises(FrozenInstanceError):
        captured.data = b'changed'


@pytest.mark.parametrize('size', [0, 65536, 65537])
def test_snapshot_byte_boundary_refuses_whole_file_before_read(tmp_path, monkeypatch, size):
    path = tmp_path / 'owned.php'
    path.write_bytes(b'a' * size)
    opened, reads = _watch_open(monkeypatch)
    captured = source._capture_source_snapshot(tmp_path, path.name)
    assert len(opened) == 1 and opened[0].stream.closed
    if size > 65536:
        assert captured is None and reads == []
    else:
        assert captured is not None and captured.data == b'a' * size
        assert len(reads) == 1


@pytest.mark.parametrize('cap', [True, 0, -1, 65537, '65536'])
def test_snapshot_caller_cannot_expand_or_coerce_budget(tmp_path, monkeypatch, cap):
    path = tmp_path / 'owned.php'
    path.write_bytes(b'owned')
    opened, reads = _watch_open(monkeypatch)
    assert source._capture_source_snapshot(tmp_path, path.name, max_bytes=cap) is None
    assert opened == reads == []


def test_snapshot_supports_stricter_cap_and_existing_excerpt_normalization(tmp_path):
    path = tmp_path / 'owned.php'
    path.write_bytes(b'first\r\nsecond\rthird\n')
    assert source._capture_source_snapshot(tmp_path, path.name, max_bytes=4) is None
    captured = source._capture_source_snapshot(tmp_path, path.name,
        excerpt='second\nthird\n', line_start=2)
    assert captured is not None and captured.data == path.read_bytes()
    assert source._capture_source_snapshot(tmp_path, path.name,
        excerpt='not current', line_start=2) is None


@pytest.mark.parametrize('mutation', ['grow', 'rewrite-and-restore'])
def test_actual_descriptor_version_change_refuses_snapshot(tmp_path, monkeypatch, mutation):
    path = tmp_path / 'owned.php'
    original = b'<?php echo 1;\n'
    path.write_bytes(original)
    def change():
        stamp = path.stat()
        path.write_bytes(original + b'growth' if mutation == 'grow' else original)
        os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns + 2_000_000_000))
    opened, reads = _watch_open(monkeypatch, change)
    assert source._capture_source_snapshot(tmp_path, path.name) is None
    assert len(reads) == 1 and opened[0].stream.closed


def test_path_replacement_changes_inode_stamp_and_refuses_then_fresh_read_succeeds(tmp_path, monkeypatch):
    path, replacement = tmp_path / 'owned.php', tmp_path / 'replacement.php'
    old, new = b'<?php echo 1;\n', b'<?php echo 2;\n'
    path.write_bytes(old)
    replacement.write_bytes(new)
    def replace_once():
        replacement.replace(path)
    with monkeypatch.context() as local:
        opened, reads = _watch_open(local, replace_once)
        captured = source._capture_source_snapshot(tmp_path, path.name)
    # Replacement unlinks the opened inode and changes its ctime: refuse.
    assert captured is None and len(reads) == 1
    assert opened[0].stream.closed
    fresh = source.capture_source_identity(tmp_path, path.name)
    assert fresh is not None
    assert fresh.sha256 == sha256(new).hexdigest()


def test_outside_root_symlink_and_nonregular_source_refuse(tmp_path):
    root = tmp_path / 'root'
    root.mkdir()
    outside = tmp_path / 'outside.php'
    outside.write_bytes(b'foreign')
    (root / 'escape.php').symlink_to(outside)
    assert source._capture_source_snapshot(root, '../outside.php') is None
    assert source._capture_source_snapshot(root, 'escape.php') is None
    assert source._capture_source_snapshot(root, '.') is None
    inside = root / 'inside.php'
    inside.write_bytes(b'owned')
    (root / 'alias.php').symlink_to(inside)
    # Existing confine resolves an already-contained alias before anchored open;
    # preserve the public API's behavior rather than invent a new symlink rule.
    captured = source._capture_source_snapshot(root, 'alias.php')
    assert captured is not None and captured.identity == source.capture_source_identity(root, 'alias.php')


def test_final_symlink_swap_after_confinement_refuses_anchored_open(tmp_path, monkeypatch):
    root = tmp_path / 'root'
    root.mkdir()
    path = root / 'owned.php'
    path.write_bytes(b'owned')
    outside = tmp_path / 'outside.php'
    outside.write_bytes(b'foreign')
    opening = source.open_regular_beneath
    def swapped(*args, **kwargs):
        path.unlink()
        path.symlink_to(outside)
        return opening(*args, **kwargs)
    monkeypatch.setattr(source, 'open_regular_beneath', swapped)
    assert source._capture_source_snapshot(root, path.name) is None


def test_public_identity_keeps_large_file_streaming_and_return_type(tmp_path, monkeypatch):
    path = tmp_path / 'large.c'
    data = b'x' * (source._HASH_CHUNK_BYTES + 17)
    path.write_bytes(data)
    opened, reads = _watch_open(monkeypatch)
    result = source.capture_source_identity(tmp_path, path.name)
    assert type(result) is source.SourceIdentity and result.sha256 == sha256(data).hexdigest()
    assert len(opened) == 1 and opened[0].stream.closed
    assert len(reads) >= 2 and max(size for size, _ in reads) <= source._HASH_CHUNK_BYTES
    assert source._capture_source_snapshot(tmp_path, path.name) is None


def test_snapshot_cancellation_retires_real_stream_without_swallowing(tmp_path, monkeypatch):
    path = tmp_path / 'owned.php'
    path.write_bytes(b'owned')
    failure = KeyboardInterrupt('owned descriptor cancellation')
    def cancel():
        raise failure
    opened, reads = _watch_open(monkeypatch, cancel)
    with pytest.raises(KeyboardInterrupt) as caught:
        source._capture_source_snapshot(tmp_path, path.name)
    assert caught.value is failure and len(reads) == 1 and opened[0].stream.closed
