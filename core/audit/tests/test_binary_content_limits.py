"""Bound content observations with inert owned bytes; no backend executes."""
from hashlib import sha256

import pytest

from core.audit import binary_context, binary_review_scope
from core.audit.run_memo import BoundedMemo
from core import source


@pytest.fixture(autouse=True)
def own_content_memo(monkeypatch):
    monkeypatch.setattr(binary_context, "_TARGET_SHA_MEMO", BoundedMemo(4))


def test_oversized_module_is_rejected_before_open(tmp_path, monkeypatch):
    target = tmp_path / "owned.bin"
    target.write_bytes(b"12345")
    opens = []

    def forbidden(*args, **kwargs):
        opens.append(args)
        raise AssertionError("oversized input must not be opened")

    monkeypatch.setattr(source, "open_regular", forbidden)
    assert binary_review_scope.capture_binary_module(target, max_bytes=4) is None
    assert opens == []


def test_cached_digest_cannot_bypass_a_smaller_limit(tmp_path):
    target = tmp_path / "owned.bin"
    target.write_bytes(b"12345")
    assert binary_context._target_content_sha(target) == sha256(b"12345").hexdigest()
    hits = binary_context._TARGET_SHA_MEMO.hit_count
    assert binary_context._target_content_sha(target, max_bytes=4) is None
    assert binary_context._TARGET_SHA_MEMO.hit_count == hits


@pytest.mark.parametrize("content,limit", [(b"", 0), (b"1234", 4), (b"1234", 5)])
def test_complete_bounded_hash_keeps_original_bytes(tmp_path, content, limit):
    target = tmp_path / "owned.bin"
    target.write_bytes(content)
    stamp = binary_review_scope.capture_binary_module(target, max_bytes=limit)
    assert stamp is not None
    assert stamp.sha256 == sha256(content).hexdigest()
    assert stamp.version[2] == len(content)
    assert stamp.current()


def test_growing_file_reads_at_most_limit_plus_one(tmp_path, monkeypatch):
    target = tmp_path / "owned.bin"
    target.write_bytes(b"1234")
    original_open = source.open_regular
    reads, streams = [], []

    class GrowingRead:
        def __init__(self, stream):
            self.stream = stream
            self.grown = False

        def __enter__(self):
            self.stream.__enter__()
            return self

        def __exit__(self, *args):
            return self.stream.__exit__(*args)

        def fileno(self):
            return self.stream.fileno()

        def read(self, size):
            assert 0 < size <= 5
            data = self.stream.read(size)
            reads.append(len(data))
            if not self.grown:
                self.grown = True
                with target.open("ab") as growing:
                    growing.write(b"x" * (1024 * 1024))
            return data

    def growing_open(*args, **kwargs):
        stream = original_open(*args, **kwargs)
        assert stream is not None
        streams.append(stream)
        return GrowingRead(stream)

    with monkeypatch.context() as patch:
        patch.setattr(source, "open_regular", growing_open)
        assert binary_context._target_content_sha(target, max_bytes=4) is None
    assert sum(reads) == 5
    assert streams and all(stream.closed for stream in streams)
    target.write_bytes(b"1234")
    assert binary_context._target_content_sha(target, max_bytes=4) == sha256(b"1234").hexdigest()


def test_failed_bounded_read_is_not_cached(tmp_path, monkeypatch):
    target = tmp_path / "owned.bin"
    target.write_bytes(b"1234")
    attempts = []

    def unavailable(*args, **kwargs):
        attempts.append(True)
        return None

    with monkeypatch.context() as patch:
        patch.setattr(source, "open_regular", unavailable)
        assert binary_context._target_content_sha(target, max_bytes=4) is None
    assert attempts == [True]
    assert binary_context._target_content_sha(target, max_bytes=4) == sha256(b"1234").hexdigest()


def test_current_stamp_rejects_growth_without_content_read(tmp_path, monkeypatch):
    target = tmp_path / "owned.bin"
    target.write_bytes(b"1234")
    stamp = binary_review_scope.capture_binary_module(target)
    assert stamp is not None
    target.write_bytes(b"x" * 4096)
    opens = []

    def forbidden(*args, **kwargs):
        opens.append(args)
        raise AssertionError("growth invalidates the original stamp before open")

    monkeypatch.setattr(source, "open_regular", forbidden)
    assert stamp.current() is False
    assert opens == []


@pytest.mark.parametrize("limit", [True, -1, 1.5, "4"])
def test_invalid_content_limit_is_unavailable(tmp_path, limit):
    target = tmp_path / "owned.bin"
    target.write_bytes(b"1234")
    assert binary_review_scope.capture_binary_module(target, max_bytes=limit) is None
