"""Small inputs never request cap-sized temporary read buffers."""
import io
import pytest
from core.source.streams import read_bounded_bytes, preserving_stream_error


@pytest.mark.parametrize("cap", [64 * 1024 * 1024, 128 * 1024 * 1024])
def test_tiny_stream_uses_small_requests_with_large_cap(cap):
    calls = []
    class Reader(io.BytesIO):
        def read(self, size=-1):
            calls.append(size)
            assert 0 < size <= 64 * 1024
            return super().read(size)
    assert read_bounded_bytes(Reader(b"owned marker"), cap + 1) == b"owned marker"
    assert len(calls) == 2


def test_short_reads_continue_and_growth_sentinel_is_preserved():
    class Short(io.BytesIO):
        def read(self, size=-1):
            return super().read(min(size, 3))
    stream = Short(b"a" * 30)
    assert read_bounded_bytes(stream, 11) == b"a" * 11
    assert stream.tell() == 11  # Limit did not consume beyond sentinel.
    assert stream.getvalue()[11:] == b"a" * 19


def test_primary_chunk_error_retains_exact_identity_over_close_error():
    primary = KeyboardInterrupt("owned read stop")
    class Reader(io.BytesIO):
        def read(self, size=-1):
            raise primary
        def close(self):
            super().close()
            raise OSError("owned close stop")
    with pytest.raises(KeyboardInterrupt) as caught:
        with preserving_stream_error(Reader(b"x")) as stream:
            read_bounded_bytes(stream, 128 * 1024 * 1024)
    assert caught.value is primary


@pytest.mark.parametrize("extra", [b"", b"sentinel"])
def test_contained_binary_prefix_avoids_oversize_copy_and_keeps_truncation(extra):
    from core.source.contained import _bytes_capped_from
    cap = 128 * 1024
    requests = []
    class Reader(io.BytesIO):
        def read(self, size=-1):
            requests.append(size)
            assert 0 < size <= 64 * 1024
            return super().read(size)
    reader = Reader(b"a" * cap + extra)
    result = _bytes_capped_from(reader, cap)
    assert result == (b"a" * cap, bool(extra))
    assert requests == [64 * 1024, 64 * 1024, 1]
    assert reader.closed


def test_empty_limit_does_not_read():
    class Never:
        def read(self, size):
            pytest.fail("zero limit must not read")
    assert read_bounded_bytes(Never(), 0) == b""
