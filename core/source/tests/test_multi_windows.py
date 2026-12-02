"""One source open must retain disjoint windows without losing cap checks."""

import io

import pytest

from core.source import windows
from core.source.lines import split_lines


@pytest.mark.parametrize("chunk", [1, 3, 65536])
@pytest.mark.parametrize("raw", [b"", b"a\n", b"a\r\nb\r\nc\n", b"a\rb\nc\nend",
                                 "é🙂\nfirst\nsecond\nend".encode(), b"a\n\xff\n\xe2\x82"])
def test_disjoint_windows_match_original_line_content(tmp_path, monkeypatch, chunk, raw):
    path = tmp_path / "source.c"
    path.write_bytes(raw)
    monkeypatch.setattr(windows, "_CHUNK_BYTES", chunk)
    expected = split_lines(raw.decode("utf-8", errors="replace"))
    for ranges in [(), ((0, 1),), ((0, 1), (2, 4)), ((1, 1), (2, 9)), ((100, 101),)]:
        assert windows.read_line_windows_capped(path, ranges, max_bytes=len(raw)) == (
            [expected[start:end] for start, end in ranges], False)


@pytest.mark.parametrize("ranges", [(), ((0, 1),), ((0, 1), (3, 4))])
def test_whole_file_cap_remains_after_all_requested_windows(tmp_path, monkeypatch, ranges):
    path = tmp_path / "source.c"
    path.write_bytes(b"a\nb\nc\nd\ne\n")
    monkeypatch.setattr(windows, "_CHUNK_BYTES", 2)
    assert windows.read_line_windows_capped(path, ranges, max_bytes=8) == (
        [[] for _ in ranges], True)


@pytest.mark.parametrize("ranges", [((0, 1), (0, 2)), ((2, 3), (0, 1)),
                                    ((-1, 0),), ((0, -1),), ((False, 1),),
                                    ((0, 1, 2),), "not-windows", [(0, 0)] * 17])
def test_invalid_window_plan_refuses_before_open(monkeypatch, ranges):
    def unexpected_open(*args, **kwargs):
        pytest.fail("invalid plan opened source")
    monkeypatch.setattr(windows, "open_regular", unexpected_open)
    with pytest.raises(ValueError):
        windows.read_line_windows_capped(None, ranges, max_bytes=10)


def test_disjoint_windows_use_one_open_and_drain_late_failures(monkeypatch):
    calls = []
    class LateFailure(io.BytesIO):
        def read(self, count=-1):
            if self.tell() >= 6:
                raise OSError("late source read failure")
            return super().read(min(count, 2))
    stream = LateFailure(b"a\nb\nc\nd\n")
    def open_once(*args, **kwargs):
        calls.append(args)
        return stream
    monkeypatch.setattr(windows, "open_regular", open_once)
    assert windows.read_line_windows_capped(None, ((0, 1), (2, 3)), max_bytes=20) is None
    assert len(calls) == 1
    assert stream.closed


def test_target_root_does_not_admit_foreign_symlink(tmp_path):
    root = tmp_path / "target"
    root.mkdir()
    outside = tmp_path / "foreign.c"
    outside.write_text("secret outside target\n")
    link = root / "source.c"
    link.symlink_to(outside)
    assert windows.read_line_windows_capped(link, ((0, 1),), max_bytes=100, target_root=root) is None
