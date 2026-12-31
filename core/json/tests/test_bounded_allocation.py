"""Real regular JSON files use bounded speculative read allocations."""
import pytest
from core.json import bounded


class Probe:
    def __init__(self, raw, *, short=False, before=None, error=None):
        self.raw, self.short, self.before, self.error = raw, short, before, error
        self.requests = []
    def fileno(self):
        return self.raw.fileno()
    def read(self, size):
        self.requests.append(size)
        assert 0 < size <= 64 * 1024
        if self.before is not None:
            action, self.before = self.before, None
            action()
        if self.error is not None:
            raise self.error
        return self.raw.read(min(3,size) if self.short else size)


def _invoke(mode, path, cap, monkeypatch, *, short=False, before=None, error=None):
    probes = []
    def probe(raw):
        value = Probe(raw, short=short, before=before, error=error)
        probes.append(value)
        return value
    if mode == "borrowed":
        with path.open("rb") as raw:
            try:
                return bounded.load_json_stream_bounded(probe(raw), max_bytes=cap), probes
            finally:
                assert not raw.closed  # Borrowed ownership unchanged, including errors.
    original = bounded._read_json_bytes
    def observed(raw, max_bytes):
        return original(probe(raw), max_bytes)
    monkeypatch.setattr(bounded, "_read_json_bytes", observed)
    return bounded.load_json_bounded(path, max_bytes=cap), probes


@pytest.mark.parametrize("mode", ["path", "borrowed"])
def test_tiny_json_under_256mib_cap_never_requests_cap_sized_buffer(tmp_path, monkeypatch, mode):
    path = tmp_path / "tiny.json"
    path.write_bytes(b'{"owned":true}')
    value, probes = _invoke(mode,path,256 * 1024 * 1024,monkeypatch)
    assert value == {"owned": True}
    assert probes[0].requests == [64 * 1024,64 * 1024]
    assert probes[0].raw.closed


@pytest.mark.parametrize("mode", ["path", "borrowed"])
def test_short_regular_reads_continue_until_real_eof(tmp_path, monkeypatch, mode):
    path = tmp_path / "short.json"
    path.write_bytes(b'{"owned":[1,2,3]}')
    value, probes = _invoke(mode,path,256 * 1024 * 1024,monkeypatch,short=True)
    assert value == {"owned": [1,2,3]}
    assert len(probes[0].requests) > 2
    assert probes[0].raw.closed


@pytest.mark.parametrize("mode", ["path", "borrowed"])
def test_growth_after_real_regular_stat_still_refuses_cap_plus_one(tmp_path, monkeypatch, mode):
    path = tmp_path / "growth.json"
    path.write_bytes(b'{}')
    def grow():
        with path.open("ab") as stream:
            stream.write(b" " * 20)
    with pytest.raises(bounded.JsonBudgetExceededError, match="grew past"):
        _invoke(mode,path,8,monkeypatch,before=grow)


@pytest.mark.parametrize("mode", ["path", "borrowed"])
def test_original_read_error_object_and_frame_survive_chunk_reader(tmp_path, monkeypatch, mode):
    path = tmp_path / "error.json"
    path.write_bytes(b'{}')
    error = OSError("owned read failure")
    with pytest.raises(OSError) as caught:
        _invoke(mode,path,256 * 1024 * 1024,monkeypatch,error=error)
    assert caught.value is error
    codes = []
    tb = error.__traceback__
    while tb is not None:
        codes.append(tb.tb_frame.f_code)
        tb = tb.tb_next
    assert Probe.read.__code__ in codes
