"""Selection is data-only; race refusals use actual nonblocking descriptor opens."""
import os
import pytest
from core.audit.pipeline import validate_native_binary_selection

@pytest.mark.parametrize('replacement', ['fifo', 'symlink'])
def test_native_magic_selection_refuses_replaced_final_file(tmp_path, monkeypatch, replacement):
    if replacement == 'fifo' and not hasattr(os, 'mkfifo'):
        pytest.skip('host does not expose POSIX FIFOs')
    import core.source as source
    target, backend = tmp_path / 'owned.bin', tmp_path / 'backend'
    target.write_bytes(b'\x7fELFowned')
    backend.write_bytes(b'not executed')
    foreign = tmp_path / 'foreign.bin'
    foreign.write_bytes(b'\x7fELFforeign')
    real_open = source.open_regular
    attempted = []
    def race_open(path, mode):
        assert path == target.resolve() and mode == 'rb'
        target.unlink()
        if replacement == 'fifo':
            os.mkfifo(target)
        else:
            target.symlink_to(foreign)
        # Actual maintained O_NOFOLLOW/O_NONBLOCK/fstat implementation, not a
        # mocked admission/refusal. Replacement occurs after by-name is_file.
        stream = real_open(path, mode)
        attempted.append(stream)
        return stream
    monkeypatch.setattr(source, 'open_regular', race_open)
    with pytest.raises(ValueError, match='requires raw binary'):
        validate_native_binary_selection(target, str(backend), initial_only=True, review_passes=1, models=None)
    assert attempted == [None]


def test_native_magic_selection_reads_prefix_of_large_regular_binary(tmp_path):
    target, backend = tmp_path / 'large.bin', tmp_path / 'backend'
    with target.open('wb') as stream:
        stream.write(b'\x7fELF')
        stream.truncate(64 * 1024 * 1024)
    backend.write_bytes(b'not executed')
    assert validate_native_binary_selection(target, str(backend), initial_only=True, review_passes=1,
        models=None) == str(backend.resolve())
    assert target.stat().st_size == 64 * 1024 * 1024
