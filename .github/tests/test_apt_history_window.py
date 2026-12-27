"""Owned-file controls for the nightly APT history capture boundary."""

from __future__ import annotations

import sys
from unittest.mock import patch as _import_path
import json
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts/apt_history_window.py"
_PRIOR = b"Start-Date: prior\nInstall: sdk-font (1)\nEnd-Date: prior\n\n"
_NEW = (
    b"Start-Date: native\n"
    b"Install: radare2 (1), llvm-21 (1), fonts-needed-by-tool (1)\n"
    b"End-Date: native\n\n"
)


@pytest.fixture
def window():
    with _import_path.object(sys, "path", [str(_SCRIPT.parent), *sys.path]):
        import apt_history_window as module
    expected = _SCRIPT.resolve()
    if module.__file__ is None or Path(module.__file__).resolve() != expected:
        raise ImportError("APT window helper belongs to a different checkout")
    if (module.__spec__ is None or module.__spec__.origin is None
            or Path(module.__spec__.origin).resolve() != expected):
        raise ImportError("APT window helper has a foreign import origin")
    return module


@pytest.fixture
def captured(window, tmp_path):
    history = tmp_path / "history.log"
    metadata = tmp_path / "snapshot.json"
    output = tmp_path / "window.log"
    history.write_bytes(_PRIOR)
    window.snapshot(history, metadata)
    history.write_bytes(_PRIOR + _NEW)
    return history, metadata, output


def test_complete_window_keeps_exact_new_transactions(window, captured):
    history, metadata, output = captured
    window.extract(history, metadata, output)
    assert output.read_bytes() == _NEW
    assert b"sdk-font" not in output.read_bytes()
    assert b"fonts-needed-by-tool" in output.read_bytes()
    assert history.read_bytes() == _PRIOR + _NEW


def test_empty_prior_history_can_capture_first_transaction(window, tmp_path):
    history = tmp_path / "history.log"
    metadata = tmp_path / "snapshot.json"
    output = tmp_path / "window.log"
    history.write_bytes(b"")
    assert window.main(["snapshot", str(history), str(metadata)]) == 0
    history.write_bytes(_NEW)
    assert window.main(["extract", str(history), str(metadata), str(output)]) == 0
    assert output.read_bytes() == _NEW


@pytest.mark.parametrize("change", ["prefix", "truncate", "rotate"])
def test_changed_history_identity_or_prefix_is_refused(window, captured, change):
    history, metadata, output = captured
    if change == "prefix":
        history.write_bytes((_PRIOR + _NEW).replace(b"sdk-font", b"bad-font"))
    elif change == "truncate":
        history.write_bytes(_PRIOR[:10])
    else:
        old = history.with_suffix(".retired")
        history.rename(old)
        history.write_bytes(old.read_bytes())
    with pytest.raises(ValueError, match="identity or prior prefix changed"):
        window.extract(history, metadata, output)
    assert not output.exists()


@pytest.mark.parametrize("suffix", [
    b"", b"Start-Date: native\nInstall: llvm-21 (1)\n",
    b"End-Date: native\n", b"outside transaction\n",
    b"Start-Date: first\nStart-Date: second\nEnd-Date: second\n",
    _NEW.rstrip(b"\n"),
], ids=["empty", "unfinished", "end-without-start", "outside", "nested", "no-final-newline"])
def test_incomplete_or_malformed_new_window_is_refused(window, captured, suffix):
    history, metadata, output = captured
    history.write_bytes(_PRIOR + suffix)
    with pytest.raises(ValueError):
        window.extract(history, metadata, output)
    assert not output.exists()


@pytest.mark.parametrize("data", [
    _PRIOR.rstrip(b"\n"), b"Start-Date: prior\nInstall: sdk-font (1)\n",
    b"orphan\n",
], ids=["line-boundary", "transaction-boundary", "outside"])
def test_invalid_snapshot_does_not_create_metadata(window, tmp_path, data):
    history = tmp_path / "history.log"
    metadata = tmp_path / "snapshot.json"
    history.write_bytes(data)
    with pytest.raises(ValueError):
        window.snapshot(history, metadata)
    assert not metadata.exists()


@pytest.mark.parametrize("key,value", [
    ("version", 2), ("version", True), ("device", -1), ("inode", "1"),
    ("size", True), ("size", -1), ("prefix_sha256", "not-a-digest"),
    ("prefix_sha256", 1),
])
def test_invalid_snapshot_fields_are_refused(window, captured, key, value):
    history, metadata, output = captured
    state = json.loads(metadata.read_text())
    state[key] = value
    metadata.write_text(json.dumps(state))
    with pytest.raises(ValueError, match="invalid history snapshot"):
        window.extract(history, metadata, output)
    assert not output.exists()


@pytest.mark.parametrize("body", ["[]", "{}", '{"version":1,"version":1}', "{"])
def test_malformed_or_duplicate_metadata_is_refused(window, captured, body):
    history, metadata, output = captured
    metadata.write_text(body)
    with pytest.raises(ValueError):
        window.extract(history, metadata, output)
    assert not output.exists()


def test_snapshot_offset_inside_line_is_refused(window, captured):
    import hashlib

    history, metadata, output = captured
    state = json.loads(metadata.read_text())
    state["size"] = len(_PRIOR.rstrip(b"\n"))
    state["prefix_sha256"] = hashlib.sha256(history.read_bytes()[:state["size"]]).hexdigest()
    metadata.write_text(json.dumps(state))
    with pytest.raises(ValueError, match="inside a history line"):
        window.extract(history, metadata, output)
    assert not output.exists()


@pytest.mark.parametrize("operation", ["snapshot-history", "extract-history", "extract-metadata"])
def test_input_overwrite_is_refused(window, captured, operation):
    history, metadata, output = captured
    before = history.read_bytes(), metadata.read_bytes()
    with pytest.raises(ValueError, match="must not overwrite"):
        if operation == "snapshot-history":
            window.snapshot(history, history)
        else:
            window.extract(history, metadata, history if operation == "extract-history" else metadata)
    assert (history.read_bytes(), metadata.read_bytes()) == before
    assert not output.exists()


def test_read_time_mutation_is_refused_and_descriptor_closed(window, captured, monkeypatch):
    history, metadata, output = captured
    original_fstat = window.os.fstat
    descriptors = []

    def mutate_on_second_stat(fd):
        descriptors.append(fd)
        if len(descriptors) == 2:
            with history.open("ab") as stream:
                stream.write(_NEW)
        return original_fstat(fd)

    monkeypatch.setattr(window.os, "fstat", mutate_on_second_stat)
    with pytest.raises(ValueError, match="changed while reading"):
        window.extract(history, metadata, output)
    assert len(descriptors) == 2
    with pytest.raises(OSError):
        original_fstat(descriptors[0])
    assert not output.exists()


@pytest.mark.parametrize("failure", [OSError("owned read fault"), KeyboardInterrupt()])
def test_history_descriptor_closes_on_read_observation_failure(window, captured, monkeypatch, failure):
    history, metadata, output = captured
    original_fstat = window.os.fstat
    descriptors = []

    def fail_on_second_stat(fd):
        descriptors.append(fd)
        if len(descriptors) == 2:
            raise failure
        return original_fstat(fd)

    monkeypatch.setattr(window.os, "fstat", fail_on_second_stat)
    with pytest.raises(type(failure)) as error:
        window.extract(history, metadata, output)
    assert error.value is failure
    with pytest.raises(OSError):
        original_fstat(descriptors[0])
    assert not output.exists()


@pytest.mark.parametrize("command", ["snapshot", "extract"])
def test_partial_output_write_failure_returns_nonzero(window, captured, monkeypatch, capsys, command):
    history, metadata, output = captured
    destination = metadata if command == "snapshot" else output
    method = "write_text" if command == "snapshot" else "write_bytes"
    original = getattr(Path, method)

    def partial_then_fail(path, data, *args, **kwargs):
        if path == destination:
            original(path, data[:3], *args, **kwargs)
            raise OSError("owned output write fault")
        return original(path, data, *args, **kwargs)

    monkeypatch.setattr(Path, method, partial_then_fail)
    argv = [command, str(history), str(metadata)]
    if command == "extract":
        argv.append(str(output))
    assert window.main(argv) == 1
    assert "owned output write fault" in capsys.readouterr().err
    assert len(destination.read_bytes()) == 3
    assert history.read_bytes() == _PRIOR + _NEW


def test_missing_history_returns_nonzero_without_metadata(window, tmp_path, capsys):
    metadata = tmp_path / "snapshot.json"
    assert window.main(["snapshot", str(tmp_path / "absent"), str(metadata)]) == 1
    assert "[apt-history-window]" in capsys.readouterr().err
    assert not metadata.exists()


def test_successful_read_closes_owned_descriptor(window, captured, monkeypatch):
    history, metadata, output = captured
    original_fstat = window.os.fstat
    descriptors = []

    def record_stat(fd):
        descriptors.append(fd)
        return original_fstat(fd)

    monkeypatch.setattr(window.os, "fstat", record_stat)
    window.extract(history, metadata, output)
    assert output.read_bytes() == _NEW
    assert len(descriptors) == 2
    with pytest.raises(OSError):
        original_fstat(descriptors[0])


def _history_input_facts(history, metadata):
    return [(path.read_bytes(), path.stat().st_dev, path.stat().st_ino)
            for path in (history, metadata)]


@pytest.mark.parametrize('operation', ['snapshot-history', 'extract-history', 'extract-metadata'])
def test_history_hardlink_output_cannot_overwrite_input(window, captured, operation):
    history, metadata, output = captured
    source = metadata if operation == 'extract-metadata' else history
    output.hardlink_to(source)
    before = _history_input_facts(history, metadata)
    error = None
    try:
        if operation == 'snapshot-history':
            window.snapshot(history, output)
        else:
            window.extract(history, metadata, output)
    except ValueError as caught:
        error = caught
    assert _history_input_facts(history, metadata) == before
    assert output.stat().st_ino == source.stat().st_ino
    assert error is not None and 'must not overwrite' in str(error)


@pytest.mark.parametrize('operation', ['snapshot-history', 'extract-history', 'extract-metadata'])
def test_history_symlink_output_refusal_keeps_input_identity(window, captured, operation):
    history, metadata, output = captured
    source = metadata if operation == 'extract-metadata' else history
    output.symlink_to(source)
    before = _history_input_facts(history, metadata)
    with pytest.raises(ValueError, match='must not overwrite'):
        if operation == 'snapshot-history':
            window.snapshot(history, output)
        else:
            window.extract(history, metadata, output)
    assert _history_input_facts(history, metadata) == before


@pytest.mark.parametrize('operation', ['snapshot', 'extract'])
def test_history_equal_bytes_on_distinct_inode_are_not_aliases(window, captured, operation):
    history, metadata, output = captured
    source = history if operation == 'snapshot' else metadata
    output.write_bytes(source.read_bytes())
    assert output.stat().st_ino != source.stat().st_ino
    before = _history_input_facts(history, metadata)
    if operation == 'snapshot':
        window.snapshot(history, output)
        assert json.loads(output.read_text())['size'] == len(history.read_bytes())
    else:
        window.extract(history, metadata, output)
        assert output.read_bytes() == _NEW
    assert _history_input_facts(history, metadata) == before


@pytest.mark.parametrize('operation', ['snapshot', 'extract'])
def test_history_alias_metadata_error_refuses_before_write(window, captured, monkeypatch, operation):
    history, metadata, output = captured
    before = _history_input_facts(history, metadata)
    samefile = Path.samefile
    error = PermissionError('owned output identity unavailable')
    def unavailable(self, other):
        if self == output:
            raise error
        return samefile(self, other)
    monkeypatch.setattr(Path, 'samefile', unavailable)
    with pytest.raises(PermissionError) as seen:
        if operation == 'snapshot':
            window.snapshot(history, output)
        else:
            window.extract(history, metadata, output)
    assert seen.value is error
    assert not output.exists()
    assert _history_input_facts(history, metadata) == before


@pytest.mark.parametrize('operation', ['snapshot', 'extract'])
@pytest.mark.parametrize('stop', [KeyboardInterrupt, SystemExit])
def test_history_alias_protected_stop_preserves_identity(window, captured, monkeypatch, operation, stop):
    history, metadata, output = captured
    before = _history_input_facts(history, metadata)
    samefile = Path.samefile
    error = stop('owned output identity interruption')
    def interrupted(self, other):
        if self == output:
            raise error
        return samefile(self, other)
    monkeypatch.setattr(Path, 'samefile', interrupted)
    with pytest.raises(stop) as seen:
        if operation == 'snapshot':
            window.snapshot(history, output)
        else:
            window.extract(history, metadata, output)
    assert seen.value is error
    assert not output.exists()
    assert _history_input_facts(history, metadata) == before


def test_history_cli_hardlink_refusal_preserves_original(window, captured, capsys):
    history, metadata, output = captured
    output.hardlink_to(history)
    before = _history_input_facts(history, metadata)
    result = window.main(['snapshot', str(history), str(output)])
    assert _history_input_facts(history, metadata) == before
    assert result == 1
    assert 'must not overwrite history' in capsys.readouterr().err



@pytest.mark.parametrize('operation', ['snapshot', 'extract'])
@pytest.mark.parametrize('payload,accepted', [
    (b'Start-Date: owned\rEnd-Date: owned\n', False),
    (b'Start-Date: owned\nCommandline: tool\rEnd-Date: owned\n', False),
    (b'Start-Date: owned\r\nCommandline: tool\rEnd-Date: owned\n', False),
    (b'Start-Date: owned\nEnd-Date: owned', False),
    (b'outside transaction\n', False),
    (b'Start-Date: owned\nEnd-Date: owned\n', True),
    (b'Start-Date: owned\r\nEnd-Date: owned\r\n', True),
    (b'Start-Date: owned\nComment: text\rStart-Date: data\nEnd-Date: owned\n', True),
    (b'Start-Date: owned\rvalue\nEnd-Date: owned\n', True),
    (b'Start-Date: owned\nComment: text\vStart-Date: data\nEnd-Date: owned\n', True),
    (b'Start-Date: owned\nComment: text\fStart-Date: data\nEnd-Date: owned\n', True),
    (b'Start-Date: owned\nComment: text\x85Start-Date: data\nEnd-Date: owned\n', True),
])
def test_history_record_boundaries_use_lf_without_rewriting_fields(
    window, tmp_path, operation, payload, accepted,
):
    history = tmp_path / 'history.log'
    metadata = tmp_path / 'snapshot.json'
    output = tmp_path / 'result'
    if operation == 'extract':
        history.write_bytes(_PRIOR)
        window.snapshot(history, metadata)
        history.write_bytes(_PRIOR + payload)
        metadata_before = metadata.read_bytes()
    else:
        history.write_bytes(payload)
    history_before = history.read_bytes()

    def capture():
        if operation == 'snapshot':
            window.snapshot(history, output)
        else:
            window.extract(history, metadata, output)

    try:
        if accepted:
            capture()
            if operation == 'extract':
                assert output.read_bytes() == payload
            else:
                assert json.loads(output.read_text())['size'] == len(payload)
        else:
            with pytest.raises(ValueError):
                capture()
            assert not output.exists()
    finally:
        assert history.read_bytes() == history_before
        if operation == 'extract':
            assert metadata.read_bytes() == metadata_before
