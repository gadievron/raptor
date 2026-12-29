"""Warm-up log framing must respect deadlines and bounded line storage."""

import json
import os
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from core.sandbox import probes, seatbelt_audit as audit
from core.testing.streams import pipe_streams


from core.testing.module_bindings import patch_module_attribute

@pytest.fixture
def gate(tmp_path, monkeypatch):
    streamer = audit.LogStreamer(tmp_path)
    with pipe_streams() as (stream, writer):
        streamer._proc = SimpleNamespace(stdout=stream)
        warmup = Mock(pid=4242)
        warmup.wait.return_value = 0
        monkeypatch.setattr(probes, "_find_sandbox_binary", lambda name: sys.executable)
        patch_module_attribute(monkeypatch, audit, "subprocess", "Popen", Mock(return_value=warmup))
        yield streamer, stream, writer.fileno(), warmup


def message():
    return json.dumps({
        "senderImagePath": audit.SANDBOX_KEXT_SENDER,
        "eventMessage": "Sandbox: Python(4242) deny file-read-data /tmp/example",
    }).encode()


def test_partial_line_cannot_park_warmup_past_deadline(gate, monkeypatch):
    streamer, stream, writer, warmup = gate
    os.write(writer, b'{"eventMessage":')
    monkeypatch.setattr(audit, "_WARM_UP_TIMEOUT_S", 0.05)
    done = threading.Event()
    outcomes, errors = [], []

    def run():
        try:
            outcomes.append(streamer._warm_up_until_attached())
        except BaseException as exc:
            errors.append(exc)
        finally:
            done.set()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    finished_on_time = done.wait(1)
    if not finished_on_time:
        # Release a regressed blocking readline before failing the test.
        os.write(writer, b"null}\n")
    thread.join(5)
    assert not thread.is_alive()
    assert finished_on_time
    assert not errors
    assert outcomes == [False]
    assert os.get_blocking(stream.fileno()) is True
    warmup.wait.assert_called_once()


def test_split_utf8_and_json_line_is_reassembled(gate, monkeypatch):
    streamer, stream, writer, _ = gate
    raw = json.dumps({
        "senderImagePath": audit.SANDBOX_KEXT_SENDER,
        "eventMessage": "Sandbox: Pythön(4242) deny file-read-data /tmp/example",
    }, ensure_ascii=False).encode()
    monkeypatch.setattr(audit, "_WARM_UP_READ_CHUNK", 1)
    os.write(writer, raw + b"\n")
    assert streamer._warm_up_until_attached() is True
    assert os.get_blocking(stream.fileno()) is True


def test_oversized_line_resynchronizes_at_next_newline(gate, monkeypatch):
    streamer, stream, writer, _ = gate
    monkeypatch.setattr(audit, "_MAX_WARM_UP_LINE_BYTES", 256)
    monkeypatch.setattr(audit, "_WARM_UP_READ_CHUNK", 31)
    os.write(writer, b"x" * 1000 + b"\n" + message() + b"\n")
    assert streamer._warm_up_until_attached() is True
    assert os.get_blocking(stream.fileno()) is True


@pytest.mark.parametrize("blocking", [False, True])
def test_early_generator_close_restores_original_mode(gate, blocking):
    _, stream, writer, _ = gate
    os.set_blocking(stream.fileno(), blocking)
    os.write(writer, message() + b"\n")
    lines = audit._warm_up_log_lines(stream, time.monotonic() + 1)
    try:
        assert next(lines) == message().decode()
    finally:
        lines.close()
    assert os.get_blocking(stream.fileno()) is blocking


def test_final_unterminated_line_is_preserved(tmp_path):
    with pipe_streams() as (stream, writer):
        os.write(writer.fileno(), message())
        writer.close()
        assert list(audit._warm_up_log_lines(stream, time.monotonic() + 1)) == [
            message().decode(),
        ]
        assert os.get_blocking(stream.fileno()) is True


class _Workloads:
    """Warm-up workloads with their own pids; ``on_start`` sees each start."""

    def __init__(self, monkeypatch, on_start=lambda count, pid: None, running=False):
        self.started = []

        def start(*_args, **_kwargs):
            pid = 4240 + len(self.started)
            process = Mock(pid=pid)
            process.poll.return_value = None if running else 0
            process.wait.return_value = 0
            self.started.append(process)
            on_start(len(self.started), pid)
            return process

        monkeypatch.setattr(audit, "_WARM_UP_RETRY_S", 0.1)
        patch_module_attribute(monkeypatch, audit, "subprocess", "Popen", start)


def record(pid):
    return message().replace(b"4242", str(pid).encode()) + b"\n"


@pytest.mark.parametrize("attached_from", [1, 3])
def test_log_stream_that_attaches_late_is_still_confirmed(gate, monkeypatch, attached_from):
    """Only a workload started after the attachment is reported."""
    streamer, _stream, writer, _warmup = gate
    workloads = _Workloads(monkeypatch, lambda count, pid: (
        os.write(writer, record(pid)) if count >= attached_from else None))
    assert streamer._warm_up_until_attached() is True
    assert len(workloads.started) == attached_from
    assert all(p.poll.called or p.wait.called for p in workloads.started)


def test_log_stream_that_never_attaches_is_not_confirmed(gate, monkeypatch):
    streamer, _stream, _writer, _warmup = gate
    workloads = _Workloads(monkeypatch)
    monkeypatch.setattr(audit, "_WARM_UP_TIMEOUT_S", 0.35)
    assert streamer._warm_up_until_attached() is False
    assert len(workloads.started) >= 2


def test_record_split_across_a_retry_is_reassembled(gate, monkeypatch):
    """The first workload's only record arrives half before the retry, half after."""
    streamer, _stream, writer, _warmup = gate
    whole = record(4240)
    parts = {1: whole[:40], 2: whole[40:]}
    workloads = _Workloads(
        monkeypatch, lambda count, _pid: os.write(writer, parts.get(count, b"")))
    assert streamer._warm_up_until_attached() is True
    assert len(workloads.started) == 2


def test_rest_of_an_oversized_line_stays_discarded_across_a_retry(gate, monkeypatch):
    """The tail of a discarded line is no record, although it reads like one."""
    streamer, _stream, writer, _warmup = gate
    monkeypatch.setattr(audit, "_MAX_WARM_UP_LINE_BYTES", 256)
    parts = {1: b"x" * 1000, 2: record(4240)}
    _Workloads(monkeypatch, lambda count, _pid: os.write(writer, parts.get(count, b"")))
    monkeypatch.setattr(audit, "_WARM_UP_TIMEOUT_S", 0.35)
    assert streamer._warm_up_until_attached() is False


def test_end_of_the_stream_ends_the_gate_without_another_start(tmp_path, monkeypatch):
    streamer = audit.LogStreamer(tmp_path)
    with pipe_streams() as (stream, writer):
        streamer._proc = SimpleNamespace(stdout=stream)
        monkeypatch.setattr(probes, "_find_sandbox_binary", lambda name: sys.executable)
        closing = threading.Timer(0.1, writer.close)
        workloads = _Workloads(monkeypatch, lambda *_: closing.start())
        monkeypatch.setattr(audit, "_WARM_UP_RETRY_S", 1.5)
        started = time.monotonic()
        assert streamer._warm_up_until_attached() is False
        closing.join()
    assert len(workloads.started) == 1
    assert time.monotonic() - started < 1.5


def test_cleanup_time_is_shared_by_all_running_workloads(gate, monkeypatch, caplog):
    streamer, _stream, _writer, _warmup = gate
    monkeypatch.setattr(audit, "_WARM_UP_TIMEOUT_S", 0.55)
    monkeypatch.setattr(audit, "_WARM_UP_REAP_STEP_S", 0.2)

    def stuck(timeout):
        time.sleep(timeout)
        raise audit.subprocess.TimeoutExpired("warm-up", timeout)

    workloads = _Workloads(monkeypatch, running=True)
    original = audit.subprocess.Popen

    def start(*args, **kwargs):
        process = original(*args, **kwargs)
        process.wait.side_effect = stuck
        return process

    patch_module_attribute(monkeypatch, audit, "subprocess", "Popen", start)
    started = time.monotonic()
    assert streamer._warm_up_until_attached() is False
    assert time.monotonic() - started < 0.55 + 3 * 0.2 + 1
    assert len(workloads.started) >= 3
    for process in workloads.started:
        process.terminate.assert_called_once()
        process.kill.assert_called_once()
    assert "could not reap warm-up process" in caplog.text


def test_refused_profile_ends_the_gate_and_is_named(gate, monkeypatch, caplog):
    streamer, _stream, _writer, _warmup = gate
    workloads = _Workloads(monkeypatch)
    refused = audit.subprocess.Popen

    def start(*args, **kwargs):
        process = refused(*args, **kwargs)
        process.poll.return_value = 65
        return process

    patch_module_attribute(monkeypatch, audit, "subprocess", "Popen", start)
    assert streamer._warm_up_until_attached() is False
    assert len(workloads.started) == 1
    assert "refused the warm-up profile" in caplog.text


def test_refusal_after_a_running_poll_stops_retries(gate, monkeypatch, caplog):
    streamer, _stream, _writer, _warmup = gate
    workloads = _Workloads(monkeypatch, running=True)

    def retry_ticks(*_args):
        # The first workload exits just after a poll reports it running.
        workloads.started[0].poll.side_effect = [None, 65]
        yield None
        yield None

    monkeypatch.setattr(audit, "_warm_up_log_lines", retry_ticks)
    assert streamer._warm_up_until_attached() is False
    assert "refused the warm-up profile" in caplog.text
    assert len(workloads.started) == 2
    for process in workloads.started:
        process.wait.assert_called_once()


@pytest.mark.darwin_native
@pytest.mark.skipif(sys.platform != "darwin", reason="needs sandbox-exec")
def test_sandbox_exec_accepts_the_warm_up_profile():
    """It denies the target's exec; a profile error has its own exit code."""
    result = subprocess.run(
        ["/usr/bin/sandbox-exec", "-p", audit._WARM_UP_SBPL, "/usr/bin/true"],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
    assert result.returncode not in (0, audit._PROFILE_REFUSED), result.stderr
    assert "Operation not permitted" in result.stderr
