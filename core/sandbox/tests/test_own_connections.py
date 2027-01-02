"""The run folder says where RAPTOR itself connected to."""

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from core.json import load_json, save_json
from core.llm import telemetry
from core.sandbox import egress_summary, own_connections, proxy, summary

_ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture(autouse=True)
def _nothing_noted(monkeypatch):
    monkeypatch.setattr(own_connections, "_events", {})
    monkeypatch.setattr(own_connections, "_dropped", {})
    monkeypatch.setattr(own_connections, "_registered", True)  # No write at the end of the test run.
    monkeypatch.delenv(own_connections.RUN_FOLDER_VARIABLE, raising=False)
    yield
    summary.set_active_run_dir(None)


def _event(host="api.example", result="allowed", **more):
    return {"host": host, "port": 443, "result": result, "bytes_c2u": 0, "bytes_u2c": 0, **more}


def _row(host="api.example", **more):
    return {"host": host, "port": 443, "connected": 0, "refused": 0, "failed": 0, "maybe_sandboxed": 0,
            "bytes_in": 0, "bytes_out": 0, **more}


def _summary(run):
    egress_summary.finalize_egress_summary(run)
    return load_json(run / egress_summary.EGRESS_SUMMARY_FILE)


def test_a_run_without_connections_says_so(tmp_path):
    found = _summary(tmp_path)
    assert (found["total_connections"], found["hosts"]) == (0, [])
    assert (found["raptor"]["connected"], found["raptor"]["hosts"]) == (0, [])
    assert "input_incomplete" not in found
    assert not (tmp_path / own_connections.FOLDER).exists()


def test_unusable_events_of_sandboxed_programs_are_no_zero(tmp_path):
    (tmp_path / proxy.PROXY_EVENTS_FILENAME).write_text("no json\n")
    assert _summary(tmp_path)["input_incomplete"] is True


def test_results_are_counted_by_host(tmp_path):
    summary.set_active_run_dir(tmp_path)
    still_open = _event()
    own_connections.note(still_open, shared=False)
    for result in ("timed_out", "denied_host", "upstream_failed", "would_deny_host"):
        own_connections.note(_event(result=result), shared=False)
    own_connections.note(_event("other.example"), shared=True)
    own_connections.note(_event("other.example", "would_deny_host", audit_enforce=True), shared=False)
    still_open.update(bytes_c2u=5, bytes_u2c=7)  # The proxy adds the sizes at the end of a connection.
    found = _summary(tmp_path)["raptor"]
    assert found["hosts"] == [
        _row(connected=2, refused=1, failed=1, bytes_in=7, bytes_out=5),
        _row("other.example", connected=1, refused=1, maybe_sandboxed=1)]
    assert (found["processes"], found["connected"], found["unreadable_records"]) == (1, 3, 0)


def test_writing_again_counts_nothing_twice(tmp_path):
    summary.set_active_run_dir(tmp_path)
    own_connections.note(_event(), shared=False)
    _summary(tmp_path)
    own_connections.note(_event(), shared=False)
    assert _summary(tmp_path)["raptor"]["connected"] == 2


def test_the_run_folder_comes_from_what_the_process_knows(tmp_path, monkeypatch):
    runs = [tmp_path / name for name in ("named", "no-run", "telemetry", "active")]
    for run in runs:
        run.mkdir()
    named, no_run, by_telemetry, active = runs
    save_json(named / ".raptor-run.json", {})
    assert own_connections._run_folder() == ""
    monkeypatch.setenv(own_connections.RUN_FOLDER_VARIABLE, str(no_run))
    assert own_connections._run_folder() == ""
    monkeypatch.setenv(own_connections.RUN_FOLDER_VARIABLE, str(named))
    assert own_connections._run_folder() == str(named)
    monkeypatch.setattr(telemetry, "_sink", telemetry.TelemetrySink(by_telemetry / "llm-telemetry.jsonl"))
    assert own_connections._run_folder() == str(by_telemetry)
    summary.set_active_run_dir(active)
    assert own_connections._run_folder() == str(active)


def test_long_records_are_cut_and_say_so(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(own_connections, "_MAX_EVENTS", 4)
    monkeypatch.setattr(own_connections, "_MAX_HOSTS", 3)
    summary.set_active_run_dir(tmp_path)
    for number in range(6):
        own_connections.note(_event(f"h{number}.example"), shared=False)
    found = _summary(tmp_path)["raptor"]
    assert (len(found["hosts"]), found["not_listed"]) == (3, 3)
    assert "not complete" in caplog.text


@pytest.mark.parametrize("content", [
    "{", "[]", '{"hosts": 1}', '{"hosts": [{"host": "a"}]}',
    json.dumps({"hosts": [_row(connected=-1)]}), json.dumps({"hosts": [_row(connected=True)]})])
def test_unreadable_files_are_counted(tmp_path, content):
    (tmp_path / own_connections.FOLDER).mkdir()
    (tmp_path / own_connections.FOLDER / "1-a.json").write_text(content)
    found = own_connections.collect(tmp_path)
    assert (found["unreadable_records"], found["hosts"]) == (1, [])


def test_links_are_not_followed(tmp_path):
    outside, run = tmp_path / "outside", tmp_path / "run"
    outside.mkdir()
    (run / own_connections.FOLDER).mkdir(parents=True)
    save_json(outside / "1-a.json", {"hosts": [_row(connected=1)]})
    (run / own_connections.FOLDER / "1-a.json").symlink_to(outside / "1-a.json")
    assert own_connections.collect(run)["unreadable_records"] == 1
    linked = tmp_path / "linked"
    linked.mkdir()
    (linked / own_connections.FOLDER).symlink_to(outside)
    assert own_connections.collect(linked)["hosts"] == []
    summary.set_active_run_dir(linked)
    own_connections.note(_event(), shared=False)
    own_connections.write(linked)
    assert [file.name for file in outside.iterdir()] == ["1-a.json"]


_CLIENT = """
import socket, sys
from core.sandbox import proxy
served = proxy.get_proxy(["refused.invalid"])
with socket.create_connection(("127.0.0.1", served.port), timeout=10) as client:
    client.sendall(b"CONNECT " + sys.argv[1].encode() + b":443 HTTP/1.1\\r\\n\\r\\n")
    assert client.recv(100).startswith(b"HTTP/1.1 403")
"""


def test_a_process_of_the_run_writes_its_connections_at_exit(tmp_path):
    save_json(tmp_path / ".raptor-run.json", {})
    for host in ("one.invalid", "two.invalid"):
        subprocess.run([sys.executable, "-c", _CLIENT, host], check=True, cwd=_ROOT, timeout=60,
                       env={**os.environ, "PYTHONPATH": str(_ROOT),
                            own_connections.RUN_FOLDER_VARIABLE: str(tmp_path)})
    found = _summary(tmp_path)["raptor"]
    assert found["processes"] == 2
    assert found["hosts"] == [_row("one.invalid", refused=1), _row("two.invalid", refused=1)]
