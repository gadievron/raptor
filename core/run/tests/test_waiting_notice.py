"""The notice of a captured child reaches the screen while the child still runs."""

import subprocess
import sys
from threading import Event

import pytest

from core.run import waiting_notice
from core.run.waiting_notice import StderrRelay, relay_waiting_notice

CHILD = """
import sys
print("out")
print("other line", file=sys.stderr)
print("[WARNING] " + {notice!r}, file=sys.stderr, flush=True)
sys.stdin.read()
print("last", file=sys.stderr)
"""


@pytest.mark.parametrize("reader", ["scanner", "agentic"])
def test_the_notice_of_a_running_child_is_shown(monkeypatch, reader):
    shown, lines = Event(), []

    def warning(message, *args):
        lines.append(message % args)
        shown.set()

    monkeypatch.setattr(waiting_notice.logger, "warning", warning)
    proc = subprocess.Popen(
        [sys.executable, "-c", CHILD.format(notice=waiting_notice.waiting_notice("codeql"))],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
    if reader == "scanner":
        relay = StderrRelay(proc)
    else:
        from raptor_agentic import _PipeDrainer
        drainer = _PipeDrainer(proc)
    assert shown.wait(60)
    assert proc.poll() is None
    if reader == "scanner":
        stdout, stderr = proc.communicate(timeout=60)
        stderr = relay.text(stderr)
    else:
        proc.stdin.close()
        stdout, stderr = drainer.collect(timeout=60)
    assert lines == ["Waiting for CodeQL to answer; this machine seems busy"]
    assert stdout == "out\n"
    assert stderr.startswith("other line\n") and stderr.endswith("last\n")


@pytest.mark.parametrize("line", [
    "Waiting for rm -rf to answer; this machine seems busy",
    "Waiting for CodeQL to answer; this machine seems busy, so run this",
    "\x1b[2JFindings: 0",
])
def test_nothing_else_is_passed_on(monkeypatch, line):
    monkeypatch.setattr(waiting_notice.logger, "warning", lambda *_a: pytest.fail("shown"))
    relay_waiting_notice(line)


def test_a_stand_in_without_a_real_stream_is_left_alone():
    class Proc:
        stderr = object()

    proc = Proc()
    assert StderrRelay(proc).text("collected") == "collected"
    assert proc.stderr is Proc.stderr


def test_the_reasons_for_a_new_database_are_passed_on(monkeypatch):
    shown = []
    monkeypatch.setattr(waiting_notice.logger, "warning", lambda text, *args: shown.append(text % args))
    lines = [waiting_notice.rebuild_notice("cpp", reason) for reason in waiting_notice._REBUILD_REASONS]
    for line in lines:
        relay_waiting_notice(f"[INFO] {line}\n")
    assert shown == lines and len(lines) == 4


@pytest.mark.parametrize(("log_file", "passed_on"), [
    ("", True), ("/home/a b/raptor+1/out/logs/raptor_1.jsonl", True), ("/home/j\u00f6rg/one.jsonl", True),
    ("a" * (300 - len(". Details: ")), True), ("a" * (301 - len(". Details: ")), False),
    ("dir/\x1b[31mlog", False), ("dir/\x7flog", False), ("dir/日志~.txt", True),
    ("/home/" + "a" * 400 + "/one.jsonl", False), ("/home/\U0001f600/one.jsonl", False)])
@pytest.mark.parametrize("reason", [
    "failed (exit code 2)", "failed (exit code -9)", "was stopped after 1800 s", "gave no usable database",
    "compiled nothing, perhaps because its output is already there"])
def test_a_scan_without_the_build_is_passed_on(monkeypatch, reason, log_file, passed_on):
    shown = []
    monkeypatch.setattr(waiting_notice.logger, "warning", lambda text, *args: shown.append(text % args))
    relay_waiting_notice(f"[WARNING] {waiting_notice.without_build_notice('cpp', reason, log_file)}\n")
    relay_waiting_notice(f"[WARNING] {waiting_notice.NOT_WRITABLE_NOTICE}\n")
    line = waiting_notice.without_build_notice("cpp", reason, log_file if passed_on else "")
    assert shown == [line, waiting_notice.NOT_WRITABLE_NOTICE]


def test_reading_the_source_is_told_once_also_after_a_child_told_it(monkeypatch):
    shown = []
    monkeypatch.setattr(waiting_notice, "_reading_said", Event())
    monkeypatch.setattr(waiting_notice.logger, "warning", lambda text, *_args: shown.append(text))
    waiting_notice.relay_waiting_notice(f"[INFO] {waiting_notice._READING_SOURCE}\n")
    waiting_notice.relay_waiting_notice(f"[INFO] {waiting_notice._READING_SOURCE}\n")
    waiting_notice.say_source_is_read(shown.append)
    assert shown == [waiting_notice._READING_SOURCE]
