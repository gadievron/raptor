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
