"""Answers that decide what is scanned: patient, repeated, remembered per file."""

from concurrent.futures import ThreadPoolExecutor
import subprocess
from threading import Event

import pytest

from core.run import toolprobe
from core.run.toolprobe import ToolInfo, ask_patiently, probe_patiently
from core.testing.module_bindings import patch_module_attribute


@pytest.fixture
def tool(tmp_path):
    path = tmp_path / "tool"
    path.write_text("#!/bin/sh\necho 1.2.3\n")
    path.chmod(0o755)
    toolprobe._reset_probe_cache()
    yield path
    toolprobe._reset_probe_cache()


class Asked:
    def __init__(self, *codes):
        self.codes, self.limits = list(codes), []

    def __call__(self, limit):
        self.limits.append(limit)
        return ToolInfo(name="tool", path="tool", returncode=self.codes.pop(0))


def test_one_repeat_with_a_long_limit_then_remembered(tool):
    ask = Asked(None, 0)
    for _ in range(3):
        assert ask_patiently(str(tool), ("version",), ask).returncode == 0
    assert ask.limits == [toolprobe.PATIENT_TIMEOUT_S] * 2
    assert toolprobe.PATIENT_TIMEOUT_S >= 60


def test_missing_answer_is_kept_only_briefly(tool, monkeypatch):
    now = [100.0]
    patch_module_attribute(monkeypatch, toolprobe, "time", "monotonic", lambda: now[0])
    ask = Asked(None, None, 0)
    assert ask_patiently(str(tool), ("version",), ask).returncode is None
    assert ask_patiently(str(tool), ("version",), ask).returncode is None
    assert len(ask.limits) == 2
    now[0] += toolprobe.NO_ANSWER_KEPT_S
    assert ask_patiently(str(tool), ("version",), ask).returncode == 0


def test_a_replaced_file_is_asked_again(tool):
    ask = Asked(0, 0)
    ask_patiently(str(tool), ("version",), ask)
    tool.write_text("#!/bin/sh\necho 2.0.0 now\n")
    ask_patiently(str(tool), ("version",), ask)
    assert len(ask.limits) == 2


def test_parallel_callers_share_one_question(tool):
    entered, release = Event(), Event()
    calls = []

    def ask(_limit):
        calls.append(1)
        entered.set()
        assert release.wait(20)
        return ToolInfo(name="tool", path="tool", returncode=0)

    with ThreadPoolExecutor(4) as pool:
        futures = [pool.submit(ask_patiently, str(tool), ("version",), ask) for _ in range(4)]
        assert entered.wait(20)
        release.set()
        assert all(future.result(20).returncode == 0 for future in futures)
    assert len(calls) == 1


def test_a_timeout_is_asked_again(tool, monkeypatch):
    limits = []

    def run(command, **options):
        limits.append(options["timeout"])
        if len(limits) == 1:
            raise subprocess.TimeoutExpired(command, options["timeout"])
        return subprocess.CompletedProcess(command, 0, stdout="1.2.3\n", stderr="")

    patch_module_attribute(monkeypatch, toolprobe, "subprocess", "run", run)
    assert probe_patiently(str(tool)).stdout == "1.2.3\n"
    assert limits == [toolprobe.PATIENT_TIMEOUT_S] * 2


def test_a_long_wait_is_announced_once(tool, monkeypatch, caplog):
    monkeypatch.setattr(toolprobe, "WAITING_NOTICE_AFTER_S", 0.05)
    said = Event()
    announce = toolprobe._say_waiting

    def say(executable):
        announce(executable)
        said.set()

    monkeypatch.setattr(toolprobe, "_say_waiting", say)

    def slow(_limit):
        said.clear()
        assert said.wait(20)
        return ToolInfo(name="tool", path="tool", returncode=0)

    for question in ("version", "option"):
        ask_patiently(str(tool), (question,), slow)
    assert [r.getMessage() for r in caplog.records if r.levelname == "WARNING"] == [
        "Waiting for tool to answer; this machine seems busy"]


def test_a_quick_answer_is_not_announced(tool, monkeypatch, caplog):
    ask_patiently(str(tool), ("version",), Asked(0))
    assert not caplog.records


@pytest.mark.parametrize("info,words", [
    ({"error": "TimeoutExpired: Command '['tool', 'long text']' timed out"}, "no answer in time"),
    ({"error": "OSError: not started"}, "OSError: not started"),
    ({"returncode": 3}, "exit code 3"),
])
def test_the_log_says_briefly_why_there_is_no_answer(info, words):
    assert toolprobe._why_unanswered(ToolInfo(name="tool", path="tool", **info)) == words
