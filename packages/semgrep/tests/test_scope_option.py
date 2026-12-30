"""A Semgrep that does not tell its version is asked whether it knows the scope option."""

import logging
import sys

import pytest

from core.run import toolprobe
from core.run.toolprobe import ToolInfo
from packages.semgrep import runner

OLD = "semgrep scan: unknown option '--x-ignore-semgrepignore-files'.\n"

STAND_IN = """#!{python}
import sys, time
args = sys.argv[1:]
with open({log!r}, "a") as log:
    log.write(" ".join(args) + "\\n")
if args[0] == "--version":
    time.sleep({delay})
elif {old}:
    print({refusal!r}, end="", file=sys.stderr)
    sys.exit(2)
print({version!r})
"""


@pytest.fixture
def semgrep(tmp_path, monkeypatch):
    log = tmp_path / "calls"

    def make(delay=0, old=False, limit=60.0):
        path = tmp_path / "semgrep"
        path.write_text(STAND_IN.format(python=sys.executable, log=str(log), delay=delay, old=old,
                                        refusal=OLD, version="1.79.0" if old else "1.190.0"))
        path.chmod(0o755)
        monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
        monkeypatch.setattr(runner, "PATIENT_TIMEOUT_S", limit)
        return log

    monkeypatch.delenv("RAPTOR_SEMGREP_OFFLINE", raising=False)
    toolprobe._reset_probe_cache()
    runner._reset_scope_probe_cache()
    yield make
    toolprobe._reset_probe_cache()
    runner._reset_scope_probe_cache()


# The answer has to come later than the ordinary limit of ten seconds.
@pytest.mark.wall_budget(45.0)
def test_a_slow_answer_is_waited_for_and_asked_once(semgrep):
    log = semgrep(delay=15)
    assert runner.scope_isolation_available()
    assert runner.scope_isolation_available()
    assert runner.scope_limitation() == ""
    assert len(log.read_text().splitlines()) == 1


@pytest.mark.parametrize("old", [False, True])
def test_without_a_version_semgrep_itself_decides(semgrep, old):
    log = semgrep(delay=600, old=old, limit=3.0)
    assert runner.scope_isolation_available() is not old
    assert bool(runner.scope_limitation()) is old
    # Later packs do not wait again: two version calls and one about the option.
    assert len(log.read_text().splitlines()) == 3
    assert any("--x-ignore-semgrepignore-files --version" in line for line in log.read_text().splitlines())


@pytest.mark.wall_budget(45.0)  # Three limits of three seconds run out one after another.
@pytest.mark.parametrize("hangs", ["version", "everything"])
def test_a_wait_is_announced_during_the_first_question(semgrep, monkeypatch, hangs):
    log = semgrep(delay=600, old=hangs == "version", limit=3.0)
    if hangs == "everything":
        path = log.with_name("semgrep")
        path.write_text(path.read_text().replace('if args[0] == "--version":', "if True:"))
    monkeypatch.setattr(toolprobe, "WAITING_NOTICE_AFTER_S", 1.0)
    announced = []

    class Seen(logging.Handler):
        def emit(self, record):
            if "Waiting for" in record.getMessage():
                asked = log.read_text().splitlines() if log.exists() else []
                announced.append((record.getMessage(), len(asked)))
    handler = Seen()
    toolprobe.logger.addHandler(handler)
    try:
        assert runner.scope_isolation_available() is (hangs == "everything")
    finally:
        toolprobe.logger.removeHandler(handler)
    [(line, questions_so_far)] = announced
    assert line == "Waiting for Semgrep to answer; this machine seems busy"
    assert questions_so_far <= 1
    assert len(log.read_text().splitlines()) == 3


def test_a_verified_old_version_stays_as_before(semgrep):
    log = semgrep(old=True)
    assert not runner.scope_isolation_available()
    assert ".semgrepignore" in runner.scope_limitation() and "1.95.0" in runner.scope_limitation()
    assert len(log.read_text().splitlines()) == 1


def test_the_report_does_not_ask_again(semgrep, monkeypatch):
    log = semgrep(delay=600, limit=1.0)
    assert runner.scope_isolation_available()
    asked = log.read_text()
    monkeypatch.setattr(runner, "_SCOPE_UNANSWERED", (None, 0.0))
    toolprobe._reset_probe_cache()
    assert runner.scope_limitation() == ""
    assert log.read_text() == asked


@pytest.mark.parametrize("returncode,stderr,refused", [
    pytest.param(None, "", False, id="no-answer"),
    pytest.param(0, "", False, id="accepted"),
    pytest.param(2, OLD, True, id="old"),
    pytest.param(2, "Usage: semgrep scan\n" + OLD.replace("'.", "'"), True, id="other-spelling"),
    pytest.param(2, "error: --x-ignore-semgrepignore-files: disk full", False, id="other-error"),
    pytest.param(1, OLD, False, id="other-exit-code"),
])
def test_only_a_clear_refusal_counts(semgrep, monkeypatch, returncode, stderr, refused):
    semgrep()
    monkeypatch.setattr(runner, "_ask", lambda _binary, _args: ToolInfo(
        name="semgrep", path="semgrep", stderr=stderr, returncode=returncode))
    assert runner._scope_option_refused() is refused
