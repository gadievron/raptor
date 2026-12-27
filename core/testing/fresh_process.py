"""Run ``@pytest.mark.fresh_process`` tests in their own pytest process.

A test that really launches a guarded child seals ``core.security.mac_key``
for the rest of its process, by design. Nothing may undo that, so such a test
must not share a process with later ones. The marked test runs unchanged in a
child pytest with the same guards, and its original phase reports are relayed.

The root conftest registers this module, so the marker works in every tier,
with or without xdist. A child that dies, hangs, runs a different test, or
fails one of its session guards is reported as a failure of the marked test.
"""

from __future__ import annotations

import itertools
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import cast

import pytest

MARKER = "fresh_process"
_REPORTS_ENV = "RAPTOR_PYTEST_FRESH_REPORTS"
_TRIPWIRE = "core.testing.llm_tripwire"
_TIMEOUT_SECONDS = 600
_SEQUENCE = itertools.count()
_REPORTS_KEY = pytest.StashKey[str]()


def _command(item: pytest.Item, basetemp: Path) -> list[str]:
    config = item.config
    # The parent already applied marker selection; do not apply it twice.
    command = [sys.executable, "-m", "pytest", item.nodeid, "-m", "", "-q",
               "-p", "no:cacheprovider", "--durations=0",
               f"--rootdir={config.rootpath}", f"--basetemp={basetemp}"]
    if config.getoption("run_crash_tests", False):
        command.append("--run-crash-tests")
    if config.pluginmanager.has_plugin(_TRIPWIRE):
        command += ["-p", _TRIPWIRE]
        for option in ("--llm-tripwire-dir", "--llm-tripwire-host-dir"):
            value = config.getoption(option, None)
            if value:
                command += [option, value]
    return command


def _environment(reports: Path) -> dict[str, str]:
    # The child is a session of its own, not one of the caller's workers, and
    # its tier's session budget is not the caller's.
    environment = {name: value for name, value in os.environ.items()
                   if not name.startswith("PYTEST_XDIST_")
                   and name != "RAPTOR_MAX_SESSION_SECONDS"}
    environment[_REPORTS_ENV] = str(reports)
    return environment


def _failure(item: pytest.Item, message: str) -> pytest.TestReport:
    return pytest.TestReport(
        nodeid=item.nodeid, location=item.location, keywords={MARKER: 1},
        outcome="failed", longrepr=message, when="call")


def _run(item: pytest.Item) -> list:
    factory = cast(pytest.TempPathFactory, getattr(item.config, "_tmp_path_factory"))
    base = factory.getbasetemp()
    stem = f"fresh-{next(_SEQUENCE)}"
    path = base / f"{stem}.jsonl"
    path.touch(mode=0o600)
    status: int | str
    try:
        child = subprocess.run(
            _command(item, base / stem), cwd=item.config.rootpath,
            env=_environment(path), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=_TIMEOUT_SECONDS, check=False)
        status, output = child.returncode, child.stdout
    except subprocess.TimeoutExpired as error:
        status, output = "timeout", error.stdout or b""
    text = output.decode("utf-8", errors="replace")
    reports = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            data = json.loads(line)
        except ValueError:
            break  # Torn by a dying child; the phase check below reports it.
        if data.get("outcome") == "skipped" and isinstance(data["longrepr"], list):
            data["longrepr"] = tuple(data["longrepr"])  # JSON has no tuple.
        reports.append(item.config.hook.pytest_report_from_serializable(
            config=item.config, data=data))
    phases = [report.when for report in reports if type(report) is pytest.TestReport]
    complete = (phases in (["setup", "call", "teardown"], ["setup", "teardown"])
                and all(report.nodeid == item.nodeid for report in reports))
    if not complete:
        return [*reports, _failure(
            item, f"fresh process ended early (status {status}, phases {phases})\n{text}")]
    failed = any(report.failed for report in reports)
    if status != (1 if failed else 0):
        # Session guards (egress, slow test, tripwire, drift) speak only here.
        reports.append(_failure(
            item, f"fresh process exited with status {status}\n{text}"))
    return reports


def pytest_configure(config: pytest.Config) -> None:
    # Consumed here so a pytest started by the test itself is not taken for
    # the relaying child.
    path = os.environ.pop(_REPORTS_ENV, None)
    if path is not None:
        config.stash[_REPORTS_KEY] = path
        config.pluginmanager.register(ChildReporter(config, path))


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_protocol(item: pytest.Item, nextitem: pytest.Item | None):
    if item.get_closest_marker(MARKER) is None or _REPORTS_KEY in item.config.stash:
        return None
    hook = item.ihook
    hook.pytest_runtest_logstart(nodeid=item.nodeid, location=item.location)
    for report in _run(item):
        hook.pytest_runtest_logreport(report=report)
    # This process set nothing up for the item, but still owes the teardown of
    # any wider fixture that the next item does not share.
    call = pytest.CallInfo.from_call(
        lambda: item.session._setupstate.teardown_exact(nextitem), when="teardown")
    if call.excinfo is not None:
        hook.pytest_runtest_logreport(
            report=pytest.TestReport.from_item_and_call(item, call))
    hook.pytest_runtest_logfinish(nodeid=item.nodeid, location=item.location)
    return True


class ChildReporter:
    """Child side: write each original report where the parent reads it."""

    def __init__(self, config: pytest.Config, path: str):
        self.config = config
        self.path = path

    def pytest_runtest_logreport(self, report) -> None:
        data = self.config.hook.pytest_report_to_serializable(
            config=self.config, report=report)
        with open(self.path, "a", encoding="utf-8") as stream:
            stream.write(json.dumps(data) + "\n")
