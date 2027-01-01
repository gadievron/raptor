"""Run ``@pytest.mark.fresh_process`` tests in their own pytest process.

A test that really launches a guarded child seals ``core.security.mac_key``
for the rest of its process, by design. Nothing may undo that, so such a test
must not share a process with later ones. The marked test runs unchanged in a
child pytest with the same guards, and its original phase reports are relayed.

The root conftest registers this module, so the marker works in every tier,
with or without xdist. A child may run for ten minutes; a test that starts
several real audits asks for more with ``fresh_process(seconds=1800)``. A child
that dies, hangs, runs a different test, or fails one of its session guards is
reported as a failure of the marked test.

``fresh_process(whole_file=True)`` runs all tests of a file that carry it in one
child, where one worker owns the whole file. It is for files that pass in one
process but must not share it with other files, and costs one pytest start per
file. Each test keeps its own reports; one that the child did not report, for
instance because it died earlier, fails. A test marked without the argument
still gets a process of its own.

``@pytest.mark.credential_free_process`` is a separate, reviewed marker for
tests whose subject is a launch mode that a models config rightly refuses:
unrestricted reads, the disabled, fallback and mountless lanes, image rootfs,
host /proc views, file overlays, and descriptor or stdin waivers. Their child
pytest starts with ``RAPTOR_CONFIG`` naming a file that never existed, so it
never holds a credential and no guard is relaxed. The calling process keeps
its config, environment and key state.
Only tests listed in ``REVIEWED`` may use it; any other marked test fails.
Where one worker owns a whole file, the file's marked tests share one child.

An entry of the form ``{"without_mount_namespace": reason}`` needs no marker.
It applies only in a lane that sets ``RAPTOR_PYTEST_NO_MOUNT_NAMESPACE=1`` and
whose host really has no mount namespace. There a models config rightly refuses
every sandboxed command, so these tests check the weaker lane without one.
Everywhere else, also on a host that lost its namespaces by accident, the test
runs normally beside the config and fails if it is refused.
"""

from __future__ import annotations

import functools
import itertools
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import cast

import pytest

MARKER = "fresh_process"
FREE_MARKER = "credential_free_process"
REVIEWED = Path(__file__).with_name("credential_free_tests.json")
_REPORTS_ENV = "RAPTOR_PYTEST_FRESH_REPORTS"
_ABSENT_ENV = "RAPTOR_PYTEST_FRESH_ABSENT_CONFIG"
# Not below pytest's own folders: those are often under the shared /tmp, which
# the mountless lanes may write to, and no child may write above the config.
_ABSENT_FOLDER = Path("/nonexistent")
LANE_ENV = "RAPTOR_PYTEST_NO_MOUNT_NAMESPACE"
LANE_KEY = "without_mount_namespace"
_DIST_KEY = "raptor_fresh_dist"
_TRIPWIRE = "core.testing.llm_tripwire"
_TIMEOUT_SECONDS = 600
_LONGEST_SECONDS = 3600
_SEQUENCE = itertools.count()
_REPORTS_KEY = pytest.StashKey[str]()
_BATCHED_KEY = pytest.StashKey[dict[str, list]]()
_ENDED_BY_KEY = pytest.StashKey[str]()


def _entries() -> dict[str, str | dict[str, str]]:
    return json.loads(REVIEWED.read_text(encoding="utf-8"))


def reviewed_tests() -> dict[str, str]:
    """Node id (test, class or file) to the reason it needs no credential."""
    return {name: reason for name, reason in _entries().items()
            if isinstance(reason, str)}


def reviewed_lane_tests() -> dict[str, str]:
    """The same for tests that need it only without a mount namespace."""
    return {name: entry[LANE_KEY] for name, entry in _entries().items()
            if isinstance(entry, dict)}


@functools.cache
def _lane_tests() -> dict[str, str]:
    """The lane entries in force here: none unless the lane says so and is right."""
    if os.environ.get(LANE_ENV) != "1":
        return {}
    from core.sandbox.probes import check_mount_available
    return {} if check_mount_available() else reviewed_lane_tests()


def _is_free(item: pytest.Item) -> bool:
    return (item.get_closest_marker(FREE_MARKER) is not None
            or is_reviewed(item.nodeid, _lane_tests()))


def is_reviewed(nodeid: str, reviewed: dict[str, str]) -> bool:
    name = nodeid.split("[", 1)[0]
    while name not in reviewed:
        if "::" not in name:
            return False
        name = name.rsplit("::", 1)[0]
    return True


def _command(items: list[pytest.Item], basetemp: Path, free: bool) -> list[str]:
    config = items[0].config
    # The parent already applied marker selection; do not apply it twice.
    command = [sys.executable, "-m", "pytest", *(item.nodeid for item in items),
               "-m", "", "-q",
               "-p", "no:cacheprovider", "--durations=0",
               f"--rootdir={config.rootpath}", f"--basetemp={basetemp}"]
    if config.getoption("run_crash_tests", False):
        command.append("--run-crash-tests")
    # The tripwire publishes a models config. A credential-free child inherits
    # the caller's tripwire address instead, so a stray request still trips it.
    if config.pluginmanager.has_plugin(_TRIPWIRE) and not free:
        command += ["-p", _TRIPWIRE]
        for option in ("--llm-tripwire-dir", "--llm-tripwire-host-dir"):
            value = config.getoption(option, None)
            if value:
                command += [option, value]
    return command


def _environment(reports: Path, absent: Path | None) -> dict[str, str]:
    # The child is a session of its own, not one of the caller's workers, and
    # its tier's session budget is not the caller's.
    environment = {name: value for name, value in os.environ.items()
                   if not name.startswith("PYTEST_XDIST_")
                   and name != "RAPTOR_MAX_SESSION_SECONDS"}
    environment[_REPORTS_ENV] = str(reports)
    if absent is not None:
        environment["RAPTOR_CONFIG"] = environment[_ABSENT_ENV] = str(absent)
    return environment


def _seconds(items: list[pytest.Item]) -> float:
    """The time for one child: the longest that a marker asks for, within the bounds."""
    asked = [mark.kwargs.get("seconds", 0) for item in items for mark in item.iter_markers(MARKER)]
    return min(max(_TIMEOUT_SECONDS, *asked), _LONGEST_SECONDS) if asked else _TIMEOUT_SECONDS


def _failure(item: pytest.Item, message: str) -> pytest.TestReport:
    return pytest.TestReport(
        nodeid=item.nodeid, location=item.location, keywords={MARKER: 1},
        outcome="failed", longrepr=message, when="call")


def _run(items: list[pytest.Item], *, free: bool = False) -> dict[str, list]:
    """Run the items in one child and return each one's reports."""
    first = items[0]
    factory = cast(pytest.TempPathFactory, getattr(first.config, "_tmp_path_factory"))
    base = factory.getbasetemp()
    stem = f"fresh-{next(_SEQUENCE)}"
    path = base / f"{stem}.jsonl"
    path.touch(mode=0o600)
    absent = _ABSENT_FOLDER / f"{stem}-absent-models.json" if free else None
    status: int | str
    try:
        child = subprocess.run(
            _command(items, base / stem, free), cwd=first.config.rootpath,
            env=_environment(path, absent), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            timeout=_seconds(items), check=False)
        status, output = child.returncode, child.stdout
    except subprocess.TimeoutExpired as error:
        status, output = "timeout", error.stdout or b""
    text = output.decode("utf-8", errors="replace")
    results: dict[str, list] = {item.nodeid: [] for item in items}
    foreign: list[pytest.TestReport | pytest.CollectReport] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            data = json.loads(line)
        except ValueError:
            break  # Torn by a dying child; the phase check below reports it.
        if data.get("outcome") == "skipped" and isinstance(data["longrepr"], list):
            data["longrepr"] = tuple(data["longrepr"])  # JSON has no tuple.
        report = first.config.hook.pytest_report_from_serializable(
            config=first.config, data=data)
        results.get(report.nodeid, foreign).append(report)
    failed = any(report.failed for reports in results.values() for report in reports)
    complete = not foreign
    for item in items:
        reports = results[item.nodeid]
        phases = [report.when for report in reports if type(report) is pytest.TestReport]
        if foreign or phases not in (["setup", "call", "teardown"], ["setup", "teardown"]):
            complete = False
            reports.append(_failure(
                item, f"fresh process ended early (status {status}, phases {phases})\n{text}"))
    if complete and status != (1 if failed else 0):
        # Session guards (egress, slow test, tripwire, drift) speak only here.
        results[first.nodeid].append(_failure(
            first, f"fresh process exited with status {status}\n{text}"))
    return results


def _owns_whole_files(config: pytest.Config) -> bool:
    worker = getattr(config, "workerinput", None)
    return worker is None or worker.get(_DIST_KEY) == "loadfile"


def _shares_file(item: pytest.Item) -> bool:
    """Whether the closest marker, a test's own before its file's, asks for one
    process for the file."""
    marker = item.get_closest_marker(MARKER)
    return marker is not None and marker.kwargs.get("whole_file") is True and not _is_free(item)


def _run_fresh(item: pytest.Item) -> list:
    marker = item.get_closest_marker(MARKER)
    if marker is not None and (marker.args or marker.kwargs.keys() - {"whole_file", "seconds"}
                               or marker.kwargs.get("whole_file", True) is not True):
        return [_failure(item, f"{MARKER} takes no argument but whole_file=True and seconds=N")]
    if not _shares_file(item) or not _owns_whole_files(item.config):
        return _run([item])[item.nodeid]
    batched = item.config.stash.setdefault(_BATCHED_KEY, {})
    if item.nodeid not in batched:
        batched.update(_run([item, *(
            other for other in item.session.items
            if other is not item and other.path == item.path
            and other.nodeid not in batched and _shares_file(other))]))
    return batched[item.nodeid]


def _run_credential_free(item: pytest.Item) -> list:
    batched = item.config.stash.setdefault(_BATCHED_KEY, {})
    if item.nodeid not in batched:
        reviewed = {**_lane_tests(), **reviewed_tests()}
        if not is_reviewed(item.nodeid, reviewed):
            return [_failure(item, f"{FREE_MARKER} is limited to the tests in {REVIEWED}")]
        batch = [item]
        if _owns_whole_files(item.config):
            batch += [other for other in item.session.items
                      if other is not item and other.path == item.path
                      and other.nodeid not in batched
                      and _is_free(other)
                      and is_reviewed(other.nodeid, reviewed)]
        batched.update(_run(batch, free=True))
    return batched[item.nodeid]


def note_key_state_ended(item: pytest.Item) -> None:
    """Remember the first test after which this process may refuse new keys."""
    item.config.stash.setdefault(_ENDED_BY_KEY, item.nodeid)


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call):
    """Name that test on a later failure, which would not show the cause itself."""
    report = yield
    earlier = item.config.stash.get(_ENDED_BY_KEY, item.nodeid)
    if report is not None and report.failed and earlier != item.nodeid:
        report.sections.append(("key protection", (
            f"{earlier} ran earlier in this process and launched a guarded program or "
            "left key records. Since then this process may refuse to use new keys. If that "
            f"caused this failure, mark the earlier test with @pytest.mark.{MARKER}.")))
    return report


@pytest.hookimpl(optionalhook=True)
def pytest_configure_node(node) -> None:
    node.workerinput[_DIST_KEY] = node.config.getoption("dist", "no")


def pytest_configure(config: pytest.Config) -> None:
    # Consumed here so a pytest started by the test itself is not taken for
    # the relaying child.
    path = os.environ.pop(_REPORTS_ENV, None)
    absent = os.environ.pop(_ABSENT_ENV, None)
    if absent is not None and (os.environ.get("RAPTOR_CONFIG") != absent
                               or os.path.lexists(absent)):
        raise pytest.UsageError("a credential-free process must start without a models config")
    if path is not None:
        config.stash[_REPORTS_KEY] = path
        config.pluginmanager.register(ChildReporter(config, path))


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_protocol(item: pytest.Item, nextitem: pytest.Item | None):
    if _REPORTS_KEY in item.config.stash:
        return None
    free = _is_free(item)
    if not free and item.get_closest_marker(MARKER) is None:
        return None
    hook = item.ihook
    hook.pytest_runtest_logstart(nodeid=item.nodeid, location=item.location)
    reports = _run_credential_free(item) if free else _run_fresh(item)
    for report in reports:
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
