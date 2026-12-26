"""Opt-in bounded node diagnostics for externally supervised pytest sessions.

Controller-only under xdist: its actual reports include every worker. Record
node identities and phase/outcome metadata, never assertion values or locals.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time

from _pytest._code.code import ExceptionChainRepr, ReprExceptionInfo, ReprFileLocation

_MAX_BYTES = 64 * 1024 * 1024
_FAILURE_KINDS = frozenset({
    "AssertionError", "Failed", "TimeoutError", "ImportError", "ModuleNotFoundError",
    "TypeError", "ValueError", "OSError", "PermissionError", "FileNotFoundError",
    "RuntimeError", "KeyError", "AttributeError",
})


def _failure_details(longrepr, root):
    """Read only pytest's structured repr; never render an arbitrary object.

    The pinned pytest representation supplies a crash site even when the
    process later times out before finalizing JUnit. Unknown representations
    stay UNKNOWN. Messages/traceback text/locals are never emitted.
    """
    details = {"failure_kind": "UNKNOWN"}
    if type(longrepr) not in (ExceptionChainRepr, ReprExceptionInfo):
        return details
    crash = getattr(longrepr, "reprcrash", None)
    if type(crash) is not ReprFileLocation:
        return details
    message = getattr(crash, "message", None)
    if type(message) is str:
        kind = message[:128].partition("\n")[0].partition(":")[0]
        if message.startswith("assert "):
            kind = "AssertionError"
        if kind in _FAILURE_KINDS:
            details["failure_kind"] = kind
    path, line = getattr(crash, "path", None), getattr(crash, "lineno", None)
    if (type(path) is not str or len(path) > 1024
            or any(ord(char) < 32 or ord(char) == 127 for char in path)
            or type(line) is not int or not 1 <= line <= 10_000_000):
        return details
    relative = Path(path)
    if relative.is_absolute():
        if root is None:
            return details
        try:
            relative = relative.relative_to(root)
        except ValueError:
            return details
    if (not relative.parts or relative.parts[0] not in {"core", "packages", "engine", ".github"}
            or ".." in relative.parts or relative.suffix != ".py"):
        return details
    details.update(failure_file=relative.as_posix(), failure_line=line)
    return details


class _Progress:
    def __init__(self, path, config, *, root=None):
        self.path = path
        self.session = str(id(config))
        self.root = root
        self.truncated = False
        self.dropped_events = 0
        self.notice_error_type = None

    def record(self, event, nodeid=None, **fields):
        if self.truncated:
            self.dropped_events += 1
            return
        row = {"event": event, "monotonic": time.monotonic(),
               "pid": os.getpid(), "session": self.session, **fields}
        if nodeid is not None:
            row["nodeid"] = nodeid[:4096]
            row["nodeid_sha256"] = hashlib.sha256(nodeid.encode()).hexdigest()
        payload = (json.dumps(row, ensure_ascii=True) + "\n").encode()
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise RuntimeError("pytest progress file is not regular or exceeds its bound")
            if info.st_size + len(payload) > _MAX_BYTES:
                self.truncated = True
                self.dropped_events += 1
                try:
                    print("[pytest-progress] diagnostics truncated; subsequent node attribution is incomplete",
                          file=sys.stderr, flush=True)
                except Exception as error:
                    # Optional notice failure cannot replace a body outcome.
                    self.notice_error_type = type(error).__name__
                return
            if os.write(fd, payload) != len(payload):
                raise RuntimeError("pytest progress short write")
            if fields.get("outcome") == "failed":
                os.fsync(fd)
        finally:
            os.close(fd)
        if fields.get("outcome") == "failed":
            keys = ("nodeid", "when", "failure_kind", "failure_file", "failure_line")
            print("[pytest-progress] failed " + json.dumps({
                key: row[key] for key in keys if key in row
            }), file=sys.stderr, flush=True)

    def pytest_runtest_logstart(self, nodeid, location):
        self.record("start", nodeid)

    def pytest_runtest_logreport(self, report):
        details = _failure_details(report.longrepr, self.root) if report.failed else {}
        self.record("report", report.nodeid, when=report.when,
                    outcome=report.outcome, duration=report.duration, **details)

    def pytest_collectreport(self, report):
        if report.failed:
            self.record("collectreport", report.nodeid, when="collection",
                        outcome="failed", duration=0,
                        **_failure_details(report.longrepr, self.root))

    def pytest_runtest_logfinish(self, nodeid, location):
        self.record("finish", nodeid)

    def pytest_sessionfinish(self, session, exitstatus):
        self.record("sessionfinish", exitstatus=int(exitstatus))


def pytest_configure(config):
    if getattr(config, "workerinput", None) is not None:
        return
    path = os.environ.get("RAPTOR_PYTEST_PROGRESS")
    if not path or not os.path.isabs(path):
        raise ValueError("pytest progress requires an absolute supervisor-owned file")
    recorder = _Progress(path, config, root=config.rootpath)
    config.pluginmanager.register(recorder, "bounded-node-progress")
    recorder.record("configure")
