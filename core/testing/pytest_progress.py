"""Opt-in bounded node diagnostics for externally supervised pytest sessions.

Controller-only under xdist: its actual reports include every worker. Record
node identities and phase/outcome metadata, never assertion values or locals.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import time

_MAX_BYTES = 64 * 1024 * 1024


class _Progress:
    def __init__(self, path, config):
        self.path = path
        self.session = str(id(config))

    def record(self, event, nodeid=None, **fields):
        row = {"event": event, "monotonic": time.monotonic(),
               "pid": os.getpid(), "session": self.session, **fields}
        if nodeid is not None:
            row["nodeid"] = nodeid[:4096]
            row["nodeid_sha256"] = hashlib.sha256(nodeid.encode()).hexdigest()
        payload = (json.dumps(row, ensure_ascii=True) + "\n").encode()
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size + len(payload) > _MAX_BYTES:
                raise RuntimeError("pytest progress file is not regular or exceeds its bound")
            if os.write(fd, payload) != len(payload):
                raise RuntimeError("pytest progress short write")
            if fields.get("outcome") == "failed":
                os.fsync(fd)
        finally:
            os.close(fd)
        if fields.get("outcome") == "failed":
            print("[pytest-progress] failed " + json.dumps({
                "nodeid": row["nodeid"], "when": fields["when"],
            }), file=sys.stderr, flush=True)

    def pytest_runtest_logstart(self, nodeid, location):
        self.record("start", nodeid)

    def pytest_runtest_logreport(self, report):
        self.record("report", report.nodeid, when=report.when,
                    outcome=report.outcome, duration=report.duration)

    def pytest_collectreport(self, report):
        if report.failed:
            self.record("collectreport", report.nodeid, when="collection",
                        outcome="failed", duration=0)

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
    recorder = _Progress(path, config)
    config.pluginmanager.register(recorder, "bounded-node-progress")
    recorder.record("configure")
