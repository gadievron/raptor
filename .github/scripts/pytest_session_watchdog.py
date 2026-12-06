#!/usr/bin/env python3
"""Bound a pytest process group and retain diagnostics without real JUnit.

The existing tier budget stays fixed. Deadline124 and external-interruption
status survive ordinary diagnostic/cleanup faults. A protected BaseException
is re-raised after all cleanup/diagnostic attempts; it is never suppressed.
"""
from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

_MAX_PROGRESS = 64 * 1024 * 1024


class _Faults:
    def __init__(self):
        self.rows = []
        self.count = 0
        self.protected = None

    def add(self, phase, error):
        self.count += 1
        if not isinstance(error, Exception) and self.protected is None:
            self.protected = error
        if len(self.rows) < 64:
            self.rows.append((phase, error))

    def attempt(self, phase, function):
        try:
            return function()
        except BaseException as error:
            self.add(phase, error)
            return None

    def metadata(self):
        return [{"phase": phase, "type": type(error).__name__[:128]}
                for phase, error in self.rows]


def _positive(value):
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("expected a finite positive number")
    return number


def _signal_group(process, signum):
    try:
        os.killpg(process.pid, signum)
    except ProcessLookupError:
        pass


def _group_alive(process):
    try:
        os.killpg(process.pid, 0)
    except ProcessLookupError:
        return False
    return True


def _retire(process, grace, faults):
    """Allow real group grace independently of the reaped leader's status.

    Kernel group absence is the cooperative group-retirement witness. It
    does not cover escaped setsid children, hostile PID reuse or cgroups.
    """
    def disposition():
        faults.attempt("cleanup-leader-poll", process.poll)
        alive = faults.attempt("cleanup-group-probe", lambda: _group_alive(process))
        return alive is False and process.returncode is not None

    if disposition():
        return {"leader_reaped": True, "group_retired": True}
    for signum, fraction in ((signal.SIGINT, .5), (signal.SIGTERM, .3), (signal.SIGKILL, .2)):
        faults.attempt("cleanup-signal-" + str(signum), lambda: _signal_group(process, signum))
        deadline = time.monotonic() + grace * fraction
        while True:
            if disposition():
                return {"leader_reaped": True, "group_retired": True}
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            faults.attempt("cleanup-grace-sleep", lambda: time.sleep(min(.05, remaining)))
    retired = disposition()
    if not retired:
        faults.add("cleanup-incomplete", RuntimeError("owned process group remains or cannot be verified"))
    return {"leader_reaped": process.returncode is not None, "group_retired": retired}


def _node_key(row):
    return row.get("nodeid_sha256") or row["nodeid"]


def _diagnostics(progress, *, timed_out, interrupted, returncode, elapsed,
                 controller_pid, deadline_at):
    active = {}
    at_deadline = {}
    failures = []
    completed = 0
    configured = False
    session_finished = False
    controller_session = None
    with progress.open("rb") as source:
        data = source.read(_MAX_PROGRESS + 1)
    if len(data) > _MAX_PROGRESS:
        raise RuntimeError("pytest progress exceeds its bound")
    malformed = 0
    for line in data.splitlines():
        try:
            row = json.loads(line)
            if type(row) is not dict:
                raise ValueError("expected a progress object")
            if row.get("pid") != controller_pid:
                continue
            if row.get("event") == "configure" and controller_session is None:
                controller_session = row["session"]
            if row.get("session") != controller_session or controller_session is None:
                continue
            nodeid = row.get("nodeid")
            event = row["event"]
            if event in ("start", "finish", "report", "collectreport") and type(nodeid) is not str:
                raise ValueError("expected a node identity")
            if event == "configure":
                configured = True
            elif event == "sessionfinish":
                session_finished = True
            if event == "start":
                active[_node_key(row)] = row
                if deadline_at is not None and row["monotonic"] <= deadline_at:
                    at_deadline[_node_key(row)] = row
            elif event == "finish":
                active.pop(_node_key(row), None)
                if deadline_at is not None and row["monotonic"] <= deadline_at:
                    at_deadline.pop(_node_key(row), None)
                completed += 1
            elif event in ("report", "collectreport") and row.get("outcome") == "failed":
                failures.append(row)
        except (ValueError, KeyError, TypeError):
            malformed += 1
    return {"diagnostic_only_not_pytest_case_totals": True, "timed_out": timed_out,
            "interrupted_signal": interrupted, "child_returncode": returncode,
            "elapsed_seconds": elapsed, "finished_node_events": completed,
            "failed_phase_events": failures, "active_nodes": list(active.values()),
            "active_at_deadline": list(at_deadline.values()),
            "malformed_progress_lines": malformed, "plugin_configured": configured,
            "session_finished": session_finished, "progress_read_complete": True}


def _write_outputs(prefix, summary):
    target = prefix.with_suffix(".json")
    pending = target.with_suffix(".pending")
    pending.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    pending.replace(target)
    # Separate diagnostic events, never pytest's real XML or skip-gate input.
    suite = ET.Element("testsuite", name="slow-watchdog-diagnostics")

    def case(row):
        name = row["nodeid"]
        if row.get("nodeid_sha256"):
            name += " [sha256:" + row["nodeid_sha256"] + "]"
        return ET.SubElement(suite, "testcase", name=name)

    for row in summary["failed_phase_events"]:
        ET.SubElement(case(row), "failure", type="ObservedPytestFailure",
                      message="pytest reported failure during " + row["when"])
    errors = 0
    if summary["timed_out"] or summary["interrupted_signal"]:
        rows = summary["active_at_deadline"] or summary["active_nodes"] or [{"nodeid": "<between tests or collection>"}]
        for row in rows:
            ET.SubElement(case(row), "error", type="SessionWatchdog",
                          message="tier deadline or external interruption; diagnostic event, not testcase result")
            errors += 1
    if not summary["progress_read_complete"] or summary["fault_count"]:
        ET.SubElement(case({"nodeid": "<supervisor diagnostics or cleanup>"}), "error",
                      type="SupervisorFault", message="see bounded supervisor_faults and console receipt")
        errors += 1
    suite.set("tests", str(len(suite)))
    suite.set("failures", str(len(summary["failed_phase_events"])))
    suite.set("errors", str(errors))
    xml_target = prefix.with_suffix(".xml")
    xml_pending = prefix.with_suffix(".xml.pending")
    ET.ElementTree(suite).write(xml_pending, encoding="utf-8", xml_declaration=True)
    xml_pending.replace(xml_target)


def _console_receipt(receipt):
    payload = ("[pytest-watchdog] " + json.dumps(receipt) + "\n").encode()
    if os.write(sys.stderr.fileno(), payload) != len(payload):
        raise OSError("watchdog console short write")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--budget-seconds", type=_positive, required=True)
    parser.add_argument("--cleanup-seconds", type=_positive, default=10)
    parser.add_argument("--progress", type=Path, required=True)
    parser.add_argument("--diagnostic-prefix", type=Path, required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command or not args.progress.is_absolute() or not args.diagnostic_prefix.is_absolute():
        parser.error("requires a command and absolute supervisor-owned output paths")
    for output in (args.progress, args.diagnostic_prefix.with_suffix(".json"), args.diagnostic_prefix.with_suffix(".xml")):
        if output.exists() or output.is_symlink():
            parser.error("refusing an existing diagnostic output: " + str(output))
    fd = os.open(args.progress, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    env = os.environ.copy()
    env["RAPTOR_PYTEST_PROGRESS"] = str(args.progress)
    faults = _Faults()
    interrupted = None
    old_handlers = {}
    process = None
    timed_out = False
    deadline_at = None
    retirement = {"leader_reaped": False, "group_retired": False}
    last_summary = None
    started = time.monotonic()

    def stop(signum, frame):
        nonlocal interrupted
        if interrupted is None:
            interrupted = signum

    def snapshot(stage):
        nonlocal last_summary
        summary = {"diagnostic_only_not_pytest_case_totals": True, "timed_out": timed_out,
                   "interrupted_signal": interrupted, "child_returncode": None if process is None else process.returncode,
                   "elapsed_seconds": time.monotonic() - started, "finished_node_events": None,
                   "failed_phase_events": [], "active_nodes": [], "active_at_deadline": [],
                   "malformed_progress_lines": None, "plugin_configured": False,
                   "session_finished": False, "progress_read_complete": False}
        parsed = faults.attempt(stage + "-read", lambda: _diagnostics(args.progress,
            timed_out=timed_out, interrupted=interrupted, returncode=summary["child_returncode"],
            elapsed=summary["elapsed_seconds"], controller_pid=None if process is None else process.pid,
            deadline_at=deadline_at))
        if parsed is not None:
            summary.update(parsed)
        summary.update(diagnostic_stage=stage, retirement=retirement,
                       supervisor_faults=faults.metadata(), fault_count=faults.count)
        last_summary = summary
        faults.attempt(stage + "-write", lambda: _write_outputs(args.diagnostic_prefix, summary))

    try:
        for signum in (signal.SIGINT, signal.SIGTERM):
            old_handlers[signum] = signal.signal(signum, stop)
        process = subprocess.Popen(command, env=env, start_new_session=True)
        while process.poll() is None:
            timed_out = time.monotonic() - started >= args.budget_seconds
            if timed_out or interrupted:
                break
            time.sleep(.1)
        timed_out = timed_out or time.monotonic() - started >= args.budget_seconds
        if timed_out or interrupted:
            deadline_at = time.monotonic()
            snapshot("deadline-before-cleanup-attempt")
    except BaseException as error:
        faults.add("execution", error)
    finally:
        if process is not None:
            result = faults.attempt("retirement", lambda: _retire(process, args.cleanup_seconds, faults))
            if result is not None:
                retirement = result
            else:
                # Unexpected helper failure still gets an independent final
                # KILL/reap attempt, with no clean group-retirement claim.
                faults.attempt("fallback-kill", lambda: _signal_group(process, signal.SIGKILL))
                faults.attempt("fallback-reap", lambda: process.wait(timeout=args.cleanup_seconds * .2))
                retirement["leader_reaped"] = process.returncode is not None
        # All diagnostics and handler restorations are attempted; none can
        # overwrite the selected deadline/interruption status with ordinary1.
        faults.attempt("terminal-snapshot", lambda: snapshot("terminal-after-cleanup-attempt"))
        for signum, handler in old_handlers.items():
            faults.attempt("restore-signal-" + str(signum), lambda: signal.signal(signum, handler))

    code = None if process is None else process.returncode
    if faults.protected is not None:
        selected = None
    elif timed_out:
        selected = 124
    elif interrupted:
        selected = 128 + interrupted
    elif code is not None and code != 0:
        selected = code if code >= 0 else 128 - code
    elif faults.count or not retirement["group_retired"] or last_summary is None or not (
            last_summary["plugin_configured"] and last_summary["session_finished"]):
        selected = 1
    else:
        selected = 0
    receipt = {"selected_exit_code": selected, "timed_out": timed_out,
               "interrupted_signal": interrupted, "retirement": retirement,
               "supervisor_faults": faults.metadata(), "fault_count": faults.count,
               "protected_error": None if faults.protected is None else type(faults.protected).__name__,
               "diagnostic_json": str(args.diagnostic_prefix.with_suffix(".json"))}
    # Console fallback is attempted even if disk diagnostics failed. No promise
    # of durable disk evidence on an unwritable/failed filesystem or closedpipe.
    faults.attempt("console-receipt", lambda: _console_receipt(receipt))
    if faults.protected is not None:
        raise faults.protected
    if selected == 0 and faults.count:
        return 1
    return selected


if __name__ == "__main__":
    raise SystemExit(main())
