"""Private genuine subprocess controls for the tier diagnostic supervisor."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".github/scripts/pytest_session_watchdog.py"
pytestmark = pytest.mark.skipif(os.name != "posix", reason="owned POSIX process groups")


def _environment(tmp_path):
    env = {"HOME": str(tmp_path), "PATH": os.defpath, "LANG": "C.UTF-8",
           "PYTHONPATH": str(ROOT), "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
           "RAPTOR_TEST_LIVE_LLM": "0", "RAPTOR_CC_TRANSPORT_DISABLED": "1"}
    for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "TMPDIR"):
        directory = tmp_path / key
        directory.mkdir()
        env[key] = str(directory)
    return env


def _invoke(tmp_path, command, *, budget="3", cleanup="1"):
    progress = tmp_path / "progress.jsonl"
    prefix = tmp_path / "watchdog"
    argv = [sys.executable, str(SCRIPT), "--budget-seconds", budget,
            "--cleanup-seconds", cleanup, "--progress", str(progress),
            "--diagnostic-prefix", str(prefix), "--", *command]
    result = subprocess.run(argv, cwd=tmp_path, env=_environment(tmp_path),
                            capture_output=True, text=True, timeout=9)
    return result, prefix, progress


def _pytest_command(tmp_path, body, *, parallel=False):
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    target = tmp_path / "test_cases.py"
    target.write_text(body)
    argv = [sys.executable, "-m", "pytest", "-c", str(tmp_path / "pytest.ini"),
            "--rootdir", str(tmp_path), "--confcutdir", str(tmp_path),
            "-p", "core.testing.pytest_progress", "-q", "--junitxml", str(tmp_path / "real.xml")]
    if parallel:
        argv += ["-p", "xdist.plugin", "-n", "2", "--dist", "loadfile", "--max-worker-restart=0"]
    return [*argv, str(target)]


def test_real_xdist_failure_and_active_node_survive_timeout(tmp_path):
    command = _pytest_command(tmp_path, "import time\ndef test_failed():\n assert False\n"
                              "def test_stuck():\n time.sleep(60)\n", parallel=True)
    result, prefix, progress = _invoke(tmp_path, command)
    assert result.returncode == 124, result.stdout + result.stderr
    summary = json.loads(prefix.with_suffix(".json").read_text())
    assert summary["timed_out"] is True
    assert any("test_failed" in row["nodeid"] and row["when"] == "call"
               for row in summary["failed_phase_events"])
    assert any("test_stuck" in row["nodeid"] for row in summary["active_at_deadline"])
    assert "[pytest-progress] failed" in result.stderr
    assert progress.stat().st_size
    diagnostic = ET.parse(prefix.with_suffix(".xml")).getroot()
    assert diagnostic.attrib["name"] == "slow-watchdog-diagnostics"
    assert diagnostic.findall("testcase/failure") and diagnostic.findall("testcase/error")
    # The diagnostic XML stays separate even when interrupted pytest finalized its own XML.
    if (tmp_path / "real.xml").exists():
        assert (tmp_path / "real.xml").read_bytes() != prefix.with_suffix(".xml").read_bytes()


def test_real_pass_keeps_pytest_xml_and_exit_status(tmp_path):
    command = _pytest_command(tmp_path, "def test_pass():\n assert True\n")
    result, prefix, _ = _invoke(tmp_path, command)
    assert result.returncode == 0, result.stdout + result.stderr
    summary = json.loads(prefix.with_suffix(".json").read_text())
    assert summary["timed_out"] is False and summary["session_finished"] is True
    assert summary["failed_phase_events"] == [] and summary["active_nodes"] == []
    assert ET.parse(tmp_path / "real.xml").findall(".//testcase")
    assert ET.parse(prefix.with_suffix(".xml")).getroot().attrib["tests"] == "0"


def test_non_pytest_failure_exit_is_preserved(tmp_path):
    result, prefix, _ = _invoke(tmp_path, [sys.executable, "-c", "raise SystemExit(7)"])
    assert result.returncode == 7
    assert json.loads(prefix.with_suffix(".json").read_text())["timed_out"] is False


def test_ignored_interrupt_and_term_are_killed_and_reaped(tmp_path):
    witness = tmp_path / "child.pid"
    body = ("import os,signal,time,pathlib;"
            "signal.signal(signal.SIGINT,signal.SIG_IGN);"
            "signal.signal(signal.SIGTERM,signal.SIG_IGN);"
            "pathlib.Path(__import__('sys').argv[1]).write_text(str(os.getpid()));time.sleep(60)")
    result, prefix, _ = _invoke(tmp_path, [sys.executable, "-c", body, str(witness)],
                                budget="1", cleanup="1")
    assert result.returncode == 124
    pid = int(witness.read_text())  # Positive witness: handlers were installed in the real child.
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)
    assert json.loads(prefix.with_suffix(".json").read_text())["child_returncode"] == -9


@pytest.mark.parametrize("budget", ["0", "-1", "nan", "inf"])
def test_invalid_budget_refuses_before_launch(tmp_path, budget):
    witness = tmp_path / "launched"
    command = [sys.executable, "-c", "from pathlib import Path;Path(__import__('sys').argv[1]).touch()", str(witness)]
    result, _, progress = _invoke(tmp_path, command, budget=budget)
    assert result.returncode == 2
    assert not witness.exists() and not progress.exists()

def _load_watchdog():
    import importlib.util
    spec = importlib.util.spec_from_file_location("watchdog_control_target", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _wait_for(path, timeout=2):
    import time
    deadline = time.monotonic() + timeout
    while not path.exists():
        if time.monotonic() >= deadline:
            raise AssertionError("private child did not publish its real readiness witness")
        time.sleep(.01)


def test_leader_exit_keeps_real_group_finalizer_grace(tmp_path):
    import signal
    import threading
    module = _load_watchdog()
    leader_ready = tmp_path / "leader.ready"
    worker_ready = tmp_path / "worker.ready"
    leader_done = tmp_path / "leader.int-exit"
    finalized = tmp_path / "worker.finalized"
    premature_term = tmp_path / "worker.premature-term"
    leader_source = tmp_path / "leader.py"
    worker_source = tmp_path / "worker.py"
    leader_source.write_text(
        "import pathlib,signal,sys,time\n"
        "def done(signum,frame):\n pathlib.Path(sys.argv[2]).write_text('INT');raise SystemExit(0)\n"
        "signal.signal(signal.SIGINT,done)\npathlib.Path(sys.argv[1]).write_text('ready')\ntime.sleep(60)\n")
    worker_source.write_text(
        "import pathlib,signal,sys,time\n"
        "def done(signum,frame):\n time.sleep(.25);pathlib.Path(sys.argv[2]).write_text('finalized');raise SystemExit(0)\n"
        "def term(signum,frame):\n"
        " if not pathlib.Path(sys.argv[2]).exists(): pathlib.Path(sys.argv[3]).write_text('TERM before finalizer')\n"
        " raise SystemExit(9)\n"
        "signal.signal(signal.SIGINT,done);signal.signal(signal.SIGTERM,term)\n"
        "pathlib.Path(sys.argv[1]).write_text('ready')\ntime.sleep(60)\n")
    # Two real test-owned children in one fresh group, caller outside it. A
    # separate real reaper lets the group disappear after the worker finishes;
    # no reliance on a container PID1 reaping an orphan for this oracle.
    environment = _environment(tmp_path)
    leader = subprocess.Popen([sys.executable, str(leader_source), str(leader_ready), str(leader_done)],
                              process_group=0, env=environment)
    worker = None
    reaper = None
    try:
        _wait_for(leader_ready)
        worker = subprocess.Popen([sys.executable, str(worker_source), str(worker_ready),
                                   str(finalized), str(premature_term)], process_group=leader.pid, env=environment)
        _wait_for(worker_ready)
        reaper = threading.Thread(target=worker.wait, daemon=True)
        reaper.start()
        faults = module._Faults()
        result = module._retire(leader, 2, faults)
        reaper.join(timeout=2)
        assert leader_done.read_text() == "INT"
        assert finalized.read_text() == "finalized" and not premature_term.exists()
        assert leader.returncode == 0 and worker.returncode == 0
        assert not reaper.is_alive()
        assert result == {"leader_reaped": True, "group_retired": True}
        assert faults.count == 0
        with pytest.raises(ProcessLookupError):
            os.killpg(leader.pid, 0)
    finally:
        if leader.poll() is None or (worker is not None and worker.poll() is None):
            try:
                os.killpg(leader.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        leader.wait(timeout=2)
        if worker is not None:
            worker.wait(timeout=2)
        if reaper is not None:
            reaper.join(timeout=2)


@pytest.mark.parametrize("mode", ["read", "oversize", "write", "retire", "protected"])
def test_deadline_faults_keep_selected_status_and_attempt_retirement(tmp_path, mode):
    # The probe loads the actual script and changes only a fault seam AFTER
    # the real read/write/signal effect. Popen, deadline and retirement execute
    # genuinely. The parent observes real child death independently afterward.
    probe = tmp_path / "fault_probe.py"
    result_path = tmp_path / "probe-result.json"
    pid_path = tmp_path / "child.pid"
    probe.write_text(r'''
import importlib.util,json,os,pathlib,signal,sys
script,mode,root,result_path,pid_path=sys.argv[1:]
root=pathlib.Path(root)
spec=importlib.util.spec_from_file_location('actual_watchdog',script)
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
events=[]
original_read=module._diagnostics
original_write=module._write_outputs
original_signal=module._signal_group
protected=KeyboardInterrupt('owned protected control')
if mode=='oversize':
 def oversize_after_effect(*a,**k):
  with pathlib.Path(a[0]).open('r+b') as output: output.truncate(module._MAX_PROGRESS+1)
  events.append('real-oversize')
  return original_read(*a,**k)
 module._diagnostics=oversize_after_effect
elif mode=='read':
 def read_after_effect(*a,**k):
  original_read(*a,**k);events.append('real-read');raise OSError('owned read-after-effect fault')
 module._diagnostics=read_after_effect
elif mode in ('write','protected'):
 def write_after_effect(*a,**k):
  original_write(*a,**k);events.append('real-write')
  if mode=='protected': raise protected
  raise OSError('owned write-after-effect fault')
 module._write_outputs=write_after_effect
else:
 def signal_after_effect(process,signum):
  original_signal(process,signum);events.append(int(signum))
  if signum==signal.SIGINT: raise OSError('owned signal-after-effect fault')
 module._signal_group=signal_after_effect
body=('import os,pathlib,signal,sys,time;'
      'signal.signal(signal.SIGINT,signal.SIG_IGN);'
      'signal.signal(signal.SIGTERM,signal.SIG_IGN);'
      'pathlib.Path(sys.argv[1]).write_text(str(os.getpid()));time.sleep(60)')
args=['--budget-seconds','1','--cleanup-seconds','1','--progress',str(root/'progress.jsonl'),
      '--diagnostic-prefix',str(root/'diagnostic'),'--',sys.executable,'-c',body,pid_path]
same=False
try:
 code=module.main(args)
except KeyboardInterrupt as error:
 assert mode=='protected' and error is protected
 same=True;code=None
if mode!='protected': assert code==124
pathlib.Path(result_path).write_text(json.dumps({'code':code,'same_protected':same,'events':events}))
''')
    result = subprocess.run([sys.executable, str(probe), str(SCRIPT), mode, str(tmp_path),
                             str(result_path), str(pid_path)], env=_environment(tmp_path),
                            capture_output=True, text=True, timeout=8)
    assert result.returncode == 0, result.stdout + result.stderr
    observed = json.loads(result_path.read_text())
    pid = int(pid_path.read_text())
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)
    assert observed["events"]  # Only after the genuine native/file effect.
    receipt_line = [line for line in (result.stdout + result.stderr).splitlines()
                    if line.startswith("[pytest-watchdog] ")][-1]
    receipt = json.loads(receipt_line.split(" ", 1)[1])
    assert receipt["fault_count"] > 0 and receipt["retirement"]["leader_reaped"] is True
    if mode == "protected":
        assert observed["same_protected"] is True and receipt["protected_error"] == "KeyboardInterrupt"
    else:
        assert observed["code"] == receipt["selected_exit_code"] == 124
        expected_fault = "RuntimeError" if mode == "oversize" else "OSError"
        assert any(row["type"] == expected_fault for row in receipt["supervisor_faults"])
    if mode == "retire":
        import signal
        assert observed["events"] == [signal.SIGINT, signal.SIGTERM, signal.SIGKILL]
    if mode == "write":
        assert json.loads((tmp_path / "diagnostic.json").read_text())["timed_out"] is True


def test_genuine_collection_failure_identity_is_retained(tmp_path):
    command = _pytest_command(tmp_path, "raise RuntimeError('private collection control')\n")
    result, prefix, _ = _invoke(tmp_path, command)
    assert result.returncode == 2, result.stdout + result.stderr
    summary = json.loads(prefix.with_suffix(".json").read_text())
    assert any(row["when"] == "collection" and "test_cases.py" in row["nodeid"]
               for row in summary["failed_phase_events"])


def test_full_node_hash_keeps_shared_prefix_active_identities(tmp_path):
    # Component-only ledger vectors; not runtime/source authority evidence.
    import hashlib
    module = _load_watchdog()
    prefix = "same-prefix-" + "x" * 4096
    first, second = prefix + "-one", prefix + "-two"
    rows = [{"event": "configure", "pid": os.getpid(), "session": "own", "monotonic": 0}]
    for node in (first, second):
        rows.append({"event": "start", "pid": os.getpid(), "session": "own", "monotonic": 1,
                     "nodeid": node[:4096], "nodeid_sha256": hashlib.sha256(node.encode()).hexdigest()})
    progress = tmp_path / "vectors.jsonl"
    progress.write_text("".join(json.dumps(row) + "\n" for row in rows))
    summary = module._diagnostics(progress, timed_out=True, interrupted=None, returncode=None,
                                  elapsed=2, controller_pid=os.getpid(), deadline_at=2)
    assert len(summary["active_at_deadline"]) == 2
    assert len({row["nodeid_sha256"] for row in summary["active_at_deadline"]}) == 2
