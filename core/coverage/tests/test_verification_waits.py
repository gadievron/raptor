"""A genuine signed row stays genuine while the key is busy.

"Not verified" makes readers drop the row: the accounting of a paid review is
then incomplete, or a resume reviews a function again.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")

REPO = Path(__file__).resolve().parents[3]

_COMMON = '''
import fcntl, json, os, subprocess, sys, tempfile, threading, time
from pathlib import Path
import core.sandbox
from core.coverage import journal_mac as journal

binding = journal.audit_log_run_binding("/run")
row = {"a": 1}
token = journal.mint_audit_log_row(row, binding)
verify = lambda token=token: journal.verify_audit_log_row(row, token, binding)
forged = token[:-4] + ("0000" if token[-4:] != "0000" else "1111")
assert verify() and not verify(forged)
LOCK = Path(os.environ["XDG_DATA_HOME"]) / "raptor" / ".journal-mac.lock"

def hold_the_lock(seconds):
    holder = subprocess.Popen([sys.executable, "-c",
        "import fcntl, os, sys, time; fd = os.open(sys.argv[1], os.O_RDONLY); "
        "fcntl.flock(fd, fcntl.LOCK_EX); print('held', flush=True); time.sleep(float(sys.argv[2]))",
        str(LOCK), str(seconds)], stdout=subprocess.PIPE, stdin=subprocess.DEVNULL)
    assert holder.stdout.readline().strip() == b"held"
    return holder
'''


def _fresh(body, tmp_path):
    for name in ("data", "data/raptor", "work"):
        (tmp_path / name).mkdir(mode=0o700)
    config = tmp_path / "models.json"
    config.write_text('{"models": []}')
    config.chmod(0o600)
    tmp_path.chmod(0o700)
    done = subprocess.run(
        [sys.executable, "-c", _COMMON + textwrap.dedent(body)],
        env={**os.environ, "PYTHONPATH": str(REPO), "RAPTOR_DIR": str(REPO),
             "PYTHONDONTWRITEBYTECODE": "1", "RAPTOR_CONFIG": str(config),
             "XDG_DATA_HOME": str(tmp_path / "data"), "WORK": str(tmp_path / "work")},
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=180, check=False)
    assert done.returncode == 0, done.stderr[-3000:]
    return json.loads(done.stdout.splitlines()[-1])


def test_a_row_is_genuine_while_another_process_uses_the_key(tmp_path):
    seen = _fresh('''
        holder = hold_the_lock(2)
        print(json.dumps({"row": verify(), "forged": verify(forged),
                          "minted": bool(journal.mint_audit_log_row({"b": 2}, binding))}))
        holder.wait()
    ''', tmp_path)
    assert seen == {"row": True, "forged": False, "minted": True}


def test_a_row_is_genuine_while_another_thread_runs_a_tool(tmp_path):
    seen = _fresh('''
        started = threading.Event()
        def tool():
            started.set()
            core.sandbox.run(["/bin/sleep", "3"], target=os.environ["WORK"], output=os.environ["WORK"],
                             block_network=True, restrict_reads=True, capture_output=True, text=True)
        worker = threading.Thread(target=tool)
        worker.start()
        started.wait()
        answers, forgeries = [], []
        while worker.is_alive():
            answers.append(verify())
            forgeries.append(verify(forged))
            time.sleep(0.05)
        worker.join()
        print(json.dumps({"rows": sorted(set(answers)), "forged": sorted(set(forgeries))}))
    ''', tmp_path)
    assert seen == {"rows": [True], "forged": [False]}


def test_a_lock_that_stays_busy_still_refuses(tmp_path):
    seen = _fresh('''
        journal._BUSY_LOCK_WAIT_SECONDS = 1.0
        holder = hold_the_lock(60)
        started = time.monotonic()
        print(json.dumps({"row": verify(), "minted": journal.mint_audit_log_row({"b": 2}, binding),
                          "bounded": time.monotonic() - started < 30}))
        holder.kill()
        holder.wait()
    ''', tmp_path)
    assert seen == {"row": False, "minted": None, "bounded": True}


def test_a_stuck_holder_costs_the_whole_wait_only_once(tmp_path):
    seen = _fresh('''
        journal._BUSY_LOCK_WAIT_SECONDS = 3.0
        holder = hold_the_lock(60)
        times = []
        for _ in range(3):
            started = time.monotonic()
            assert not verify()
            times.append(time.monotonic() - started)
        elsewhere = threading.Thread(target=verify)
        elsewhere.start(); elsewhere.join()
        counts = [journal.busy_lock_refusals(this_thread=True), journal.busy_lock_refusals()]
        holder.kill()
        holder.wait()
        print(json.dumps({"first": times[0] >= 3, "later": all(1 <= t < 2.5 for t in times[1:]),
                          "counts": counts, "after": verify(), "stuck": journal._BUSY_LOCK_STUCK}))
    ''', tmp_path)
    assert seen == {"first": True, "later": True, "counts": [3, 4], "after": True, "stuck": False}


def test_the_other_signing_keys_wait_too(tmp_path):
    seen = _fresh('''
        from core.inventory import checklist_frame_mac as checklist
        from core.run import resume_state_provenance as settings
        from core.witness import provenance as witness
        users = {"checklist": lambda: checklist.mint_frame({"files": []}, "/run", "raw"),
                 "settings": lambda: settings._mint({"kind": "cap"}),
                 "witness": lambda: witness.mint({"kind": "w"})}
        answers = {}
        for name, use in users.items():
            assert use(), name
            holder = hold_the_lock(1.5)
            answers[name] = bool(use())
            holder.wait()
        print(json.dumps(answers))
    ''', tmp_path)
    assert seen == {"checklist": True, "settings": True, "witness": True}


def test_any_other_refusal_of_the_lock_is_final(tmp_path):
    seen = _fresh('''
        from core.security import _journal_material_lock as lock
        tries = []
        def refused(fd):
            tries.append(1)
            raise lock.JournalMaterialLockRefused("another identity")
        lock._try_lock = refused
        print(json.dumps({"row": verify(), "minted": journal.mint_audit_log_row({"b": 2}, binding),
                          "tries": len(tries), "busy": journal.busy_lock_refusals()}))
    ''', tmp_path)
    assert seen == {"row": False, "minted": None, "tries": 2, "busy": 0}


def test_the_log_and_the_report_tell_unchecked_rows_from_false_ones(tmp_path):
    seen = _fresh('''
        from core.audit import record, report
        from core.audit.review_availability import SIGNING_KEY_KEPT_BUSY
        run = Path(os.environ["WORK"])
        journal._BUSY_LOCK_WAIT_SECONDS = 1.0
        for n in range(2):
            record.append_audit_log(run, {"action": "x", "n": n})
        lines = []
        record.logger.warning = lambda text, *args: lines.append(text % args)
        def read():
            lines.clear()
            kept = len(record.load_verified_audit_log(run))
            told = sum("could not be checked" in line for line in lines)
            return [kept, told]
        def reported():
            return SIGNING_KEY_KEPT_BUSY in report.generate_report(run)["completeness"].get("missing", [])
        with open(run / ".audit-log.jsonl", "a") as log:
            log.write(json.dumps({"action": "forged", journal.TOKEN_KEY: forged}) + "\\n")
        before = [*read(), reported()]
        holder = hold_the_lock(60)
        busy = read()
        holder.kill()
        holder.wait()
        print(json.dumps({"forged only": before, "key in use": [*busy, reported()]}))
    ''', tmp_path)
    assert seen == {"forged only": [2, 0, False], "key in use": [0, 1, True]}


def test_a_thread_that_was_paused_with_the_lock_tries_again(tmp_path):
    seen = _fresh('''
        from types import SimpleNamespace
        from core.security import _journal_material_lock as lock
        real_lock, late = lock._try_lock, []
        def paused_after(fd):
            answer = real_lock(fd)
            late.append(1.0 if not late else 0.0)
            return answer
        lock._try_lock = paused_after
        lock.time = SimpleNamespace(sleep=time.sleep, monotonic=lambda: time.monotonic() + sum(late))
        print(json.dumps({"row": verify(), "attempts": len(late)}))
    ''', tmp_path)
    assert seen == {"row": True, "attempts": 2}


def test_a_failure_during_the_work_is_not_repeated(tmp_path):
    seen = _fresh('''
        calls = []
        def work():
            calls.append(1)
            raise OSError("not a busy lock")
        try:
            journal._when_lock_is_free(work)
        except OSError as error:
            print(json.dumps({"calls": len(calls), "error": str(error)}))
    ''', tmp_path)
    assert seen == {"calls": 1, "error": "not a busy lock"}
