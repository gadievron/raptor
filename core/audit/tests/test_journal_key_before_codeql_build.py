"""An audit prepares its journal key before the background CodeQL build.

The build launches its child from another thread; a key not used before is
then refused on the main thread, which signs the first journal row. The real
command runs here, from argument parsing to the pipeline call. Only two parts
are replaced: the CodeQL build, by a real sandboxed child on a real background
thread, and the pipeline, by the first journal write it makes.
"""

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

# Every case starts several real programs in a row.
pytestmark = [pytest.mark.wall_budget(30),
              pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")]

REPO = Path(__file__).resolve().parents[3]

CASE = '''
import argparse, importlib.machinery, importlib.util, json, os, sys, tempfile, threading, time
from concurrent.futures import Future
from pathlib import Path

repo, target, mode, *outs = sys.argv[1:]
loader = importlib.machinery.SourceFileLoader("raptor_audit", repo + "/libexec/raptor-audit")
script = importlib.util.module_from_spec(importlib.util.spec_from_loader("raptor_audit", loader))
loader.exec_module(script)

import core.sandbox
from core.audit import attempt_reservations, codeql_provision, pipeline
from core.coverage import journal_mac
from core.security import mac_key
from core.witness import provenance as other  # A key no audit loads early.

KEY = journal_mac._key_path()
steps = []
note = lambda name, value: steps.append([threading.current_thread().name, name, value])

def attempt(work):
    try:
        return work()
    except BaseException as error:  # Sandbox refusals are not Exceptions.
        return f"{type(error).__name__}: {error}"

def registered():
    if not KEY.exists():
        return False
    return mac_key._retained_fd_identity(KEY.stat()) in mac_key._NORMAL_DENIAL_RECORDS

def build(target_path, *, out_dir=None, traced_build=None):
    note("build", [registered(), mac_key._NORMAL_DENIAL_SEALED])
    owner = threading.current_thread().name
    started = threading.Event()
    def child():
        folder = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
        seconds = "4" if mode == "during" else "0"
        script = 'echo ran; od -An -tx1 "$0"; sleep "$1"'
        options = dict(target=folder, output=folder, block_network=True,
                       restrict_reads=True, capture_output=True, text=True)
        started.set()
        texts = [attempt(lambda: core.sandbox.run(
            ["/bin/sh", "-c", script, str(KEY), seconds], **options, **extra).stdout)
            for extra in ({}, {"readable_paths": [str(KEY.parent)]})]
        secret = KEY.read_bytes().hex() if KEY.exists() else "no key"
        flat = ["".join(text.split()) for text in texts]
        steps.append([owner, "child", ["ran" in flat[0], any(secret in text for text in flat)]])
    thread = threading.Thread(target=child)
    thread.start()
    started.wait(60)
    if mode == "during":
        while mac_key._NORMAL_DENIAL_ACTIVE is None:
            time.sleep(0.01)
    else:
        thread.join(120)
    result = codeql_provision.CodeqlProvision()
    result.build_future = Future()
    result.build_future.set_result([])
    return result

def first_row(opts):
    if mode in ("during", "after"):
        note("live", mac_key._NORMAL_DENIAL_ACTIVE is not None)
        note("other", str(attempt(other._load_or_create_key)))
        raise RuntimeError("stop")
    store = attempt_reservations.AttemptReservations(opts.out_dir, resume=False)
    note("row", store.gap)
    raise RuntimeError("reached the first journal row")

codeql_provision.provision_codeql_dbs = build
pipeline.run_audit_pipeline = first_row
real_key = journal_mac.key_usable
def prepare():
    if mode == "refused":
        raise mac_key.ExistingKeyRefused("journal key refused for this test")
    if mode == "threads":
        time.sleep(1 if threading.current_thread().name == "audit-0" else 0)
    usable = real_key()
    note("prepared", usable)
    return usable
journal_mac.key_usable = prepare

real_parse, local = argparse.ArgumentParser.parse_args, threading.local()
argparse.ArgumentParser.parse_args = lambda self, args=None, namespace=None: real_parse(
    self, local.argv if args is None else args, namespace)
codes = {}
def audit(out):
    local.argv = ["run", target, "--out", out, "--max-cost", "1"]
    codes[threading.current_thread().name] = attempt(script.main)
if mode == "threads":
    threads = [threading.Thread(target=audit, args=(out,), name=f"audit-{i}")
               for i, out in enumerate(outs)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(200)
else:
    audit(outs[0])
print(json.dumps([codes, steps]))
'''


def _setup(tmp_path):
    root, data, target = (tmp_path / name for name in ("case", "data", "target"))
    for folder in (root, data, data / "raptor", target):
        folder.mkdir(mode=0o700)
    (target / "a.c").write_text("int read_value(int *p) {\n    return *p;\n}\n")
    models = tmp_path / "models.json"
    models.write_text('{"models": []}')
    models.chmod(0o600)
    return {**os.environ, "PYTHONPATH": str(REPO), "RAPTOR_DIR": str(REPO),
            "PYTHONDONTWRITEBYTECODE": "1", "RAPTOR_CONFIG": str(models),
            "XDG_DATA_HOME": str(data), "CASE_ROOT": str(root)}


def _start(tmp_path, env, mode, outs=("out",)):
    return subprocess.Popen(
        [sys.executable, "-c", CASE, str(REPO), str(tmp_path / "target"), mode,
         *(str(tmp_path / out) for out in outs)],
        env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True)


def _finish(process):
    stdout, stderr = process.communicate(timeout=300)
    assert process.returncode == 0, stderr[-3000:]
    codes, steps = json.loads(stdout.splitlines()[-1])
    return codes, steps, stderr


def _facts(steps, thread="MainThread"):
    return {name: value for owner, name, value in steps if owner == thread}


def test_key_is_prepared_and_protected_before_the_build(tmp_path):
    codes, steps, stderr = _finish(_start(tmp_path, _setup(tmp_path), "row"))
    facts = _facts(steps)
    assert facts["build"] == [True, False], stderr[-2000:]  # Registered; nothing launched yet.
    assert facts["child"] == [True, False]  # It ran, and never saw the key.
    assert facts["row"] is None, (facts, stderr[-2000:])
    assert codes == {"MainThread": 1} and "reached the first journal row" in stderr


@pytest.mark.parametrize("mode", ["during", "after"])
def test_another_new_key_is_still_refused(tmp_path, mode):
    env = _setup(tmp_path)
    _codes, steps, stderr = _finish(_start(tmp_path, env, mode))
    facts = _facts(steps)
    assert facts["live"] is (mode == "during"), stderr[-2000:]
    assert "Refused: " in str(facts["other"]), facts


@pytest.mark.parametrize("mode", ["refused", "unusable"])
def test_failed_preparation_stops_the_audit_before_the_build(tmp_path, mode):
    env = _setup(tmp_path)
    if mode == "unusable":
        path = tmp_path / "data" / "raptor" / "journal-mac.key"
        path.write_bytes(b"K" * 32)
        path.chmod(0o644)
    codes, steps, stderr = _finish(_start(tmp_path, env, mode))
    assert codes == {"MainThread": 1}
    assert "build" not in _facts(steps) and "row" not in _facts(steps)
    reason = ("journal key refused for this test" if mode == "refused"
              else "the audit journal key cannot be used")
    assert f"error: audit pipeline failed: {reason}" in stderr


@pytest.mark.parametrize(("name", "change"), [("data/raptor", "700"), ("data", "go-w")])
def test_a_key_folder_open_to_others_is_named_with_the_command(tmp_path, name, change):
    env = _setup(tmp_path)
    folder = tmp_path / name
    folder.chmod(0o775)
    _codes, _steps, stderr = _finish(_start(tmp_path, env, "row"))
    assert (f"cannot use the key that signs resume settings: {folder} is open to other users "
            f"(mode 0775). Run: chmod {change} {folder}, then start RAPTOR again") in stderr
    assert folder.stat().st_mode & 0o777 == 0o775


def _never_built_unprepared(steps, thread):
    names = [name for owner, name, _value in steps if owner == thread]
    assert "build" in names
    assert _facts(steps, thread)["prepared"] is True
    assert names.index("prepared") < names.index("build")
    assert _facts(steps, thread)["build"][0] is True


def test_two_audits_in_one_process_prepare_before_their_builds(tmp_path):
    _codes, steps, stderr = _finish(_start(tmp_path, _setup(tmp_path), "threads", ("one", "two")))
    built = [owner for owner, name, _value in steps if name == "build"]
    assert built, stderr[-2000:]
    for thread in built:  # The other may be refused beside a live child.
        _never_built_unprepared(steps, thread)
    assert not any(value[1] for _owner, name, value in steps if name == "child")


def test_two_audit_processes_prepare_before_their_builds(tmp_path):
    env = _setup(tmp_path)
    audits = [_start(tmp_path, env, "row", (out,)) for out in ("one", "two")]
    for audit in audits:
        _codes, steps, stderr = _finish(audit)
        _never_built_unprepared(steps, "MainThread")
        assert _facts(steps)["row"] is None, stderr[-2000:]
        assert _facts(steps)["child"] == [True, False]
