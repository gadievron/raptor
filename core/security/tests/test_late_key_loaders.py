"""Purpose keys first needed after a guarded launch.

These loaders share one helper with the CodeQL cache key, whose tests are in
packages/codeql/tests/test_cache_key_after_launch.py. A launch seals its
process, so every case runs in a fresh interpreter with real sandboxed
children, and nothing here resets or bypasses that state.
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

LOADERS = {
    "checkpoint": ("core.audit.sweep_checkpoint", "_mac_key_path", "_usable_mac_key"),
    "scorecard": ("core.llm.scorecard.integrity", "_key_path", "_load_or_create_key"),
    "verdict": ("core.run.verdict_mac", "_key_path", "_load_or_create_key"),
}

_COMMON = '''
import importlib, json, os, subprocess, sys, tempfile, threading, time
from pathlib import Path
import core.sandbox
from core.security import mac_key as mac

module, path_name, load_name = json.loads(os.environ["CASE_LOADER"])
module = importlib.import_module(module)
KEY = getattr(module, path_name)()

def load():
    key = getattr(module, load_name)()
    return key is not None and key == KEY.read_bytes()

def launch(*command, **options):
    folder = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
    settings = dict(target=folder, output=folder, block_network=True,
                    restrict_reads=True, capture_output=True, text=True)
    settings.update(options)
    return core.sandbox.run(list(command), **settings)

def attempt(work):
    try:
        return work()
    except BaseException as error:
        return f"{type(error).__name__}: {error}"

def on_thread(work):
    box = []
    thread = threading.Thread(target=lambda: box.append(attempt(work)))
    thread.start(); thread.join(60)
    assert not thread.is_alive()
    return box[0]

def while_live(work):
    """Run *work* on a second thread while the main thread has a live child."""
    box = []
    def wait():
        while mac._NORMAL_DENIAL_ACTIVE is None:
            time.sleep(0.01)
        time.sleep(0.5)
        started = time.monotonic()
        box.extend([attempt(work), time.monotonic() - started > 1])
    thread = threading.Thread(target=wait)
    thread.start()
    assert launch("/bin/sleep", "3").returncode == 0
    thread.join(60)
    assert not thread.is_alive()
    return box

def report(**facts):
    facts["size"] = KEY.stat().st_size if KEY.exists() else None
    print(json.dumps(facts))
'''


@pytest.fixture(params=LOADERS)
def fresh(request, tmp_path):
    def run(body, *, config=True, key=None):
        root, data, settings = (tmp_path / name for name in ("case", "data", "config"))
        for folder in (root, data, settings, data / "raptor"):
            folder.mkdir(mode=0o700)
        if config:
            path = settings / "models.json"
            path.write_text('{"models": []}')
            path.chmod(0o600)
        env = {**os.environ, "PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1",
               "RAPTOR_CONFIG": str(settings / "models.json"), "RAPTOR_DIR": str(REPO),
               "XDG_DATA_HOME": str(data), "CASE_ROOT": str(root),
               "CASE_LOADER": json.dumps(LOADERS[request.param])}
        setup = "" if key is None else f"KEY.write_bytes({key!r}); KEY.chmod(0o600)\n"
        done = subprocess.run(
            [sys.executable, "-c", _COMMON + setup + textwrap.dedent(body)], env=env,
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, check=False)
        assert done.returncode == 0, done.stderr[-3000:]
        return json.loads(done.stdout.splitlines()[-1])
    return run


KEYS = pytest.mark.parametrize("key", [None, b"K" * 32], ids=["new-key", "existing-key"])


@KEYS
@pytest.mark.parametrize("config", [True, False], ids=["config", "no-config"])
def test_key_loads_after_a_finished_launch(fresh, config, key):
    seen = fresh('''
        first = launch("/bin/true").returncode
        report(first=first, loaded=load(), later=launch("/bin/true").returncode, again=load())
    ''', config=config, key=key)
    assert seen == {"first": 0, "loaded": True, "later": 0, "again": True, "size": 32}


def test_later_child_cannot_read_the_new_key(fresh):
    seen = fresh('''
        assert launch("/bin/true").returncode == 0
        assert load()
        leaked = KEY.read_bytes().hex()
        probe = ("/bin/sh", "-c", 'echo ran; od -An -tx1 "$0"', str(KEY))
        flat = lambda text: "".join(str(text).split())
        plain = launch(*probe).stdout
        granted = attempt(lambda: launch(*probe, readable_paths=[str(KEY.parent)]).stdout)
        report(ran="ran" in plain, plain=leaked in flat(plain), granted=leaked in flat(granted))
    ''')
    assert (seen["ran"], seen["plain"], seen["granted"]) == (True, False, False)


UNCERTAIN = {
    "timeout": '''
        try:
            launch("/bin/sleep", "30", timeout=1)
        except subprocess.TimeoutExpired:
            pass
        assert launch("/bin/true").returncode == 0
    ''',
    "another-thread": '''
        assert on_thread(lambda: launch("/bin/true").returncode) == 0
    ''',
    "no-namespace": '''
        assert launch("/bin/true").returncode == 0
        core.sandbox.run(["/bin/true"], profile="none", capture_output=True)
    ''',
    "network-proxy": '''
        assert launch("/bin/true", block_network=False, use_egress_proxy=True,
                      proxy_hosts=["example.invalid"]).returncode == 0
        assert launch("/bin/true").returncode == 0
    ''',
}


@KEYS
@pytest.mark.parametrize("history", UNCERTAIN)
def test_uncertain_history_still_refuses(fresh, history, key):
    seen = fresh(textwrap.dedent(UNCERTAIN[history]) + "report(outcome=attempt(load))\n",
                 config=False, key=key)
    assert "Refused: " in str(seen["outcome"]), seen
    assert seen["size"] == (None if key is None else 32)


@KEYS
def test_unregistered_key_refuses_beside_a_live_child(fresh, key):
    # The refusal must not stop later launches or audit rows.
    seen = fresh('''
        outcome, waited = while_live(load)
        report(outcome=outcome, waited=waited, failed=mac._NORMAL_DENIAL_FAILURE,
               later=launch("/bin/true").returncode, after=load())
    ''', key=key)
    assert "Refused: " in str(seen["outcome"]) and seen["waited"] is False, seen
    assert (seen["failed"], seen["later"], seen["after"]) == (False, 0, True)


def test_descendant_is_dead_before_the_key_loads(fresh):
    # The kernel kills the whole PID namespace before its first process is
    # reported finished; the check waits for that report, not for the child.
    seen = fresh('''
        def alive():
            count = 0
            for entry in Path("/proc").glob("[0-9]*/cmdline"):
                try:
                    count += entry.read_bytes() == b"sleep\\0" b"54321.25\\0"
                except OSError:
                    pass
            return count
        control = subprocess.Popen(["sleep", "54321.25"])
        time.sleep(0.5)
        assert alive() == 1
        control.kill(); control.wait()
        during, real = [], mac.load_or_create_key
        mac.load_or_create_key = lambda *a, **k: (during.append(alive()), real(*a, **k))[1]
        done = launch("/bin/sh", "-c", "setsid sleep 54321.25 >/dev/null 2>&1 & sleep 0.5; "
                      "kill -0 $! && echo up")
        report(started=done.stdout == "up\\n", loaded=load(), during=during)
    ''')
    assert (seen["started"], seen["during"], seen["loaded"]) == (True, [0], True)


def test_surviving_descendant_still_refuses(fresh):
    seen = fresh('''
        assert launch("/bin/true").returncode == 0
        pid_file = Path(os.environ["CASE_ROOT"]) / "pid"
        core.sandbox.run(
            ["/bin/sh", "-c", 'setsid sleep 60 >/dev/null 2>&1 & echo $! > "$0"', str(pid_file)],
            disabled=True, capture_output=True)
        survivor = int(pid_file.read_text())
        os.kill(survivor, 0)
        outcome = attempt(load)
        os.kill(survivor, 9)  # Still there after the refusal.
        report(outcome=outcome)
    ''', config=False)
    assert "Refused: " in str(seen["outcome"]) and seen["size"] is None, seen


def test_launch_waits_until_the_key_is_registered(fresh):
    # The launch starts while the loader is between its check and the key
    # file. It may begin only once the key is registered and excluded.
    seen = fresh('''
        assert launch("/bin/true").returncode == 0
        order, threads = [], []
        real_load, real_epoch = mac.load_or_create_key, mac._NormalKeyLaunchEpoch
        class Epoch(real_epoch):
            def __init__(self, *args):
                super().__init__(*args)
                order.append("launch")
        mac._NormalKeyLaunchEpoch = Epoch
        def slow(*args, **options):
            thread = threading.Thread(target=lambda: attempt(lambda: launch("/bin/true")))
            thread.start(); threads.append(thread)
            time.sleep(1)
            key = real_load(*args, **options)
            order.append("key")
            return key
        mac.load_or_create_key = slow
        loaded = load()
        threads[0].join(60)
        report(loaded=loaded, order=order[:1], ended=not threads[0].is_alive())
    ''', config=False)
    assert (seen["loaded"], seen["order"], seen["ended"]) == (True, ["key"], True)


def test_failed_creation_leaves_no_file_and_no_later_launch(fresh):
    # An uncertain registration stays sticky, as for every other key.
    seen = fresh('''
        assert launch("/bin/true").returncode == 0
        real = mac._NormalKeyDenialRecord.pin
        def pin(self, path, fd):
            assert KEY.stat().st_size == 0  # Registered before any key byte.
            raise mac.ExistingKeyRefused("cannot pin")
        mac._NormalKeyDenialRecord.pin = pin
        first = attempt(load)
        mac._NormalKeyDenialRecord.pin = real
        report(first=first, failed=mac._NORMAL_DENIAL_FAILURE,
               later=attempt(lambda: launch("/bin/true").returncode))
    ''')
    assert "cannot pin" in seen["first"] and seen["size"] is None, seen
    assert seen["failed"] is True and seen["later"] != 0


def test_registered_key_stays_usable_beside_a_live_child(fresh):
    seen = fresh('''
        assert load()
        outcome, waited = while_live(load)
        report(outcome=outcome, waited=waited, later=launch("/bin/true").returncode)
    ''')
    assert (seen["outcome"], seen["waited"], seen["later"]) == (True, True, 0)


def test_unregistered_key_refuses_while_the_first_launch_prepares(fresh):
    seen = fresh('''
        original, box = mac._normal_register_models_configuration, []
        def pause(**options):
            if not box:
                assert mac._NORMAL_DENIAL_PREPARING and not mac._NORMAL_DENIAL_SEALED
                box.append(on_thread(load))
            return original(**options)
        mac._normal_register_models_configuration = pause
        first = launch("/bin/true").returncode
        report(outcome=box[0], first=first, failed=mac._NORMAL_DENIAL_FAILURE,
               later=launch("/bin/true").returncode)
    ''')
    assert "Refused: " in str(seen["outcome"]) and seen["size"] is None, seen
    assert (seen["first"], seen["failed"], seen["later"]) == (0, False, 0)


@pytest.mark.parametrize("fresh", ["scorecard"], indirect=True)
def test_a_passing_refusal_does_not_quarantine_the_scorecard(fresh):
    # A refusal can end with another thread's launch. "Could not check" must
    # not be read as "forged" because the next question is answered.
    seen = fresh('''
        from core.llm.scorecard.scorecard import ModelScorecard
        path = Path(os.environ["CASE_ROOT"]) / "scorecard.json"
        def use():
            ModelScorecard(path).register_uses([{"decision_class": "audit:test", "model": "m"}])
            return "written"
        assert use() == "written"
        before = path.read_bytes()
        real, calls = module._load_or_create_key, []
        def refused_once():
            calls.append(1)
            if len(calls) == 1:
                raise mac.ParentDataExclusionRefused("a launch is live")
            return real()
        module._load_or_create_key = refused_once
        first = attempt(use)
        kept = path.read_bytes() == before
        report(first=first, kept=kept, second=attempt(use),
               aside=[p.name for p in path.parent.glob("*.unverified")])
    ''')
    assert "Refused: " in seen["first"] and seen["kept"], seen
    assert (seen["second"], seen["aside"]) == ("written", [])
