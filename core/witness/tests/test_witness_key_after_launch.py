"""Witness records whose signing key is first needed after a sandboxed launch.

A launch seals its process, so every case runs in a fresh interpreter with
private folders, and nothing here resets or bypasses that state.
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
import json, os, sys, tempfile, threading, time
from pathlib import Path
import core.sandbox
from core.security import mac_key as mac
from core.witness import Witness, WitnessOutcome, WitnessSource, WitnessStore, provenance
from core.witness.types import compute_bytes_hash

KEY = provenance._key_path()
STORE = WitnessStore(Path(os.environ["CASE_ROOT"]) / "witnesses")
opened = []
sys.addaudithook(lambda event, args: opened.append(1)
                 if event == "open" and str(args[0]).endswith(KEY.name) else None)

def launch(*command, **options):
    folder = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
    return core.sandbox.run(list(command), target=folder, output=folder, block_network=True,
                            restrict_reads=True, capture_output=True, text=True,
                            **options).returncode

def in_thread(work):
    thread = threading.Thread(target=work)
    thread.start()
    thread.join(60)

def attempt(work):
    try:
        return work()
    except BaseException as error:
        return type(error).__name__

def put(data=b"crash"):
    record = Witness(bytes_hash=compute_bytes_hash(data), bytes_len=len(data),
                     source=WitnessSource.FUZZ, observed_outcome=WitnessOutcome.EXIT_SIGNAL)
    STORE.put(record, data)
    return "signed" if STORE.get_witness(record.bytes_hash).provenance_verified else "unsigned"

def report(**facts):
    files = [str(path) for path in STORE.root.rglob("*") if path.is_file()]
    print(json.dumps({**facts, "failed": mac._NORMAL_DENIAL_FAILURE, "files": len(files)}))
'''


@pytest.fixture(params=["config", "no-config"])
def fresh(request, tmp_path):
    """Run a case in a new process. A second one finds the first one's key and store."""
    def run(body, *, key="new"):
        for name in ("case", "data", "config", "data/raptor"):
            (tmp_path / name).mkdir(mode=0o700, exist_ok=True)
        config = tmp_path / "config" / "models.json"
        if request.param == "config":
            config.write_text('{"models": []}')
            config.chmod(0o600)
        if key == "existing":
            path = tmp_path / "data" / "raptor" / "witness-mac.key"
            path.write_bytes(b"K" * 32)
            path.chmod(0o600)
        done = subprocess.run(
            [sys.executable, "-c", _COMMON + textwrap.dedent(body)],
            env={**os.environ, "PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1",
                 "RAPTOR_CONFIG": str(config), "XDG_DATA_HOME": str(tmp_path / "data"),
                 "CASE_ROOT": str(tmp_path / "case")},
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300, check=False)
        assert done.returncode == 0, done.stderr[-3000:]
        return json.loads(done.stdout.splitlines()[-1])
    return run


_TIME_OUT = 'attempt(lambda: launch("/bin/sleep", "30", timeout=1))'
_LATE = {
    "another thread launched last": 'in_thread(lambda: launch("/bin/true"))',
    # Whether its processes are gone is not proven when a clean-up step failed.
    "an unproven time-out": f"""
        from core.sandbox import _spawn
        def fail(*_):
            raise OSError("no")
        real, _spawn._cleanup_stub = _spawn._cleanup_stub, fail
        {_TIME_OUT}
        _spawn._cleanup_stub = real
    """,
}


@pytest.mark.parametrize("key", ["new", "existing"])
@pytest.mark.parametrize("late", _LATE.values(), ids=_LATE)
def test_a_first_use_the_guard_refuses_still_bars_later_launches(fresh, key, late):
    seen = fresh(textwrap.dedent(late) + textwrap.dedent('''
        report(answer=attempt(put), later=attempt(lambda: launch("/bin/true")))
    '''), key=key)
    assert seen == {"answer": "ExistingKeyRefused", "later": "SandboxSetupError",
                    "failed": True, "files": 0}


@pytest.mark.parametrize("key", ["new", "existing"])
def test_a_first_use_after_a_proven_time_out(fresh, key):
    seen = fresh(f'''
        {_TIME_OUT}
        report(answer=attempt(put), later=launch("/bin/true"))
    ''', key=key)
    assert seen == {"answer": "signed", "later": 0, "failed": False, "files": 2}


@pytest.mark.parametrize("late", _LATE.values(), ids=_LATE)
def test_a_key_in_use_before_the_first_launch_is_not_affected(fresh, late):
    seen = fresh("usable = provenance.key_usable()\n" + textwrap.dedent(late) + textwrap.dedent('''
        report(usable=usable, answer=attempt(put), later=launch("/bin/true"))
    '''))
    assert seen == {"usable": True, "answer": "signed", "later": 0, "failed": False, "files": 2}


def test_key_replaced_during_the_run_bars_later_launches(fresh):
    seen = fresh('''
        before = put()
        launch("/bin/true")
        other = KEY.with_name("other")
        other.write_bytes(b"N" * 32)
        other.chmod(0o600)
        in_thread(lambda: launch("/bin/true"))
        other.replace(KEY)
        report(before=before, after=attempt(lambda: put(b"two")),
               later=attempt(lambda: launch("/bin/true")))
    ''')
    assert seen["before"] == "signed" and seen["after"] == "ExistingKeyRefused", seen
    assert seen["later"] == "SandboxSetupError" and seen["failed"] is True, seen


def test_uncertain_state_is_not_reported_as_busy(fresh):
    # Another key in a folder open to others leaves the process uncertain.
    seen = fresh('''
        launch("/bin/true")
        loose = Path(os.environ["CASE_ROOT"]) / "loose"
        loose.mkdir()
        loose.chmod(0o777)
        path = loose / "other-mac.key"
        path.write_bytes(b"O" * 32)
        path.chmod(0o600)
        other = attempt(lambda: mac.load_or_create_key(path, key_len=32, warn=print))
        report(other=other, answer=attempt(put), opened=len(opened))
    ''')
    assert seen == {"other": "ExistingKeyRefused", "answer": "ParentDataExclusionRefused",
                    "opened": 0, "failed": True, "files": 0}


def test_busy_beside_a_live_launch(fresh):
    seen = fresh('''
        live = threading.Thread(target=lambda: launch("/bin/sleep", "3"))
        live.start()
        while mac._NORMAL_DENIAL_ACTIVE is None:
            time.sleep(0.01)
        answer = attempt(put)
        live.join(60)
        report(answer=answer, opened=len(opened), later=launch("/bin/true"), then=attempt(put))
    ''')
    assert seen == {"answer": "KeyBusyRefused", "opened": 0, "later": 0, "then": "signed",
                    "failed": False, "files": 2}


@pytest.mark.parametrize("early", [True, False])
def test_reading_a_record_needs_the_key_in_the_same_way(fresh, early):
    assert fresh("report(first=put())")["first"] == "signed"
    seen = fresh(f'''
        early = {early} and provenance.key_usable()
        in_thread(lambda: launch("/bin/true"))
        read = [w.provenance_verified for w in STORE.list_witnesses()]
        report(read=read, later=attempt(lambda: launch("/bin/true")))
    ''')
    assert seen == {"read": [early], "later": 0 if early else "SandboxSetupError",
                    "failed": not early, "files": 2}


def test_a_signed_record_read_beside_a_live_launch_is_not_verified(fresh):
    assert fresh("report(first=put())")["first"] == "signed"
    seen = fresh('''
        read = lambda: [w.provenance_verified for w in STORE.list_witnesses()]
        live = threading.Thread(target=lambda: launch("/bin/sleep", "3"))
        live.start()
        while mac._NORMAL_DENIAL_ACTIVE is None:
            time.sleep(0.01)
        during = read()
        live.join(60)
        report(during=during, opened=len(opened), later=launch("/bin/true"), then=read())
    ''')
    assert seen == {"during": [False], "opened": 0, "later": 0, "then": [True],
                    "failed": False, "files": 2}


def test_a_signed_record_is_not_verified_in_uncertain_state(fresh):
    assert fresh("report(first=put())")["first"] == "signed"
    seen = fresh('''
        launch("/bin/true")
        loose = Path(os.environ["CASE_ROOT"]) / "loose"
        loose.mkdir()
        loose.chmod(0o777)
        path = loose / "other-mac.key"
        path.write_bytes(b"O" * 32)
        path.chmod(0o600)
        attempt(lambda: mac.load_or_create_key(path, key_len=32, warn=print))
        report(read=[w.provenance_verified for w in STORE.list_witnesses()], opened=len(opened))
    ''')
    assert seen == {"read": [False], "opened": 0, "failed": True, "files": 2}


def test_unusable_key_keeps_the_record_without_a_signature(fresh):
    seen = fresh('''
        KEY.write_bytes(b"K" * 32)
        KEY.chmod(0o644)
        launch("/bin/true")
        report(answer=attempt(put), later=launch("/bin/true"))
    ''')
    assert seen == {"answer": "unsigned", "later": 0, "failed": False, "files": 2}


@pytest.mark.parametrize("work", ["put", "read"])
def test_no_launch_comes_between_the_question_and_the_key(fresh, work):
    # Without one custody around both, a launch by another thread could come
    # first, and the loader's refusal would bar every later launch.
    if work == "read":
        assert fresh("report(first=put())")["first"] == "signed"
    seen = fresh(f'''
        launch("/bin/true")
        asked, other = provenance.refuse_if_busy, []
        class Asked:
            def __init__(self, path):
                self.inner = asked(path)
            def __enter__(self):
                self.inner.__enter__()
                thread = threading.Thread(target=lambda: other.append(launch("/bin/true")))
                thread.start()
                thread.join(2)
                self.waited = thread.is_alive()
                other.append(self.waited)
            def __exit__(self, *error):
                return self.inner.__exit__(*error)
        provenance.refuse_if_busy = Asked
        if {work == "put"}:
            answer = attempt(put)
        else:
            answer = [w.provenance_verified for w in STORE.list_witnesses()]
        time.sleep(1)
        provenance.refuse_if_busy = asked
        report(answer=answer, waited=other[0], later=launch("/bin/true"))
    ''')
    assert seen == {"answer": "signed" if work == "put" else [True], "waited": True,
                    "later": 0, "failed": False, "files": 2}
