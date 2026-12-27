"""Protected launches from more than one thread.

Launch protection seals the process that uses it, so every case runs in a
fresh interpreter. Nothing here resets or bypasses that state.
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
import core.sandbox
from core.security import mac_key as mac, _journal_child_descriptors as descriptors

def launch(*command, **options):
    folder = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
    return core.sandbox.run(list(command), target=folder, output=folder,
                            block_network=True, restrict_reads=True,
                            capture_output=True, text=True, **options)

def attempt(*command, **options):
    try:
        return launch(*command, **options).returncode
    except BaseException as error:
        parts = []
        while error is not None:
            parts.append(f"{type(error).__name__}: {error}")
            error = error.__cause__ or error.__context__
        return " <- ".join(parts)

def in_thread(work):
    box = []
    thread = threading.Thread(target=lambda: box.append(work()))
    thread.start()
    return thread, box

def finish(started):
    for thread, _ in started:
        thread.join(60)
        assert not thread.is_alive()
    return [box[0] for _, box in started]

def custody_is_clean():
    assert mac._NORMAL_DENIAL_FAILURE is False and descriptors._UNCERTAIN is False
    assert mac._NORMAL_DENIAL_ACTIVE is None
'''


@pytest.fixture(params=["config", "no-config"])
def config(request, tmp_path):
    folder = tmp_path / "config"
    folder.mkdir(mode=0o700)
    path = folder / "models.json"
    if request.param == "config":
        path.write_text('{"models": [], "note": "synthetic-config-marker"}')
        path.chmod(0o600)
    return path


def _fresh(body, tmp_path, config):
    root = tmp_path / "case"
    root.mkdir()
    env = {**os.environ, "PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1",
           "RAPTOR_CONFIG": str(config), "CASE_ROOT": str(root)}
    done = subprocess.run([sys.executable, "-c", _COMMON + textwrap.dedent(body)],
                          env=env, stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-3000:]
    return json.loads(done.stdout.splitlines()[-1])


def test_threads_one_after_another(tmp_path, config):
    # An idle thread stays alive so that the next one cannot reuse its number.
    assert _fresh('''
        done = threading.Event()
        results = []
        for _ in range(3):
            ready = threading.Event()
            def work():
                results.append(attempt("/bin/true"))
                ready.set()
                done.wait(60)
            threading.Thread(target=work, daemon=True).start()
            assert ready.wait(60)
        done.set()
        custody_is_clean()
        print(json.dumps(results))
    ''', tmp_path, config) == [0, 0, 0]


def test_main_thread_then_worker_then_main(tmp_path, config):
    assert _fresh('''
        results = [attempt("/bin/true")]
        results += finish([in_thread(lambda: attempt("/bin/true"))])
        results.append(attempt("/bin/true"))
        custody_is_clean()
        print(json.dumps(results))
    ''', tmp_path, config) == [0, 0, 0]


def test_launches_that_meet_leave_the_process_usable(tmp_path, config):
    # They take turns or, if they meet just before the lock, one is refused.
    # Either way the process is not poisoned.
    met, later = _fresh('''
        attempt("/bin/true")
        gate = threading.Barrier(4)
        def work():
            gate.wait(60)
            return attempt("/bin/sleep", "0.5")
        met = finish([in_thread(work) for _ in range(4)])
        custody_is_clean()
        print(json.dumps([met, attempt("/bin/true")]))
    ''', tmp_path, config)
    refusal = "complete-lifetime normal key launch epoch required"
    assert 0 in met and all(result == 0 or refusal in result for result in met), met
    assert later == 0


def test_other_threads_need_the_launch_lock_and_never_own_a_foreign_token(tmp_path, config):
    assert _fresh('''
        import asyncio
        from core.security._journal_child_descriptors import DescriptorCustodyRefused
        folder = os.environ["CASE_ROOT"]
        with mac._NORMAL_DENIAL_LOCK:
            scope = mac._original_process_metadata_scope()
        token = scope.open(folder, os.O_RDONLY)
        def refused(action, *arguments):
            try:
                action(*arguments)
            except DescriptorCustodyRefused:
                return True
            return False
        actions = [(scope.adopt, token), (scope.close, token),
                   (scope.begin_original_close, token), (scope.flush_unadopted,), (scope.retire,)]
        def foreign(locked):
            if not locked:
                return [refused(scope.require_active)] + [refused(*action) for action in actions]
            with mac._NORMAL_DENIAL_LOCK:
                scope.require_active()
                return [refused(*action) for action in actions]
        results = sum(finish([in_thread(lambda: foreign(False)), in_thread(lambda: foreign(True))]), [])
        async def from_task():
            with mac._NORMAL_DENIAL_LOCK:
                return [refused(scope.require_active)]
        results += finish([in_thread(lambda: asyncio.run(from_task()))])[0]
        os.fstat(token.fd)
        assert token.state == "open" and scope in descriptors._ACTIVE
        scope.close(token)
        custody_is_clean()
        print(json.dumps(results))
    ''', tmp_path, config) == [True] * 12


def test_a_token_opened_in_a_task_stays_with_that_task(tmp_path, config):
    assert _fresh('''
        import asyncio
        folder = os.environ["CASE_ROOT"]
        async def install():
            with mac._NORMAL_DENIAL_LOCK:
                scope = mac._original_process_metadata_scope()
                return scope, scope.open(folder, os.O_RDONLY)
        scope, token = asyncio.run(install())
        results = []
        with mac._NORMAL_DENIAL_LOCK:
            scope.require_active()
            for action in (scope.adopt, scope.close, scope.begin_original_close):
                try:
                    action(token)
                    results.append("allowed")
                except descriptors.DescriptorCustodyRefused as error:
                    results.append(str(error))
        assert token.state == "open"
        print(json.dumps(results))
    ''', tmp_path, config) == ["original descriptor token owner required"] * 3


def test_a_fork_child_is_not_admitted_by_its_copy_of_the_lock(tmp_path, config):
    assert _fresh('''
        def work():
            with mac._NORMAL_DENIAL_LOCK:
                child = os.fork()
                if child == 0:
                    try:
                        assert mac._NORMAL_DENIAL_LOCK._is_owned()
                        scope.require_cleanup_owner()
                    except descriptors.DescriptorCustodyRefused:
                        os._exit(7)
                    except BaseException:
                        os._exit(9)
                    os._exit(8)
                return os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
        with mac._NORMAL_DENIAL_LOCK:
            scope = mac._original_process_metadata_scope()
        print(json.dumps(finish([in_thread(work)])))
    ''', tmp_path, config) == [7]


def test_the_installer_cannot_sweep_another_threads_new_descriptor(tmp_path, config):
    refused, state, usable, faults, closed = _fresh('''
        folder = os.environ["CASE_ROOT"]
        with mac._NORMAL_DENIAL_LOCK:
            scope = mac._original_process_metadata_scope()
        opened, swept, tokens = threading.Event(), threading.Event(), []
        def work():
            with mac._NORMAL_DENIAL_LOCK:
                token = scope.open(folder, os.O_RDONLY)
                tokens.append(token)
                opened.set()
                assert swept.wait(60)
                usable = os.path.samestat(os.fstat(token.fd), os.stat(folder))
                scope.adopt(token)
                scope.begin_original_close(token)
                os.close(token.fd)
                scope.finish_original_close(token)
                return usable
        started = in_thread(work)
        assert opened.wait(60)
        refused = []
        for sweep in (scope.flush_unadopted, scope.retire):
            try:
                refused.append(repr(sweep()))
            except descriptors.DescriptorCustodyRefused as error:
                refused.append(str(error))
        state = [tokens[0].state, tokens[0].close_attempted, scope.closed]
        swept.set()
        usable = finish([started])[0]
        custody_is_clean()
        # Nothing of another owner is open now, so the installer may retire it.
        print(json.dumps([refused, state, usable, scope.retire(), scope.closed]))
    ''', tmp_path, config)
    assert refused == ["original descriptor token owner required"] * 2
    assert state == ["open", False, False] and usable
    assert faults == [] and closed


def test_fixture_cleanup_leaves_a_workers_key_alone(tmp_path, config):
    # The test helper retires only what its own thread opened.
    assert _fresh('''
        from core.coverage import journal_mac
        from core.llm import cache_integrity
        from core.testing.key_metadata import _healthy_test_key_metadata
        data = os.environ["XDG_DATA_HOME"] = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
        with _healthy_test_key_metadata(data):
            assert journal_mac.mint_row({"row": 1})
            assert finish([in_thread(cache_integrity.key_usable)]) == [True]
            before = dict(mac._NORMAL_DENIAL_RECORDS)
        scope = mac._NORMAL_METADATA_SCOPE
        custody_is_clean()
        print(json.dumps([
            len(before), mac._NORMAL_DENIAL_RECORDS == before,
            scope is not None and not scope.closed and scope in descriptors._ACTIVE,
            all(record["child_token"].state == "open"
                for owner in before.values() for record in owner.records)]))
    ''', tmp_path, config) == [2, True, True, True]
