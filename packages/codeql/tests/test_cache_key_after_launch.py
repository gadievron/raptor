"""The CodeQL cache key, first needed after a guarded launch.

`codeql database create` is a guarded launch and the cache entry is signed
right after it. The key may load there only when the existing retirement
check accepts the whole launch history. A launch seals its process, so every
case runs in a fresh interpreter with real sandboxed children, and nothing
here resets or bypasses that state.

Cases marked ``requires_mount`` need a launch that succeeds beside a config, or
one whose end its PID namespace proves. A host without namespaces refuses the
launch or the key: core/sandbox/tests/test_key_refusal_without_mount_namespace.py
checks the first, test_uncertain_history_still_refuses here the second.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest

from core.sandbox.tests.capability import requires_mount

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")

REPO = Path(__file__).resolve().parents[3]

_COMMON = '''
import json, os, subprocess, sys, tempfile, threading, time
from pathlib import Path
import core.sandbox
from core.security import mac_key as mac
from packages.codeql import cache_integrity as cache

KEY = cache._key_path()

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

def stamp():
    return cache.stamp("slot/python", {"success": True})

def report(**facts):
    facts["key_files"] = {p.name: p.stat().st_size for p in KEY.parent.glob("*.key")}
    print(json.dumps(facts))
'''


def _fresh(body, tmp_path, *, config=True, key=None):
    root, data, settings = (tmp_path / name for name in ("case", "data", "config"))
    for folder in (root, data, settings, data / "raptor"):
        folder.mkdir(mode=0o700)
    if config:
        path = settings / "models.json"
        path.write_text('{"models": []}')
        path.chmod(0o600)
    if key is not None:
        path = data / "raptor" / "codeql-cache-mac.key"
        path.write_bytes(key)
        path.chmod(0o600)
    env = {**os.environ, "PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1",
           "RAPTOR_CONFIG": str(settings / "models.json"),
           "XDG_DATA_HOME": str(data), "CASE_ROOT": str(root)}
    done = subprocess.run([sys.executable, "-c", _COMMON + textwrap.dedent(body)],
                          env=env, stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-3000:]
    return json.loads(done.stdout.splitlines()[-1])


@requires_mount
@pytest.mark.parametrize("config", [True, False], ids=["config", "no-config"])
@pytest.mark.parametrize("key", [None, b"K" * 32], ids=["new-key", "existing-key"])
def test_key_loads_after_a_finished_launch(tmp_path, config, key):
    seen = _fresh('''
        assert launch("/bin/true").returncode == 0
        entry = stamp()
        token = cache.extract_token(entry)
        forged = {**entry, "success": False}
        report(token=len(token or ""), good=cache.verify_entry("slot/python", entry),
               forged=cache.verify_entry("slot/python", forged),
               other_slot=cache.verify_entry("slot/cpp", entry))
    ''', tmp_path, config=config, key=key)
    assert seen == {"token": 64, "good": True, "forged": False, "other_slot": False,
                    "key_files": {"codeql-cache-mac.key": 32}}


@requires_mount
def test_failed_child_does_not_block_the_key(tmp_path):
    seen = _fresh('''
        assert launch("/bin/false").returncode == 1
        report(token=len(cache.extract_token(stamp()) or ""))
    ''', tmp_path)
    assert seen["token"] == 64


@requires_mount
def test_later_child_cannot_read_the_new_key(tmp_path):
    seen = _fresh('''
        assert launch("/bin/true").returncode == 0
        stamp()
        secret = KEY.read_bytes()
        probe = ("/bin/sh", "-c", 'echo ran; od -An -tx1 "$0"', str(KEY))
        plain = launch(*probe)
        granted = attempt(lambda: launch(*probe, readable_paths=[str(KEY.parent)]).stdout)
        leaked = secret.hex()
        flat = lambda text: "".join(text.split())
        report(plain_ran="ran" in plain.stdout, plain=leaked in flat(plain.stdout),
               granted=leaked in flat(granted))
    ''', tmp_path)
    assert (seen["plain_ran"], seen["plain"], seen["granted"]) == (True, False, False)


@requires_mount
def test_detached_descendant_is_dead_before_the_key_loads(tmp_path):
    # The kernel kills the whole PID namespace before its first process is
    # reported finished; the check waits for that report, not for the child.
    seen = _fresh('''
        # Unique, so another run of this test on the machine is not counted.
        wait = f"54321.{int.from_bytes(os.urandom(6))}"
        def alive():
            count = 0
            for entry in Path("/proc").glob("[0-9]*/cmdline"):
                try:
                    count += entry.read_bytes() == f"sleep\\0{wait}\\0".encode()
                except OSError:
                    pass
            return count
        control = subprocess.Popen(["sleep", wait], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
        try:
            time.sleep(0.5)
            assert alive() == 1
        finally:
            control.kill(); control.wait()
        during = []
        real = cache.mac_key.load_or_create_key
        cache.mac_key.load_or_create_key = lambda *a, **k: (during.append(alive()), real(*a, **k))[1]
        done = launch("/bin/sh", "-c", f"setsid sleep {wait} >/dev/null 2>&1 & sleep 0.5; "
                      "kill -0 $! && echo up")
        report(started=done.stdout == "up\\n", token=len(cache.extract_token(stamp()) or ""),
               during=during)
    ''', tmp_path)
    assert (seen["started"], seen["during"], seen["token"]) == (True, [0], 64)


# Time-outs after which nothing proves that the target ever started. The
# proven kind is in core/security/tests/test_timed_out_launch_retirement.py.
REFUSED = {
    "timeout": '''
        from core.sandbox import _spawn
        confirmed, _spawn._setup_confirmed = _spawn._setup_confirmed, lambda *_: False
        try:
            launch("/bin/sleep", "30", timeout=1)
        except subprocess.TimeoutExpired:
            _spawn._setup_confirmed = confirmed
        else:
            raise AssertionError("expected a timeout")
    ''',
    "missing-program": '''
        try:
            launch("no-such-program-for-this-test")
        except FileNotFoundError:
            pass
        else:
            raise AssertionError("expected a missing program")
    ''',
    "failure-then-clean-launch": '''
        from core.sandbox import _spawn
        confirmed, _spawn._setup_confirmed = _spawn._setup_confirmed, lambda *_: False
        try:
            launch("/bin/sleep", "30", timeout=1)
        except subprocess.TimeoutExpired:
            _spawn._setup_confirmed = confirmed
        assert launch("/bin/true").returncode == 0
    ''',
    "launch-on-another-thread": '''
        thread = threading.Thread(target=lambda: launch("/bin/true"))
        thread.start(); thread.join(60)
        assert not thread.is_alive()
    ''',
}


@pytest.mark.parametrize("history", REFUSED)
@pytest.mark.parametrize("key", [None, b"K" * 32], ids=["new-key", "existing-key"])
def test_uncertain_history_still_refuses(tmp_path, history, key):
    # no-config: the thread case must reach the check, not a metadata refusal.
    seen = _fresh(textwrap.dedent(REFUSED[history]) + textwrap.dedent('''
        report(outcome=attempt(stamp))
    '''), tmp_path, config=False, key=key)
    assert "Refused: " in str(seen["outcome"]), seen
    assert seen["key_files"] == ({} if key is None else {"codeql-cache-mac.key": 32})


def test_detached_descendant_outside_the_namespace_still_refuses(tmp_path):
    seen = _fresh('''
        pid_file = Path(os.environ["CASE_ROOT"]) / "pid"
        launch("/bin/sh", "-c", 'setsid sleep 60 >/dev/null 2>&1 & echo $! > "$0"', str(pid_file),
               profile="none", target=None, output=None, block_network=False,
               restrict_reads=False)
        outcome = attempt(stamp)
        try:
            os.kill(int(pid_file.read_text()), 9)
        except ProcessLookupError:
            pass
        report(outcome=outcome)
    ''', tmp_path, config=False)
    assert "Refused: " in str(seen["outcome"]), seen
    assert seen["key_files"] == {}


WHILE_LIVE = '''
    def while_live(work, seconds="3"):
        """Run *work* on a second thread while the main thread has a live child."""
        box = []
        def wait():
            while mac._NORMAL_DENIAL_ACTIVE is None:
                time.sleep(0.01)
            time.sleep(0.5)
            started = time.monotonic()
            result = attempt(work)
            box.extend([result, time.monotonic() - started > 1])
        thread = threading.Thread(target=wait)
        thread.start()
        assert launch("/bin/sleep", seconds).returncode == 0
        thread.join(60)
        assert not thread.is_alive()
        return box
'''


@requires_mount
@pytest.mark.parametrize("key", [None, b"K" * 32], ids=["new-key", "existing-key"])
def test_unregistered_key_refuses_beside_a_live_child(tmp_path, key):
    # The refusal must not stop later launches, or one language of a scan
    # would take the others with it. The main thread may load the key once
    # its own launch, the latest, is proven gone.
    seen = _fresh(textwrap.dedent(WHILE_LIVE) + textwrap.dedent('''
        outcome, waited = while_live(stamp)
        files = [p.name for p in KEY.parent.glob("*.key")]
        report(outcome=outcome, waited=waited, files=files,
               later=launch("/bin/true").returncode,
               after=len(cache.extract_token(stamp()) or ""))
    '''), tmp_path, key=key)
    assert "Refused: " in str(seen["outcome"]) and seen["waited"] is False, seen
    assert seen["files"] == ([] if key is None else ["codeql-cache-mac.key"])
    assert (seen["later"], seen["after"]) == (0, 64)


@requires_mount
def test_unregistered_key_refuses_while_the_first_launch_prepares(tmp_path):
    # Nothing is sealed or live yet, but the plain loader would still change
    # the registry under the launch that is taking its exclusions.
    seen = _fresh('''
        original = mac._normal_register_models_configuration
        box = []
        def pause(**options):
            if not box:
                assert mac._NORMAL_DENIAL_PREPARING and not mac._NORMAL_DENIAL_SEALED
                worker = threading.Thread(target=lambda: box.append(attempt(stamp)))
                worker.start()
                worker.join(20)
                assert not worker.is_alive()
            return original(**options)
        mac._normal_register_models_configuration = pause
        first = launch("/bin/true").returncode
        report(outcome=box[0], first=first, failed=mac._NORMAL_DENIAL_FAILURE,
               later=launch("/bin/true").returncode)
    ''', tmp_path)
    assert "Refused: " in str(seen["outcome"]), seen
    assert (seen["first"], seen["failed"], seen["later"]) == (0, False, 0)
    assert seen["key_files"] == {}


@requires_mount
@pytest.mark.parametrize("work", ["verify", "stamp"])
def test_registered_key_stays_usable_beside_a_live_child(tmp_path, work):
    seen = _fresh(textwrap.dedent(WHILE_LIVE) + textwrap.dedent(f'''
        work = {work!r}
    ''') + textwrap.dedent('''
        entry = stamp()
        verify = lambda: cache.verify_entry("slot/python", dict(entry))
        good = (lambda: stamp() == entry) if work == "stamp" else verify
        outcome, waited = while_live(good)
        report(outcome=outcome, waited=waited, later=launch("/bin/true").returncode)
    '''), tmp_path)
    # Every child already excludes this key, so there is nothing to wait for.
    assert (seen["outcome"], seen["waited"], seen["later"]) == (True, False, 0)


def test_another_process_holding_the_journal_lock_does_not_matter(tmp_path):
    seen = _fresh('''
        holder = subprocess.Popen(
            [sys.executable, "-c", "import fcntl, os, sys, time;"
             "fd = os.open(sys.argv[1], os.O_CREAT | os.O_RDWR, 0o600);"
             "fcntl.flock(fd, fcntl.LOCK_EX); print(1, flush=True); time.sleep(60)",
             str(KEY.with_name(".journal-mac.lock"))], stdout=subprocess.PIPE)
        assert holder.stdout.readline()
        try:
            entry = stamp()
            report(good=cache.verify_entry("slot/python", entry))
        finally:
            holder.kill(); holder.wait()
    ''', tmp_path)
    assert seen["good"] is True


@pytest.mark.parametrize("layout", ["symlink", "group-writable-ancestor", "relative", "read-only"])
def test_valid_key_is_used_whatever_the_data_home_layout(tmp_path, layout):
    seen = _fresh(f'''
        layout, root = {layout!r}, Path(os.environ["CASE_ROOT"])
    ''' + '''
        parent = root / "parent"
        home = parent / "home"
        (home / "raptor").mkdir(parents=True, mode=0o700)
        key = home / "raptor" / KEY.name
        key.write_bytes(b"K" * 32)
        key.chmod(0o600)
        chosen = home
        if layout == "symlink":
            chosen = root / "link"
            chosen.symlink_to(home)
        elif layout == "group-writable-ancestor":
            parent.chmod(0o775)
        elif layout == "relative":
            os.chdir(parent)
            chosen = "home"
        else:
            (home / "raptor").chmod(0o500)
        os.environ["XDG_DATA_HOME"] = str(chosen)
        entry = stamp()
        report(good=cache.verify_entry("slot/python", entry))
        (home / "raptor").chmod(0o700)
    ''', tmp_path)
    assert seen["good"] is True


def test_run_outside_the_namespace_after_a_clean_launch_refuses(tmp_path):
    # The clean launch leaves a proof behind; the later one must outweigh it.
    seen = _fresh('''
        assert launch("/bin/true").returncode == 0
        core.sandbox.run(["/bin/true"], profile="none", capture_output=True)
        report(outcome=attempt(stamp))
    ''', tmp_path, config=False)
    assert "Refused: " in str(seen["outcome"]), seen
    assert seen["key_files"] == {}


@requires_mount
def test_unguarded_run_recorded_after_a_clean_launch_refuses(tmp_path):
    # Recorded outside any guarded launch, so the earlier proof still exists.
    seen = _fresh('''
        from core.security import _normal_launch_retirement as retirement
        assert launch("/bin/true").returncode == 0
        retirement.note_non_native_execution()
        assert retirement._LATEST_RETIRED is not None
        report(outcome=attempt(stamp))
    ''', tmp_path, config=False)
    assert "Refused: " in str(seen["outcome"]), seen
    assert seen["key_files"] == {}


@requires_mount
def test_process_forked_during_the_load_refuses(tmp_path):
    # The fork copies the held lock and custody; the child must not use them.
    seen = _fresh('''
        assert launch("/bin/true").returncode == 0
        real = mac.load_or_create_key
        status = []
        def load(*args, **options):
            mac.load_or_create_key = real
            pid = os.fork()
            if pid == 0:
                outcome = attempt(stamp)
                os._exit(7 if "Refused: " in str(outcome) else 8)
            status.append(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
            assert not KEY.exists()
            return real(*args, **options)
        mac.load_or_create_key = load
        report(token=len(cache.extract_token(stamp()) or ""), child=status)
    ''', tmp_path)
    assert (seen["token"], seen["child"]) == (64, [7])


@requires_mount
def test_interrupted_load_releases_the_custody(tmp_path):
    seen = _fresh('''
        import signal
        # A background shell job starts with this signal ignored.
        signal.signal(signal.SIGINT, signal.default_int_handler)
        assert launch("/bin/true").returncode == 0
        real = mac.load_or_create_key
        def load(*args, **options):
            mac.load_or_create_key = real
            signal.raise_signal(signal.SIGINT)
            raise AssertionError("not interrupted")
        mac.load_or_create_key = load
        first = attempt(stamp)
        free = []
        def probe():
            free.append(mac._NORMAL_DENIAL_LOCK.acquire(timeout=5))
            if free[0]:
                mac._NORMAL_DENIAL_LOCK.release()
        thread = threading.Thread(target=probe)
        thread.start(); thread.join(60)
        report(first=first, free=free, held=mac._NORMAL_MATERIAL_CUSTODY.get() is not None,
               retry=len(cache.extract_token(stamp()) or ""))
    ''', tmp_path)
    assert seen["first"].startswith("KeyboardInterrupt")
    assert (seen["free"], seen["held"], seen["retry"]) == ([True], False, 64)


def test_two_processes_creating_the_key_agree(tmp_path):
    seen = _fresh('''
        code = ("import sys; from packages.codeql import cache_integrity as c;"
                "sys.stdin.readline(); print(c.mint('slot/python', {'success': True}))")
        workers = [subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE, text=True) for _ in range(2)]
        time.sleep(3)
        for worker in workers:
            worker.stdin.write("go\\n"); worker.stdin.flush()
        tokens = [worker.communicate(timeout=60)[0].strip() for worker in workers]
        report(tokens=tokens, mine=cache.mint("slot/python", {"success": True}))
    ''', tmp_path)
    assert seen["tokens"] == [seen["mine"]] * 2 and len(seen["mine"]) == 64


@requires_mount
def test_launch_waits_until_the_key_is_registered(tmp_path):
    # The launch starts while the loader is between its check and the key
    # file. It may begin only once the key is registered and excluded.
    seen = _fresh('''
        assert launch("/bin/true").returncode == 0
        order, threads = [], []
        real_load, real_epoch = mac.load_or_create_key, mac._NormalKeyLaunchEpoch
        class Epoch(real_epoch):
            def __init__(self, *args):
                super().__init__(*args)
                order.append("launch")
        mac._NormalKeyLaunchEpoch = Epoch
        def load(*args, **options):
            thread = threading.Thread(target=lambda: attempt(lambda: launch("/bin/true")))
            thread.start(); threads.append(thread)
            time.sleep(1)
            key = real_load(*args, **options)
            order.append("key")
            return key
        mac.load_or_create_key = load
        outcome = len(cache.extract_token(stamp()) or "")
        threads[0].join(60)
        report(outcome=outcome, order=order[:1], ended=not threads[0].is_alive())
    ''', tmp_path, config=False)
    assert (seen["outcome"], seen["order"], seen["ended"]) == (64, ["key"], True)


@requires_mount
def test_analysis_loads_the_key_before_overlapping_builds(tmp_path):
    """Builds run in threads, where no new key may be loaded after a launch."""
    seen = _fresh('''
        from packages.codeql.agent import CodeQLAgent
        attempt(CodeQLAgent.__new__(CodeQLAgent)._run_autonomous_analysis)  # Ends at its first missing part.
        gate, good = threading.Barrier(2), []
        def build(language):
            gate.wait(30)
            assert launch("/bin/sleep", "1").returncode == 0
            entry = cache.stamp(f"slot/{language}", {"language": language})
            good.append(cache.verify_entry(f"slot/{language}", entry))
        threads = [threading.Thread(target=build, args=(name,)) for name in ("cpp", "python")]
        for thread in threads: thread.start()
        for thread in threads: thread.join(120)
        report(good=good, failed=mac._NORMAL_DENIAL_FAILURE, later=launch("/bin/true").returncode)
    ''', tmp_path)
    assert (seen["good"], seen["failed"], seen["later"]) == ([True, True], False, 0), seen


@pytest.mark.parametrize("state", ["closed folder", "folder without search", "no folder"])
def test_a_place_that_cannot_be_examined_only_switches_the_key_off(tmp_path, monkeypatch, state):
    """A run without this key goes on, it must not end in an OSError."""
    if os.geteuid() == 0:
        pytest.skip("root may search every folder")
    from core.security import _late_key
    data = tmp_path / "data"
    folder = data / "raptor"
    if state == "no folder":
        data.write_text("x")
    else:
        folder.mkdir(parents=True, mode=0o700)
        (data if state == "closed folder" else folder).chmod(0 if state == "closed folder" else 0o600)
    monkeypatch.setattr(_late_key, "_SWITCHED_OFF", set())
    warned = []
    key = folder / "some.key"
    try:
        usable = _late_key.prepare_optional_key(
            key, lambda: pytest.fail("loaded"), lambda *said: warned.append(said))
        assert _late_key.is_switched_off(key)
    finally:
        if state != "no folder":
            data.chmod(0o700)
            folder.chmod(0o700)
    assert not usable and "cannot be examined" in warned[0][1], warned
