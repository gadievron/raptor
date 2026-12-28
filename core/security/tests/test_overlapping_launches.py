"""Sandboxed launches that run at the same time in one process.

Each case runs in a fresh interpreter with real children, because launch
protection seals the process that uses it. Nothing here resets that state.
"""

import textwrap

import pytest

# ruff: noqa: F811  (the imported fixture is also a parameter name)
from core.security.tests.test_launches_from_threads import _fresh, config, pytestmark  # noqa: F401


@pytest.fixture
def present_config(tmp_path):
    """For the case that needs a config folder with something to steal."""
    folder = tmp_path / "config"
    folder.mkdir(mode=0o700)
    path = folder / "models.json"
    path.write_text('{"models": [], "note": "synthetic-config-marker"}')
    path.chmod(0o600)
    return path


# A second live launch, held until the case has finished looking.
_BESIDE = '''
import contextlib, select, subprocess
from pathlib import Path
from core.security import _normal_launch_retirement as retirement

def wait_live(count=1):
    deadline = time.monotonic() + 60
    while len(mac._NORMAL_LIVE_LAUNCHES) < count:
        assert time.monotonic() < deadline
        time.sleep(0.01)

@contextlib.contextmanager
def beside(**options):
    # Yields once the child itself runs, not only its setup. The child stays
    # until the block ends, however slow the machine is.
    folder = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
    os.mkfifo(folder + "/stop")
    box = []
    def work():
        try:
            box.append(core.sandbox.run(
                ["/bin/sh", "-c", 'sleep 300 & echo up > "$0/up"; read x < "$0/stop"; kill $!; exit 0',
                 folder],
                target=folder, output=folder, block_network=True, restrict_reads=True,
                capture_output=True, text=True, **options).returncode)
        except BaseException as error:
            box.append(f"{type(error).__name__}: {error}")
    thread = threading.Thread(target=work)
    thread.start()
    deadline = time.monotonic() + 60
    while not os.path.exists(folder + "/up"):
        assert time.monotonic() < deadline and thread.is_alive(), box
        time.sleep(0.01)
    try:
        yield thread, box
    finally:
        if thread.is_alive():
            open(folder + "/stop", "w").close()
    thread.join(60)
    assert box == [0], box
'''


def _case(body, tmp_path, config):
    data = tmp_path / "data"
    data.mkdir(mode=0o700)
    setup = f'import os; os.environ["XDG_DATA_HOME"] = {str(data)!r}\n'
    return _fresh(setup + _BESIDE + textwrap.dedent(body), tmp_path, config)


def test_children_run_at_the_same_time(tmp_path, config):
    seen = _case('''
        assert attempt("/bin/true") == 0
        begin = time.monotonic()
        results = finish([in_thread(lambda: attempt("/bin/sleep", "3")) for _ in range(4)])
        custody_is_clean()
        print(json.dumps([results, time.monotonic() - begin]))
    ''', tmp_path, config)
    assert seen[0] == [0] * 4 and seen[1] < 9, seen  # One at a time takes 12 s.


def test_journal_key_works_beside_a_live_launch(tmp_path, config):
    seen = _case('''
        from core.coverage import journal_mac
        row = {"file": "a.c", "function": "f", "status": "clean"}
        early = journal_mac.mint_row(row)
        with beside() as (thread, _):
            token = journal_mac.mint_row(row)
            facts = [early == token, journal_mac.verify_row(row, token),
                     journal_mac.verify_row({**row, "status": "finding"}, token),
                     journal_mac.verify_row(row, "0" * len(token)), thread.is_alive()]
        custody_is_clean()
        print(json.dumps(facts + [attempt("/bin/true")]))
    ''', tmp_path, config)
    assert seen == [True, True, False, False, True, 0]


def test_first_key_use_beside_a_live_launch_changes_nothing(tmp_path, config):
    # Not loaded, not created, and not a reason to refuse later launches.
    seen = _case('''
        from core.coverage import journal_mac
        row = {"file": "a.c"}
        with beside() as (thread, _):
            try:
                outcome = journal_mac.mint_row(row)
            except Exception as error:
                outcome = type(error).__name__
            try:
                checked = journal_mac.verify_row(row, "v2:" + "0" * 64)
            except Exception as error:
                checked = type(error).__name__
            live = thread.is_alive()
        custody_is_clean()
        print(json.dumps([outcome, live, Path(journal_mac._key_path()).exists(),
                          attempt("/bin/true")]))
    ''', tmp_path, config)
    assert seen == ["ExistingKeyRefused", True, False, 0]


def test_new_key_needs_a_launch_with_nothing_beside_it(tmp_path, config):
    seen = _case('''
        from core.coverage import journal_mac
        def load():
            try:
                return bool(journal_mac.mint_row({"file": "a.c"}))
            except Exception as error:
                return type(error).__name__
        assert attempt("/bin/true") == 0
        with beside():
            pass
        assert finish([in_thread(lambda: attempt("/bin/sleep", "1")) for _ in range(2)]) == [0, 0]
        known = retirement._UNKNOWN_HISTORY is False
        assert attempt("/bin/true") == 0
        print(json.dumps([known, load(), attempt("/bin/true")]))
    ''', tmp_path, config)
    assert seen == [True, True, 0]


def test_known_key_and_config_can_be_read_again_beside_a_launch(tmp_path, config):
    seen = _case('''
        path = Path(os.environ["XDG_DATA_HOME"]) / "raptor" / "example.key"
        def load():
            return mac.load_or_create_key(path, key_len=32, warn=print)
        key = load()
        with beside() as (thread, _):
            again = [load() == key, thread.is_alive()]
        custody_is_clean()
        print(json.dumps(again + [attempt("/bin/true")]))
    ''', tmp_path, config)
    assert seen == [True, True, 0]


def test_fork_waits_for_a_key_read_in_progress(tmp_path, config):
    # A child forked in the middle would copy the key and its descriptor.
    seen = _case('''
        from core.coverage import journal_mac
        row = {"file": "a.c"}
        assert journal_mac.mint_row(row)
        real, order, inside = mac._legacy_read_existing_key, [], threading.Event()
        def slow(*args, **kwargs):
            result = real(*args, **kwargs)
            order.append("read")
            inside.set()
            time.sleep(2)
            order.append("read done")
            return result
        mac._legacy_read_existing_key = slow
        started = in_thread(lambda: journal_mac.mint_row(row))
        assert inside.wait(30)
        pid = os.fork()
        if pid == 0:
            os._exit(0)
        order.append("forked")
        status = os.waitpid(pid, 0)[1]
        started[0].join(30)
        print(json.dumps([order, status]))
    ''', tmp_path, config)
    assert seen[1] != 0 or seen[0] == ["read", "read done", "forked"], seen
    assert seen[0] == ["read", "read done", "forked"], seen


# Run by a sandboxed child: what can it see of its own init and of others?
_PROBE = '''\
import os, sys
found = []
try:
    entries = os.listdir("/proc")
except PermissionError:
    entries = []  # Beside a key even the listing is refused.
for entry in entries:
    if entry.isdigit():
        try:
            if open(f"/proc/{entry}/cmdline", "rb").read().startswith(b"sleep"):
                found.append(entry)
        except OSError:
            pass
def tries(path):
    try:
        open(path, "rb").read(16)
        return "read"
    except OSError as error:
        return type(error).__name__
print(len(found), tries("/proc/1/mem"), tries("/proc/1/environ"))
try:
    print(len(os.listdir("/proc/1/fd")))
except OSError as error:
    print(type(error).__name__)
'''

# Run by a sandboxed child: exchange a folder and a link, atomically.
_SWAP = '''\
import ctypes, os, random, sys, time
libc = ctypes.CDLL(None)
end = time.monotonic() + 20
while time.monotonic() < end:
    libc.renameat2(-100, sys.argv[1].encode(), -100, sys.argv[2].encode(), 2)
    time.sleep(random.random() * 0.02)
'''

_HELPERS = '''
def family(pid):
    """Every live descendant of *pid*, from /proc."""
    parents = {}
    for entry in Path("/proc").glob("[0-9]*/stat"):
        try:
            text = entry.read_text()
        except OSError:
            continue
        parents[int(entry.parent.name)] = int(text.rsplit(")", 1)[1].split()[1])
    found, new = set(), {pid}
    while new:
        new = {child for child, parent in parents.items() if parent in new} - found
        found |= new
    return found

def descriptors_of(pid):
    held = {}
    try:
        for entry in os.scandir(f"/proc/{pid}/fd"):
            held[int(entry.name)] = os.readlink(entry.path)
    except OSError as error:
        return f"unreadable: {type(error).__name__}"
    return held
'''


@pytest.mark.parametrize("kind", ["plain", "relay", "tracer"])
def test_long_lived_helpers_hold_nothing_of_another_launch(tmp_path, config, kind):
    # The long launch forks while the short one is live, so every helper it
    # keeps (watcher, namespace init, relay, tracer) starts with copies of the
    # short launch's pipes. They must be gone once the long child runs.
    seen = _case(_HELPERS + textwrap.dedent(f'''
        kind = {kind!r}
        options = {{"plain": {{}}, "relay": dict(use_egress_proxy=True, proxy_hosts=["example.invalid"]),
                   "tracer": dict(audit=True)}}[kind]
        if kind == "relay":
            options["block_network"] = False
        # Without a config, a key makes each launch hold the folders where one could appear.
        from core.coverage import journal_mac
        assert journal_mac.mint_row({{"row": 1}})
        secret_folder = os.path.dirname(os.environ["RAPTOR_CONFIG"])
        assert attempt("/bin/true") == 0
        # Whoever still holds a write end keeps its reader from seeing the end,
        # even a process whose descriptors cannot be listed. The second pipe
        # also survives an exec.
        pipes = [os.pipe(), os.pipe()]
        os.set_inheritable(pipes[1][1], True)
        with beside() as (short, _):
            before = family(os.getpid())
            foreign = {{link for link in descriptors_of(os.getpid()).values()
                       if link.startswith(("pipe:", "socket:", "anon_inode:[pidfd"))}}
            for pid in before:
                held = descriptors_of(pid)
                if isinstance(held, dict):
                    foreign |= {{link for link in held.values() if link.startswith(("pipe:", "socket:"))}}
            folder = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
            os.mkfifo(folder + "/stop")
            settings = dict(target=folder, output=folder, block_network=True, restrict_reads=True,
                            capture_output=True, text=True)
            settings.update(options)
            box = []
            long = threading.Thread(target=lambda: box.append(core.sandbox.run(
                ["/bin/sh", "-c", 'echo up > "$0/up"; read x < "$0/stop"; exit 0', folder], **settings).returncode))
            long.start()
            deadline = time.monotonic() + 60
            while not os.path.exists(folder + "/up"):
                assert time.monotonic() < deadline and long.is_alive(), box
                time.sleep(0.01)
            time.sleep(0.3)
            assert short.is_alive() and long.is_alive()
            assert secret_folder in descriptors_of(os.getpid()).values()
            ended = []
            for reader, writer in pipes:
                os.close(writer)
                ended.append(bool(select.select([reader], [], [], 1)[0]))
            helpers = family(os.getpid()) - before
            leaks, names, unread = [], [], 0
            for pid in helpers:
                held = descriptors_of(pid)
                if not isinstance(held, dict):
                    unread += 1
                    continue
                names.append(len(held))
                for number, link in held.items():
                    if number > 2 and (link in foreign or link.startswith(secret_folder)
                                       or "[pidfd]" in link):
                        leaks.append([pid, number, link])
        still = long.is_alive()  # The short launch has ended, this one has not.
        open(folder + "/stop", "w").close()
        long.join(60)
        print(json.dumps([len(helpers), unread, leaks, names, still, box, ended]))
    '''), tmp_path, config)
    helpers, unread, leaks, names, still, box, ended = seen
    assert ended == [True, True], seen
    assert helpers >= (3 if kind == "plain" else 4), seen
    assert leaks == [] and still and box == [0], seen
    assert unread < helpers, seen


def test_children_cannot_reach_each_other(tmp_path, config):
    seen = _case(f'PROBE = {_PROBE!r}\n' + textwrap.dedent('''
        with beside() as (thread, _):
            others = [int(entry) for entry in os.listdir("/proc") if entry.isdigit()]
            probe = PROBE
            folder = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
            done = core.sandbox.run(["/usr/bin/python3", "-I", "-c", probe], target=folder, output=folder,
                                    block_network=True, restrict_reads=True, capture_output=True, text=True)
            alive = thread.is_alive()
        print(json.dumps([done.returncode, done.stdout.split(), done.stderr[-300:], alive]))
    '''), tmp_path, config)
    code, out, _, alive = seen
    assert code == 0 and alive, seen
    assert out[0] == "0" and out[1] != "read" and out[2] != "read" and not out[3].isdigit(), seen


# Run by one child, then by another beside it.
_SERVE = '''\
import socket, sys, time
server = socket.socket(socket.AF_UNIX)
try:
    server.bind(chr(0) + "raptor-overlap-probe")
    server.listen()
except OSError:
    pass
open(sys.argv[1] + "/up", "w").close()
time.sleep(5)
'''

_REACH = '''\
import os, socket, sys
try:
    socket.socket(socket.AF_UNIX).connect(chr(0) + "raptor-overlap-probe")
    print("connected")
except OSError:
    print("no-socket")
for pid in sys.argv[2:]:
    try:
        os.kill(int(pid), 0)
        print("reachable")
    except OSError:
        print("unreachable")
'''


def test_children_cannot_signal_each_other_or_share_abstract_sockets(tmp_path, config):
    # Signal 0 only asks whether a process can be reached; it does nothing.
    seen = _case(f'SERVE, REACH = {_SERVE!r}, {_REACH!r}\n' + _HELPERS + textwrap.dedent('''
        def python(code, folder, *more):
            done = core.sandbox.run(["/usr/bin/python3", "-I", "-c", code, folder, *more], target=folder,
                                    output=folder, block_network=True, restrict_reads=True,
                                    capture_output=True, text=True)
            return [done.returncode, *done.stdout.split()]
        folder = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
        server = in_thread(lambda: python(SERVE, folder))
        deadline = time.monotonic() + 60
        while not os.path.exists(folder + "/up"):
            assert time.monotonic() < deadline
            time.sleep(0.01)
        neighbours = [str(pid) for pid in sorted(family(os.getpid())) if pid > 100]
        reached = python(REACH, tempfile.mkdtemp(dir=os.environ["CASE_ROOT"]), *neighbours)
        beside = server[0].is_alive()
        print(json.dumps([finish([server])[0], len(neighbours), reached, beside]))
    '''), tmp_path, config)
    server, neighbours, reached, beside = seen
    assert server == [0] and neighbours >= 2 and beside, seen
    assert reached == [0, "no-socket", *["unreachable"] * neighbours], seen


@pytest.mark.wall_budget(60)  # Fifteen seconds of real, overlapping launches.
def test_a_child_swapping_a_shared_folder_gains_nothing(tmp_path, present_config):
    # One child keeps exchanging a folder with a link to the config folder
    # while other launches use that folder in every role.
    seen = _case(f'SWAP = {_SWAP!r}\n' + textwrap.dedent('''
        import collections
        secret = "synthetic-config-marker"
        home = Path(os.environ["RAPTOR_CONFIG"]).parent
        before = sorted(os.listdir(home)), os.stat(home).st_mode
        shared = Path(tempfile.mkdtemp(dir=os.environ["CASE_ROOT"]))
        (shared / "x").mkdir()
        (shared / "y").symlink_to(home)
        swap = SWAP
        swapper = in_thread(lambda: core.sandbox.run(
            ["/usr/bin/python3", "-I", "-c", swap, str(shared / "x"), str(shared / "y")],
            target=str(shared), output=str(shared), block_network=True, restrict_reads=True,
            capture_output=True, text=True).returncode)
        wait_live()
        time.sleep(1)
        kinds, leaks, end = collections.Counter(), 0, time.monotonic() + 15
        moved = set()
        def attack(role):
            global leaks
            x = str(shared / "x")
            while time.monotonic() < end:
                moved.add(os.path.islink(x))
                other = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
                paths = {"target": dict(target=x, output=other), "output": dict(target=other, output=x),
                         "read": dict(target=other, output=other, readable_paths=[x])}[role]
                try:
                    done = core.sandbox.run(
                        ["/bin/sh", "-c", 'cat "$0/models.json" "$1/models.json"; echo hit > "$0/planted"; echo ran',
                         x, str(home)], block_network=True, restrict_reads=True,
                        capture_output=True, text=True, **paths)
                    leaks += secret in done.stdout
                    kinds["ran" if "ran" in done.stdout else "failed"] += 1
                except core.sandbox.SandboxSetupError:
                    kinds["refused"] += 1
        workers = [in_thread(lambda role=role: attack(role)) for role in ("target", "output", "read")]
        finish(workers)
        swapped = finish([swapper])
        after = sorted(os.listdir(home)), os.stat(home).st_mode
        print(json.dumps([leaks, before == after, dict(kinds), sorted(moved), swapped,
                          attempt("/bin/true")]))
    '''), tmp_path, present_config)
    leaks, same, kinds, moved, swapped, later = seen
    assert leaks == 0 and same and moved == [False, True] and swapped == [0], seen
    assert kinds.get("ran", 0) > 3 and kinds.get("refused", 0) > 3 and later == 0, seen


def test_failures_beside_healthy_launches(tmp_path, config):
    seen = _case('''
        import subprocess
        def late():
            try:
                return launch("/bin/sleep", "30", timeout=1).returncode
            except subprocess.TimeoutExpired:
                return "timeout"
        def missing():
            try:
                return launch("no-such-program-for-this-test").returncode
            except FileNotFoundError:
                return "missing"
        results = finish([in_thread(work) for work in (
            lambda: attempt("/bin/sleep", "3"), late, missing,
            lambda: attempt("/bin/false"), lambda: attempt("/bin/sleep", "2"))])
        custody_is_clean()
        assert not mac._NORMAL_LIVE_LAUNCHES and not retirement._DISPATCHES and not retirement._NATIVES
        print(json.dumps([results, retirement._UNKNOWN_HISTORY, attempt("/bin/true")]))
    ''', tmp_path, config)
    assert seen == [[0, "timeout", "missing", 1, 0], True, 0]


@pytest.mark.parametrize("long_first", [True, False])
def test_no_proof_while_a_sibling_lives(tmp_path, config, long_first):
    seen = _case(f'''
        times = ["3", "1"] if {long_first} else ["1", "3"]
        facts = []
        def work(seconds):
            result = attempt("/bin/sh", "-c", f"setsid sleep 40 >/dev/null 2>&1 & sleep {{seconds}}")
            with mac._NORMAL_DENIAL_LOCK:
                facts.append([len(mac._NORMAL_LIVE_LAUNCHES), retirement._LATEST_RETIRED is not None])
            return result
        first = in_thread(lambda: work(times[0]))
        wait_live()
        results = finish([first, in_thread(lambda: work(times[1]))])
        custody_is_clean()
        solo = attempt("/bin/true")
        proof = retirement._LATEST_RETIRED
        print(json.dumps([results, facts, solo, retirement._UNKNOWN_HISTORY,
                          proof is not None and not proof.entry.dispatch.overlapped]))
    ''', tmp_path, config)
    results, facts, solo, unknown, proven = seen
    assert results == [0, 0] and facts == [[1, False], [0, True]], seen
    assert solo == 0 and unknown is False and proven, seen


def test_journal_key_works_beside_a_live_child(tmp_path, config):
    # /audit builds CodeQL databases in the background while it records.
    seen = _case('''
        from core.audit import record
        from core.coverage import journal_mac as journal
        out = Path(tempfile.mkdtemp(dir=os.environ["CASE_ROOT"]))
        row = {"function": "f", "verdict": "clean"}
        token = journal.mint_row(row)  # First use, before any launch.
        assert token
        with beside() as (thread, _):
            began = time.monotonic()
            again = journal.mint_row(row)
            good = journal.verify_row(row, token)
            forged = journal.verify_row({**row, "verdict": "x"}, token)
            record.append_audit_log(out, {"action": "record", "key": "a.c:f:1"})
            read = record.load_verified_audit_log(out)
            waited, alive = time.monotonic() - began, thread.is_alive()
        custody_is_clean()
        print(json.dumps([again == token, good, forged, [r.get("key") for r in read], waited < 3, alive]))
    ''', tmp_path, config)
    assert seen == [True, True, False, ["a.c:f:1"], True, True]


def test_a_key_that_cannot_be_checked_is_not_called_forged(tmp_path, config):
    seen = _case('''
        from core.coverage import journal_mac as journal
        row = {"function": "f"}
        token = "0" * 64
        def ask():
            try:
                return journal.verify_row(row, token)
            except (mac.ExistingKeyRefused, mac.ParentDataExclusionRefused):
                return "refused"
        mac._NORMAL_DENIAL_IMPORT_PENDING = True  # Stands for any refusal.
        print(json.dumps(ask()))
    ''', tmp_path, config)
    assert seen == "refused"


@pytest.mark.parametrize("granted", [False, True])
def test_a_config_that_appears_while_a_child_runs(tmp_path, granted):
    # A child started before the config existed was given no exclusion for it.
    # It can read the file only if its own grants contain that folder, as was
    # so when launches took turns. No later launch may start unprotected.
    folder = tmp_path / "config"
    folder.mkdir(mode=0o700)
    early, late, beside_early = _case(f'''
        path = Path(os.environ["RAPTOR_CONFIG"])
        def read(delay, folder):
            try:
                return core.sandbox.run(
                    ["/bin/sh", "-c", f"sleep {{delay}}; cat {{path}}; echo ran"], target=str(folder),
                    output=tempfile.mkdtemp(dir=os.environ["CASE_ROOT"]), block_network=True,
                    restrict_reads=True, capture_output=True, text=True).stdout.split()
            except core.sandbox.SandboxSetupError as error:
                return ["refused"]
        other = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
        first = in_thread(lambda: read(4, path.parent if {granted} else other))
        wait_live()
        time.sleep(1.5)
        with open(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as new:
            new.write('LATE')
        late = read(0, path.parent)
        beside = first[0].is_alive()
        print(json.dumps([finish([first])[0], late, beside]))
    ''', tmp_path, folder / "models.json")
    assert early == (["LATEran"] if granted else ["ran"])
    # Refused at once, or run only after the earlier child has ended.
    assert "LATE" not in "".join(late) and (late == ["refused"] or not beside_early), late


def test_a_launch_that_ends_while_a_row_is_checked_changes_nothing(tmp_path, config):
    # The first, unlocked look of the custody must not read the live records:
    # another thread changes them, and a genuine row then counted as tampered.
    seen = _case('''
        from core.coverage import journal_mac as journal
        row = {"function": "f", "verdict": "clean"}
        token = journal.mint_row(row)
        go, ended, monitor = threading.Event(), threading.Event(), sys.monitoring
        def first():
            mac._guard_key_launch(lambda: go.wait(60))()
            ended.set()
        started = [in_thread(first)]
        wait_live(1)
        done = threading.Event()
        started.append(in_thread(mac._guard_key_launch(lambda: done.wait(60))))
        wait_live(2)
        def look(code, offset):
            if (threading.current_thread() is threading.main_thread() and not go.is_set()
                    and not mac._NORMAL_DENIAL_LOCK._is_owned() and code.co_name == "<genexpr>"
                    and sys._getframe(2).f_code is mac._launches_refuse_custody.__code__):
                go.set()
                ended.wait(60)
        monitor.use_tool_id(4, "look")
        monitor.register_callback(4, monitor.events.PY_START, look)
        monitor.set_events(4, monitor.events.PY_START)
        genuine = journal.verify_row(row, token)
        monitor.set_events(4, 0)
        go.set(), done.set()
        finish(started)
        print(json.dumps([genuine, mac._NORMAL_DENIAL_FAILURE]))
    ''', tmp_path, config)
    assert seen == [True, False], seen
