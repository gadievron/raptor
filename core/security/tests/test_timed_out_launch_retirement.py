"""A launch that reached its time-out is over only when all of it is seen gone.

The target is killed then, so whatever it left behind gets no say. The proof is
that of an ordinary end; anything not observed keeps refusing new keys.
"""

import sys
import textwrap

import pytest

from core.security.tests.test_late_key_loaders import fresh  # noqa: F401 — fixture
from core.security.tests.test_proxied_launch_retirement import _run, one_key

pytestmark = pytest.mark.skipif(
    sys.platform != "linux", reason="Linux launch protection")

_LATE = '''
import ctypes
from core.sandbox import _spawn
KINDS = {"plain": {}, "proxied": PROXY, "audited": AUDIT, "both": {**AUDIT, **PROXY}}

ENTER = """
import ctypes, os, sys, time
libc = ctypes.CDLL(None, use_errno=True)
for kind in ("user", "pid"):
    fd = os.open(f"/proc/{sys.argv[1]}/ns/{kind}", os.O_RDONLY)
    if libc.setns(fd, 0):
        print("refused", kind, os.strerror(ctypes.get_errno()), flush=True); os._exit(1)
child = os.fork()
if child == 0:
    time.sleep(600)
print(child, flush=True)
if sys.argv[2] == 'True':
    os.waitpid(child, 0)
time.sleep(600)
"""

def late(*command, timeout=4, **options):
    try:
        launch(*command, timeout=timeout, **options)
    except subprocess.TimeoutExpired:
        return "timeout"
    return "ended"

def late_beside(work, script="up_until_told()", **options):
    """Let a launch time out after *work* ran beside its live command."""
    folder = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
    box = []
    def wait():
        while not os.path.exists(folder + "/up"):
            time.sleep(0.01)
        box.append(attempt(work))
    thread = threading.Thread(target=wait, daemon=True)
    thread.start()
    settings = {"target": folder, "output": folder, **options}
    seen = attempt(lambda: late("/usr/bin/python3", "-I", "-c", _UNTIL + script, folder,
                                **{"timeout": 15, **settings}))
    thread.join(5)
    assert box, "the command never came up"
    return seen, box[0]

def verdict(**facts):
    known = not retirement._UNKNOWN_HISTORY
    report(known=known, outcome=attempt(load), failed=mac._NORMAL_DENIAL_FAILURE,
           later=attempt(lambda: launch("/bin/true").returncode), **facts)
'''


def _late(fresh, body, **options):  # noqa: F811
    return _run(fresh, _LATE + textwrap.dedent(body), **options)


def _admitted(seen):
    assert seen["known"] and seen["outcome"] is True and seen["later"] == 0, seen
    assert seen["failed"] is False and seen["size"] == 32, seen


def _refused(seen):
    assert not seen["known"] and "Refused: " in str(seen["outcome"]), seen
    assert "Busy" not in seen["outcome"] and seen["failed"] is True, seen
    assert seen["size"] is None, seen


@pytest.mark.parametrize("config", [True, False], ids=["config", "no-config"])
@pytest.mark.slow
def test_every_late_key_loads_after_a_time_out(fresh, config):  # noqa: F811
    seen = _late(fresh, '''
        ends = [late("/bin/sleep", "300", **options) for options in KINDS.values()]
        ends.append(late("/bin/sleep", "300", capture_output=False))
        verdict(ends=ends, kept=retirement._LATEST_RETIRED.entry.dispatch.proven_end is not None)
    ''', config=config)
    assert seen["ends"] == ["timeout"] * 5 and seen["kept"] is False, seen
    _admitted(seen)


@one_key
def test_a_reaped_process_number_is_not_waited_for_again(fresh):  # noqa: F811
    # The number may by then belong to a child of another thread.
    seen = _late(fresh, '''
        real, reaped, again = os.waitpid, set(), []
        def waitpid(pid, options):
            if pid in reaped:
                again.append(pid)
            found = real(pid, options)
            if found[0]:
                reaped.add(found[0])
            return found
        os.waitpid = waitpid
        end = late("/bin/sleep", "300")
        os.waitpid = real
        verdict(end=end, reaped=len(reaped), again=again)
    ''')
    assert (seen["end"], seen["again"]) == ("timeout", []) and seen["reaped"], seen
    _admitted(seen)


@one_key
@pytest.mark.parametrize("kind", ["plain", "both"])
@pytest.mark.slow
def test_descendants_that_resist_are_gone(fresh, kind):  # noqa: F811
    seen = _late(fresh, f'''
        script = "\\n".join((
            "import signal",
            "for number in range(1, 32):",
            "    if number not in (signal.SIGKILL, signal.SIGSTOP, signal.SIGCHLD):",
            "        signal.signal(number, signal.SIG_IGN)",
            "for turn in range(2):", "    if os.fork():",
            "        if turn == 0: os.wait(); up_until_told()", "        os._exit(0)",
            "    os.setsid()", "time.sleep(600)"))
        def look():
            pids = tree()
            while len(children(pids["init"])) < 2:
                time.sleep(0.02)
            return [*pids.values(), *children(pids["init"])]
        end, pids = late_beside(look, script, **KINDS[{kind!r}])
        verdict(end=end, count=len(pids), left=[pid for pid in pids if alive(pid)])
    ''')
    assert (seen["end"], seen["left"]) == ("timeout", []) and seen["count"] >= 5, seen
    _admitted(seen)


@one_key
@pytest.mark.parametrize("victim", ["setup", "init", "target", "relay", "tracer"])
@pytest.mark.slow
def test_a_stopped_process_is_ended_too(fresh, victim):  # noqa: F811
    seen = _late(fresh, f'''
        def stop():
            pids = tree()
            os.kill(pids[{victim!r}], signal.SIGSTOP)
            return pids
        end, pids = late_beside(stop, **KINDS["both"])
        verdict(end=end, left=[name for name, pid in pids.items() if alive(pid)])
    ''')
    assert (seen["end"], seen["left"]) == ("timeout", []), seen
    _admitted(seen)


@one_key
@pytest.mark.parametrize("reaped", [True, False], ids=["reaped", "unreaped"])
@pytest.mark.slow
def test_a_process_entered_from_outside(fresh, reaped):  # noqa: F811
    # The kernel ends it with the namespace, but the namespace's first process
    # is not reported as ended before the foreign parent has reaped it.
    seen = _late(fresh, f'''
        box = []
        def join():
            box.append(subprocess.Popen([sys.executable, "-c", ENTER, str(tree()["target"]), {str(reaped)!r}],
                                        stdout=subprocess.PIPE, text=True))
            return box[0].stdout.readline().strip()
        end, child = late_beside(join)
        gone = child.isdigit() and not alive(int(child))
        known = not retirement._UNKNOWN_HISTORY
        outcome = attempt(load)
        box[0].kill()
        report(end=end, child=child, gone=gone, known=known, outcome=outcome)
    ''')
    if not seen["child"].isdigit():
        pytest.skip(f"this host lets no process enter: {seen['child']}")
    assert seen["end"] == "timeout" and seen["gone"], seen
    if reaped:
        assert seen["known"] and seen["outcome"] is True, seen
    else:
        assert not seen["known"] and "Refused: " in str(seen["outcome"]), seen


_UNPROVEN = {
    "during-set-up": '''
        real_split = _spawn._pid1_split_for_waiter
        def slow(*args, **options):  # In the namespace, before the target's exec.
            time.sleep(60)
            real_split(*args, **options)
        _spawn._pid1_split_for_waiter = slow
        end = late("/bin/sleep", "300")
        _spawn._pid1_split_for_waiter = real_split
    ''',
    "kill-without-effect": '''
        _spawn._TIMEOUT_PROOF_S = 1
        _spawn._teardown_target = lambda *_: None
        real_kill = signal.pidfd_send_signal
        signal.pidfd_send_signal = lambda fd, number, *rest: real_kill(fd, 0)
        def stop():  # The setup process cannot end the namespace either.
            pids = tree()
            os.kill(pids["setup"], signal.SIGSTOP)
            return pids
        end, pids = late_beside(stop)
        assert alive(pids["init"]) and alive(pids["target"])
        signal.pidfd_send_signal = real_kill
        for name in ("target", "init", "setup"):
            os.kill(pids[name], signal.SIGKILL)
    ''',
    "supervisor-remains": '''
        _spawn._TIMEOUT_PROOF_S = 1
        _spawn._teardown_target = lambda *_: None
        def stop():
            pids = tree()
            os.kill(pids["setup"], signal.SIGSTOP)
            return pids
        end, pids = late_beside(stop)
        # The handles ended the namespace without help, yet that is not enough.
        assert not alive(pids["init"]) and not alive(pids["target"])
        os.kill(pids["setup"], signal.SIGKILL)  # Else it stays, frozen, after the test.
    ''',
    "clean-up-failed": '''
        def fail(*_):
            raise OSError("no")
        _spawn._cleanup_stub = fail
        end = late("/bin/sleep", "300")
        _spawn._cleanup_stub = lambda *_: None
    ''',
    "unproven-relay": '''
        _helper_proof.prove = lambda sock, _: sock.close()
        end = late("/bin/sleep", "300", **PROXY)
    ''',
    "another-exception": '''
        real = _spawn._collect_parent_result
        def collect(**options):
            try:
                return real(**options)
            except subprocess.TimeoutExpired:
                raise subprocess.TimeoutExpired("another", 1) from None
        _spawn._collect_parent_result = collect
        end = late("/bin/sleep", "300")
        _spawn._collect_parent_result = real
    ''',
    "clean-up-failed-further-out": '''
        real = _spawn._collect_parent_result
        def collect(**options):
            try:
                return real(**options)
            except subprocess.TimeoutExpired as error:
                error.add_note("a clean-up failed")
                raise
        _spawn._collect_parent_result = collect
        end = late("/bin/sleep", "300")
        _spawn._collect_parent_result = real
    ''',
    "interrupted-proof": '''
        def interrupt(*_):
            raise KeyboardInterrupt
        real = retirement._Native.end_and_wait
        retirement._Native.end_and_wait = interrupt
        end = attempt(lambda: late("/bin/sleep", "300"))
        end = "timeout" if end.startswith("KeyboardInterrupt") else end
        retirement._Native.end_and_wait = real
    ''',
}


@one_key
# These two cases use late_beside, which waits 15 seconds for the launch.
@pytest.mark.parametrize("reason", [
    pytest.param(reason, marks=pytest.mark.slow)
    if reason in {"kill-without-effect", "supervisor-remains"} else reason
    for reason in _UNPROVEN
])
def test_an_unproven_time_out_bars_new_keys_for_good(fresh, reason):  # noqa: F811
    seen = _late(fresh, textwrap.dedent(_UNPROVEN[reason]) + "\nverdict(end=end)\n")
    assert seen["end"] == "timeout", seen
    _refused(seen)


@one_key
def test_without_a_namespace_a_time_out_stays_uncertain(fresh):  # noqa: F811
    seen = _late(fresh, '''
        try:
            core.sandbox.run(["/bin/sleep", "300"], profile="none", timeout=1)
            end = "ended"
        except subprocess.TimeoutExpired:
            end = "timeout"
        verdict(end=end)
    ''', config=False)
    assert seen["end"] == "timeout", seen
    _refused(seen)


@one_key
def test_a_time_out_beside_other_launches(fresh):  # noqa: F811
    # As in a parallel audit: one slow tool must not end the others' run.
    seen = _late(fresh, '''
        ends = []
        def work(seconds):
            for _ in range(2):
                ends.append(late("/bin/sleep", seconds, timeout=3))
        threads = [threading.Thread(target=work, args=(s,)) for s in ("0", "60", "1", "60")]
        for thread in threads: thread.start()
        for thread in threads: thread.join(90)
        assert not retirement._DISPATCHES and not retirement._NATIVES
        alone = launch("/bin/true").returncode  # On this thread, with none beside it.
        verdict(ends=sorted(ends), alone=alone)
    ''')
    assert seen["ends"].count("timeout") >= 4 and seen["alone"] == 0, seen
    _admitted(seen)


@one_key
@pytest.mark.slow
def test_time_outs_leave_no_handle_or_process(fresh):  # noqa: F811
    seen = _late(fresh, '''
        both = KINDS["both"]
        late("/bin/sleep", "300", **both)
        def held():
            return len(os.listdir("/proc/self/fd")), sorted(children(os.getpid()))
        before = held()
        for _ in range(3):
            late("/bin/sleep", "300", **both)
        after = held()
        verdict(before=before, after=after)
    ''')
    assert seen["before"] == seen["after"], seen
    _admitted(seen)
