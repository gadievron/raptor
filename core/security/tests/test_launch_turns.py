"""What still has to run alone, and that every wait for it ends."""

import textwrap

# ruff: noqa: F811  (the imported fixture is also a parameter name)
from core.security.tests.test_launches_from_threads import _fresh, config, pytestmark  # noqa: F401

_HOLD = '''
from core.security import _launch_turn as turns
from core.security._launch_turn import launch_turn_policy

def hold(seconds, **policy):
    """Start a real launch in another thread and return once it is live."""
    def work():
        with launch_turn_policy(**policy):
            return attempt("/bin/sleep", str(seconds))
    started = in_thread(work)
    deadline = time.monotonic() + 60
    while mac._NORMAL_DENIAL_ACTIVE is None:
        assert time.monotonic() < deadline
        time.sleep(0.005)
    return started

def alone(**policy):
    """Do nothing, with no launch live. Returns the refusal or None."""
    with launch_turn_policy(**policy):
        try:
            with turns.alone(mac._NORMAL_DENIAL_LOCK, mac._NORMAL_LIVE_LAUNCHES.values):
                assert not mac._NORMAL_LIVE_LAUNCHES
        except BaseException as error:
            return f"{type(error).__name__}: {error}"

def timed(work):
    began = time.monotonic()
    return work(), time.monotonic() - began

def nothing_is_left_behind():
    custody_is_clean()
    assert not turns._ALONE_WAITING and not mac._NORMAL_LIVE_LAUNCHES
    assert finish([in_thread(lambda: mac._NORMAL_DENIAL_LOCK.acquire(blocking=False)
                             and (mac._NORMAL_DENIAL_LOCK.release() or True))]) == [True]
'''


def _case(body, tmp_path, config):
    return _fresh(_HOLD + textwrap.dedent(body), tmp_path, config)


def test_a_limit_ends_the_wait_and_changes_nothing(tmp_path, config):
    refused, waited, results = _case('''
        first = hold(4)
        refused, waited = timed(lambda: alone(limit_s=1))
        second = attempt("/bin/true")  # Not held up by the wait that gave up.
        assert first[0].is_alive()
        results = [second, finish([first])[0], attempt("/bin/true")]
        nothing_is_left_behind()
        print(json.dumps([refused, waited, results]))
    ''', tmp_path, config)
    assert refused.startswith("SandboxBusyError: gave up after waiting 1s")
    assert 1 <= waited < 3 and results == [0, 0, 0]


def test_a_stop_request_ends_the_wait(tmp_path, config):
    refused, waited, later = _case('''
        first = hold(4)
        stop = threading.Event()
        threading.Timer(0.5, stop.set).start()
        refused, waited = timed(lambda: alone(cancelled=stop.is_set))
        assert first[0].is_alive()
        finish([first])
        later = attempt("/bin/true")
        nothing_is_left_behind()
        print(json.dumps([refused, waited, later]))
    ''', tmp_path, config)
    assert refused.startswith("SandboxLaunchCancelledError") and waited < 2 and later == 0


def test_a_process_that_stays_up_is_not_waited_for(tmp_path, config):
    refused, waited, beside, first = _case('''
        turns._LONG_RUNNING_GRACE_S = 0.5
        first = hold(5, long_running="the test server")
        refused, waited = timed(alone)
        beside = attempt("/bin/true")
        assert first[0].is_alive()
        first = finish([first])[0]
        nothing_is_left_behind()
        print(json.dumps([refused, waited, beside, first]))
    ''', tmp_path, config)
    assert "the test server is running" in refused and waited < 2.5
    assert (beside, first) == (0, 0)


def test_constant_launches_cannot_keep_a_waiter_out(tmp_path, config):
    refused, waited, ended = _case('''
        stop, done = threading.Event(), [0, 0, 0]
        def stream(number):
            while not stop.is_set():
                assert attempt("/bin/sleep", "0.5") == 0
                done[number] += 1
            return True
        def until_each_did(least):
            deadline = time.monotonic() + 60
            while min(done) < least:
                assert time.monotonic() < deadline, done
                time.sleep(0.05)
        streams = [in_thread(lambda number=number: stream(number)) for number in range(3)]
        until_each_did(1)
        refused, waited = timed(alone)
        until_each_did(max(done) + 1)  # And the waiter does not keep them out either.
        stop.set()
        ended = finish(streams)
        nothing_is_left_behind()
        print(json.dumps([refused, waited, ended]))
    ''', tmp_path, config)
    assert refused is None and waited < 40 and ended == [True] * 3


def test_stop_request_is_checked_just_before_the_command(tmp_path, config):
    assert _case('''
        ran = []
        checks = iter([False, True])  # Before the lock, then holding it.
        body = mac._guard_key_launch(lambda: ran.append(True))
        with launch_turn_policy(cancelled=lambda: next(checks)):
            try:
                body()
                outcome = "started"
            except core.sandbox.SandboxLaunchCancelledError:
                outcome = "cancelled"
        nothing_is_left_behind()
        print(json.dumps([outcome, ran]))
    ''', tmp_path, config) == ["cancelled", []]


def test_a_launch_may_wait_for_a_thread_that_launches(tmp_path, config):
    assert _case('''
        def outer():
            return finish([in_thread(lambda: attempt("/bin/true"))])[0]
        inner = mac._guard_key_launch(outer)()
        nothing_is_left_behind()
        print(json.dumps(inner))
    ''', tmp_path, config) == 0


def test_afl_instance_stopped_before_its_turn_never_starts(tmp_path, config):
    assert _case('''
        from pathlib import Path
        from packages.fuzzing.afl_runner import _SandboxedAFLInstance
        out = Path(tempfile.mkdtemp(dir=os.environ["CASE_ROOT"]))
        instance = _SandboxedAFLInstance(
            name="secondary1", cmd=["/usr/bin/touch", str(out / "started")],
            env={"PATH": "/usr/bin:/bin"}, stdout_path=out / "o", stderr_path=out / "e",
            output_dir=out, readable_paths=[], timeout_s=30)
        with mac._NORMAL_DENIAL_LOCK:  # Its admission has to wait.
            instance.start()
            time.sleep(0.5)
            _, waited = timed(instance.request_stop)
        time.sleep(0.5)
        nothing_is_left_behind()
        print(json.dumps([instance.is_running(), repr(instance.error),
                          (out / "started").exists(), waited < 2]))
    ''', tmp_path, config) == [False, "None", False, True]


_COORDINATED = '''
from core.sandbox import netns_coordinator as coordinator
def spec(*cmd):
    folder = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
    return {"cmd": list(cmd), "timeout_s": 20, "target": folder, "output": folder,
            "block_network": True, "restrict_reads": True}
'''


def test_coordinator_runs_the_exploit_beside_a_started_target(tmp_path, config):
    target, exploit, alive, up = _case(_COORDINATED + textwrap.dedent('''
        target, exploit = coordinator._ChildResult(), coordinator._ChildResult()
        runner = in_thread(lambda: coordinator._run_child("target", spec("/bin/sleep", "4"), target))
        launches, run = [], core.sandbox.run
        def watched(command, **options):
            launches.append([command[0], target.started.is_set()])
            return run(command, **options)
        core.sandbox.run = watched
        coordinator._run_child("exploit", spec("/bin/true"), exploit, after=target)
        alive = runner[0].is_alive()
        finish([runner])
        nothing_is_left_behind()
        print(json.dumps([[target.returncode, target.error], [exploit.returncode, exploit.error],
                          alive, launches[-1]]))
    '''), tmp_path, config)
    assert target == [0, None] and exploit == [0, None] and alive
    assert up == ["/bin/true", True]


def test_coordinator_says_why_the_exploit_was_not_run(tmp_path, config):
    code, error = _case(_COORDINATED + textwrap.dedent('''
        target, exploit = coordinator._ChildResult(), coordinator._ChildResult()
        bad = {**spec("/bin/true"), "writable_paths": "not a list"}
        finish([in_thread(lambda: coordinator._run_child("target", bad, target))])
        coordinator._run_child("exploit", spec("/bin/true"), exploit, after=target)
        print(json.dumps([exploit.returncode, exploit.error]))
    '''), tmp_path, config)
    assert code is None and "not run: the target did not start" in error and "must be list" in error


def test_other_threads_cannot_launch_beside_an_installed_private_store(tmp_path, config):
    # The selected journal owner is bound to its own thread. A launch from any
    # other thread must refuse before the command, not run as unowned.
    result, started = _case('''
        from core.security import _private_key_store as store
        marker = os.path.join(os.environ["CASE_ROOT"], "started")
        store._STORE = object()  # Stands for an installed selection.
        result = finish([in_thread(lambda: attempt("/usr/bin/touch", marker))])[0]
        assert mac._NORMAL_DENIAL_ACTIVE is None and not mac._NORMAL_DENIAL_LOCK._is_owned()
        print(json.dumps([result, os.path.exists(marker)]))
    ''', tmp_path, config)
    assert "original selected private-store lifetime is unavailable" in result
    assert started is False
