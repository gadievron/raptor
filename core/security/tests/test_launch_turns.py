"""Launches take turns, and the wait for a turn always ends."""

import pytest

from core.security.tests.test_launches_from_threads import _fresh, config, pytestmark  # noqa: F401

_HOLD = '''
from core.security import _launch_turn as turns
from core.security._launch_turn import launch_turn_policy

def hold(seconds, **policy):
    """Start a real launch in another thread and return once it holds the lock."""
    limit = policy.pop("timeout", None)
    def work():
        with launch_turn_policy(**policy):
            return attempt("/bin/sleep", str(seconds), timeout=limit)
    started = in_thread(work)
    deadline = time.monotonic() + 60
    while mac._NORMAL_DENIAL_ACTIVE is None:
        assert time.monotonic() < deadline
        time.sleep(0.005)
    return started

def timed(work):
    began = time.monotonic()
    return work(), time.monotonic() - began
'''


def _case(body, tmp_path, config):
    import textwrap
    return _fresh(_HOLD + textwrap.dedent(body), tmp_path, config)


def test_wait_has_its_own_limit_and_leaves_custody_clean(tmp_path, config):
    refused, waited, later, first = _case('''
        first = hold(4)
        def late():
            with launch_turn_policy(limit_s=1):
                return attempt("/bin/true")
        refused, waited = timed(late)
        custody = mac._NORMAL_DENIAL_FAILURE, descriptors._UNCERTAIN
        assert custody == (False, False)
        first = finish([first])[0]
        later = attempt("/bin/true")
        custody_is_clean()
        print(json.dumps([refused, waited, later, first]))
    ''', tmp_path, config)
    assert refused.startswith("SandboxBusyError: sandboxed launch gave up after waiting")
    assert 1 <= waited < 3
    assert (later, first) == (0, 0)


def test_a_commands_own_timeout_starts_with_the_command(tmp_path, config):
    assert _case('''
        first = hold(3)
        result, waited = timed(lambda: attempt("/bin/true", timeout=1.5))
        finish([first])
        assert waited > 1.5
        print(json.dumps(result))
    ''', tmp_path, config) == 0


def test_cancelled_wait_never_starts_the_command(tmp_path, config):
    refused, started, later = _case('''
        first = hold(3)
        marker = os.path.join(tempfile.mkdtemp(dir=os.environ["CASE_ROOT"]), "started")
        stop = threading.Event()
        def waiting():
            folder = os.path.dirname(marker)
            with launch_turn_policy(cancelled=stop.is_set):
                try:
                    return core.sandbox.run(["/usr/bin/touch", marker], target=folder, output=folder,
                                            block_network=True, restrict_reads=True).returncode
                except BaseException as error:
                    return type(error).__name__
        waiter = in_thread(waiting)
        time.sleep(0.5)
        stop.set()
        waiter[0].join(2)
        assert not waiter[0].is_alive() and first[0].is_alive()
        finish([first])
        later = attempt("/bin/true")
        custody_is_clean()
        print(json.dumps([waiter[1][0], os.path.exists(marker), later]))
    ''', tmp_path, config)
    assert (refused, started, later) == ("SandboxLaunchCancelledError", False, 0)


def test_stop_request_is_checked_again_after_the_wait(tmp_path, config):
    assert _case('''
        ran = []
        checks = iter([False, False, True])  # Asked last just before the body.
        body = mac._guard_key_launch(lambda: ran.append(True))
        with launch_turn_policy(cancelled=lambda: next(checks)):
            try:
                body()
                outcome = "started"
            except core.sandbox.SandboxLaunchCancelledError:
                outcome = "cancelled"
        custody_is_clean()
        assert not mac._NORMAL_DENIAL_LOCK._is_owned()
        print(json.dumps([outcome, ran]))
    ''', tmp_path, config) == ["cancelled", []]


def test_long_running_process_is_refused_quickly_by_name(tmp_path, config):
    refused, waited, first = _case('''
        turns._LONG_RUNNING_GRACE_S = 0.5
        first = hold(4, long_running="the test server")
        refused, waited = timed(lambda: attempt("/bin/true"))
        first = finish([first])[0]
        custody_is_clean()
        print(json.dumps([refused, waited, first]))
    ''', tmp_path, config)
    assert "SandboxBusyError" in refused and "the test server is running" in refused
    assert waited < 2.5 and first == 0


@pytest.mark.parametrize("limited", [True, False])
def test_launch_that_waits_for_a_launching_thread_ends(tmp_path, config, limited):
    # The outer launch joins a thread that needs the outer launch to finish.
    refused, waited, later = _case(f'''
        turns._CLEANUP_GRACE_S = 0.5
        turns._UNLIMITED_HOLDER_S = 1.0
        def outer(timeout=None):
            return finish([in_thread(lambda: attempt("/bin/true"))])[0]
        refused, waited = timed(lambda: mac._guard_key_launch(outer)(timeout={0.5 if limited else None}))
        later = attempt("/bin/true")
        custody_is_clean()
        print(json.dumps([refused, waited, later]))
    ''', tmp_path, config)
    assert "SandboxBusyError" in refused and waited < 4 and later == 0


def test_afl_instance_stopped_while_waiting_never_starts(tmp_path, config):
    assert _case('''
        from pathlib import Path
        from packages.fuzzing.afl_runner import _SandboxedAFLInstance
        first = hold(3)
        out = Path(tempfile.mkdtemp(dir=os.environ["CASE_ROOT"]))
        instance = _SandboxedAFLInstance(
            name="secondary1", cmd=["/usr/bin/touch", str(out / "started")],
            env={"PATH": "/usr/bin:/bin"}, stdout_path=out / "o", stderr_path=out / "e",
            output_dir=out, readable_paths=[], timeout_s=30)
        instance.start()
        time.sleep(0.5)
        _, waited = timed(instance.request_stop)
        still_held = first[0].is_alive()
        finish([first])
        time.sleep(0.5)
        custody_is_clean()
        print(json.dumps([instance.is_running(), repr(instance.error), (out / "started").exists(),
                          still_held, waited < 2]))
    ''', tmp_path, config) == [False, "None", False, True, True]


def test_coordinator_says_why_the_exploit_could_not_start(tmp_path, config):
    target, exploit, waited = _case('''
        from core.sandbox import netns_coordinator as coordinator
        turns._LONG_RUNNING_GRACE_S = 0.5
        def spec(*cmd):
            folder = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
            return {"cmd": list(cmd), "timeout_s": 20, "target": folder, "output": folder,
                    "block_network": True, "restrict_reads": True}
        target, exploit = coordinator._ChildResult(), coordinator._ChildResult()
        runner = in_thread(lambda: coordinator._run_child("target", spec("/bin/sleep", "4"), target))
        deadline = time.monotonic() + 30
        while mac._NORMAL_DENIAL_ACTIVE is None and time.monotonic() < deadline:
            time.sleep(0.005)
        _, waited = timed(lambda: coordinator._run_child("exploit", spec("/bin/true"), exploit))
        finish([runner])
        print(json.dumps([[target.returncode, target.error], [exploit.returncode, exploit.error], waited]))
    ''', tmp_path, config)
    assert target == [0, None]
    assert exploit[0] is None and "SandboxBusyError" in exploit[1] and "the target is running" in exploit[1]
    assert waited < 3
