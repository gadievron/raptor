"""An interrupt between two bookkeeping steps of a launch.

It must not leave the launch lock held, a finished launch recorded as live, or
a claim that everything is known to have ended. Each case runs in a fresh
interpreter. The last cases pin steps of the same bookkeeping without one.
"""

import textwrap

import pytest

# ruff: noqa: F811  (the imported fixture is also a parameter name)
from core.security.tests.test_launches_from_threads import config, pytestmark  # noqa: F401
from core.security.tests.test_overlapping_launches import _case

_SETUP = '''
import sys
from core.security import _journal_child_descriptors as descriptors
from core.security import _launch_turn as turns

def until(name):
    """A child that runs until stop(name)."""
    folder = os.path.join(os.environ["CASE_ROOT"], name)
    os.mkdir(folder)
    return in_thread(lambda: core.sandbox.run(
        ["/bin/sh", "-c", 'until [ -e "$0/stop" ]; do sleep 0.1; done', folder],
        target=folder, output=folder, block_network=True, restrict_reads=True,
        capture_output=True).returncode)

def stop(name):
    open(os.path.join(os.environ["CASE_ROOT"], name, "stop"), "w").close()

def left_behind():
    """What must be gone once no launch is under way in any thread."""
    found = {"launch lock": mac._NORMAL_DENIAL_LOCK._recursion_count(),
             "ledger lock": descriptors._INSTALL_LOCK._recursion_count(),
             "live": len(mac._NORMAL_LIVE_LAUNCHES), "waiting": len(turns._ALONE_WAITING),
             "active": int(mac._NORMAL_DENIAL_ACTIVE is not None),
             "dispatches": len(retirement._DISPATCHES),
             "current": int(retirement._CURRENT.get() is not None),
             "custody": int(mac._NORMAL_MATERIAL_CUSTODY.get() is not None),
             "fork depth": descriptors._FORK_TURN.depth,
             "parser starts held": int(not turns.PARSER_STARTS_ALLOWED.is_set())}
    return {name: count for name, count in found.items() if count}
'''


def _run(body, tmp_path, config):
    return _case(_SETUP + textwrap.dedent(body), tmp_path, config)


def test_interrupt_as_a_nested_launch_takes_the_lock(tmp_path, config):
    seen = _run('''
        real = mac._NORMAL_DENIAL_LOCK
        class Interrupted:
            """The real lock, with Ctrl-C right after a nested launch took it."""
            armed = True
            def __getattr__(self, name):
                return getattr(real, name)
            def __enter__(self):
                real.__enter__()
                if Interrupted.armed and sys._getframe(1).f_code.co_name == "launch":
                    Interrupted.armed = False
                    raise KeyboardInterrupt("planted")
            def __exit__(self, *details):
                return real.__exit__(*details)
        with mac.normal_key_launch_epoch():
            mac._NORMAL_DENIAL_LOCK = Interrupted()
            stopped = attempt("/bin/true")
            mac._NORMAL_DENIAL_LOCK = real
            inside = real._recursion_count()
        left = left_behind()
        with turns.launch_turn_policy(limit_s=20):
            other = finish([in_thread(lambda: attempt("/bin/true"))])
        print(json.dumps([stopped, Interrupted.armed, inside, left, other]))
    ''', tmp_path, config)
    stopped, armed, inside, left, other = seen
    assert "KeyboardInterrupt" in stopped and not armed, seen
    assert (inside, left, other) == (1, {}, [0]), seen


def test_interrupt_between_a_child_and_its_bookkeeping(tmp_path, config):
    # The child has really run and ended. Were its record to stay, the next
    # launch of this thread would count as nested and reuse its exclusions.
    seen = _run('''
        real, planted = turns.completion, []
        def interrupted(lock, faults):
            # Only the outermost launch: the next one out would mark a nested one.
            if not planted and sys._getframe(1).f_locals["epoch"] is not None:
                planted.append(len(mac._NORMAL_LIVE_LAUNCHES))
                raise KeyboardInterrupt("planted")
            return real(lock, faults)
        turns.completion = interrupted
        folder = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
        try:
            stopped = core.sandbox.run(
                ["/bin/sh", "-c", 'echo ran > "$0/ran"', folder], target=folder, output=folder,
                block_network=True, restrict_reads=True, capture_output=True).returncode
        except BaseException as error:
            stopped = repr(error)
        left, ran = left_behind(), os.path.exists(folder + "/ran")
        admitted, real_admit = [], mac._admit_normal_launch
        mac._admit_normal_launch = lambda *a: (admitted.append(1), real_admit(*a))[1]
        other = finish([in_thread(lambda: attempt("/bin/true"))])
        later = attempt("/bin/true")  # Alone and last: only the past bars a key.
        new = Path(os.environ["XDG_DATA_HOME"]) / "raptor" / "new.key"
        try:
            with mac._original_normal_custody():
                asked = bool(mac.load_or_create_key(new, key_len=32, warn=print))
        except mac.ExistingKeyRefused as error:
            asked = str(error)
        print(json.dumps([stopped, planted, ran, left, later, other, len(admitted), asked,
                          new.exists()]))
    ''', tmp_path, config)
    stopped, planted, ran, left, later, other, admitted, asked, exists = seen
    assert "KeyboardInterrupt" in stopped and planted == [1] and ran, seen
    assert (left, later, other, admitted) == ({}, 0, [0], 2), seen
    # How the interrupted launch ended is not known: no new key any more.
    assert "requires verified child retirement" in str(asked) and not exists, seen


@pytest.mark.parametrize("work", ["stub", "nested", "custody", "late", "late_key", "alone", "fork"])
def test_no_interrupt_point_leaves_anything_behind(tmp_path, config, work):
    # Ctrl-C at every point of the bookkeeping, one at a time, without children.
    # Python delivers a signal when a function starts, after a call into C and
    # on a jump back, so exactly those points are used. An interrupted launch may
    # bar its process for good, so the next point then gets a new process.
    first = 1
    while first:
        folder = tmp_path / str(first)
        folder.mkdir(mode=0o700)
        faults, number, first = _run(_EVERY_POINT.replace("WORK", work).replace("FIRST", str(first)),
                                     folder, config)
        assert not faults, faults
    assert number > 3, number


_EVERY_POINT = '''
        import contextlib
        WATCHED = {
            contextlib.__file__: {"__enter__", "__exit__"},
            mac.__file__: {"guarded", "launch", "_admit_normal_launch", "_end_normal_launch",
                           "_launch_admission_turn", "_original_late_key_custody",
                           "_normal_key_launch_epoch_context", "__enter__", "__exit__",
                           "forbid_parser_starts", "allow_parser_starts", "finish_exit"},
            turns.__file__: {"launch_turn", "alone", "completion", "lock"},
            retirement.__file__: {"close", "_begin_original_dispatch",
                                  "_acknowledge_original_lease_retirement",
                                  "_finish_original_dispatch"},
            descriptors.__file__: {"_before_fork"},
        }
        monitor, tool, state = sys.monitoring, 4, {"left": 0, "place": []}
        def watched(code):
            return code.co_name in WATCHED.get(code.co_filename, ())
        def due(code, what):
            if state["left"] and threading.current_thread() is threading.main_thread():
                state["left"] -= 1
                if not state["left"]:
                    state["place"].append(f"{code.co_name} {what}")
                    raise KeyboardInterrupt("planted")
        def on_start(code, offset):
            caller = sys._getframe(2)
            if watched(code) or watched(caller.f_code):
                due(caller.f_code, f"line {caller.f_lineno}, entering {code.co_name}")
        def on_return(code, offset, function, argument):
            if watched(code):
                due(code, f"line {sys._getframe(1).f_lineno}, after {function!r:.60}")
        def on_jump(code, offset, target):
            if watched(code) and target < offset:
                due(code, f"line {sys._getframe(1).f_lineno}, jump")
        monitor.use_tool_id(tool, "interrupts")
        for event, callback in ((monitor.events.PY_START, on_start),
                                (monitor.events.C_RETURN, on_return),
                                (monitor.events.JUMP, on_jump)):
            monitor.register_callback(tool, event, callback)

        def interrupt_at(number, work):
            state.update(left=number, place=[])
            monitor.set_events(tool, monitor.events.PY_START | monitor.events.CALL
                               | monitor.events.JUMP)
            try:
                work()
            except BaseException:
                pass
            finally:
                state["left"] = 0
                monitor.set_events(tool, 0)
            return state["place"]

        stub = mac._guard_key_launch(lambda: None)
        def nested():
            with mac.normal_key_launch_epoch():
                stub()
        def custody():
            with mac._original_normal_custody() as held:
                held.forbid_parser_starts()
        def late():
            with mac._original_late_key_custody():
                pass
        def late_key():
            with mac._original_late_key_custody():
                mac._NORMAL_MATERIAL_CUSTODY.get().forbid_parser_starts()
        def alone():
            with turns.alone(mac._NORMAL_DENIAL_LOCK, mac._NORMAL_LIVE_LAUNCHES.values):
                pass
        def fork():
            try:
                descriptors._before_fork()
            except BaseException:  # Python drops it too, and forks.
                pass
            state["left"] = 0
            descriptors._after_parent()
        faults, number, again = [], FIRST, 0
        descriptors.ensure_fork_hook()
        if WORK is late_key:
            stub()  # Only after a launch does a late key need the custody.
        while place := interrupt_at(number, WORK):
            number += 1
            # Python itself calls __exit__: nothing can cover its very first step.
            if place[0].startswith("custody ") and place[0].endswith("entering __exit__"):
                assert left_behind() == {"launch lock": 1, "custody": 1, "parser starts held": 1}
                again = number
                break
            if left_behind():
                faults.append([place, left_behind()])
                break
            if mac._NORMAL_DENIAL_FAILURE or descriptors._UNCERTAIN:
                again = number
                break
        print(json.dumps([faults, number, again]))
    '''


def test_an_interrupted_turn_cannot_release_a_later_custody(tmp_path, config):
    # Collected late, the suspended turn released the lock under its new holder.
    seen = _run('''
        import contextlib, gc
        gc.disable()
        monitor, armed = sys.monitoring, [1]
        def leaving(code, offset):
            if (armed and code.co_name == "__exit__" and code.co_filename == contextlib.__file__
                    and sys._getframe(2).f_code.co_name == "launch"):
                armed.clear()
                raise KeyboardInterrupt("planted")
        monitor.use_tool_id(4, "leaving")
        monitor.register_callback(4, monitor.events.PY_START, leaving)
        monitor.set_events(4, monitor.events.PY_START)
        try:
            mac._guard_key_launch(lambda: None)()
        except KeyboardInterrupt:
            pass
        monitor.set_events(4, 0)
        with mac._original_normal_custody():
            gc.collect()
            held = mac._NORMAL_DENIAL_LOCK._recursion_count()
        print(json.dumps([armed, held, left_behind()]))
    ''', tmp_path, config)
    assert seen == [[], 1, {}], seen


def test_an_interrupt_right_after_a_fork_keeps_no_lock(tmp_path, config):
    seen = _run('''
        descriptors.ensure_fork_hook()
        monitor, armed = sys.monitoring, [1]
        def entering(code, offset):
            if armed and code is descriptors._after_parent.__code__:
                armed.clear()
                raise KeyboardInterrupt("planted")
        monitor.use_tool_id(4, "entering")
        monitor.register_callback(4, monitor.events.PY_START, entering)
        monitor.set_events(4, monitor.events.PY_START)
        pid = os.fork()
        if pid == 0:
            os._exit(0)
        os.waitpid(pid, 0)
        monitor.set_events(4, 0)
        print(json.dumps([armed, left_behind(), descriptors._FORK_DEPTH]))
    ''', tmp_path, config)
    assert seen == [[], {}, 0], seen


def test_a_fork_that_cannot_wait_for_the_lock_ends_its_child(tmp_path, config):
    # Beside a launch that keeps the lock for its child's whole life.
    seen = _run('''
        assert attempt("/bin/true") == 0
        descriptors._FORK_TURN_LIMIT_S = 1.0
        held, done = threading.Event(), threading.Event()
        def exclusive():
            with mac.normal_key_launch_epoch():
                held.set()
                done.wait(60)
        started = in_thread(exclusive)
        assert held.wait(30)
        pid = os.fork()
        if pid == 0:
            os._exit(0)
        beside = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
        done.set()
        started[0].join(60)
        print(json.dumps([beside, left_behind()]))
    ''', tmp_path, config)
    assert seen == [126, {}], seen


def test_fork_hook_is_there_before_the_first_launch_is_live(tmp_path, config):
    seen = _run('''
        real, ready = mac._normal_register_models_configuration, []
        def register(**options):
            ready.append([len(mac._NORMAL_LIVE_LAUNCHES), descriptors._HOOK_READY])
            return real(**options)
        mac._normal_register_models_configuration = register
        before = descriptors._HOOK_READY
        print(json.dumps([before, attempt("/bin/true"), ready]))
    ''', tmp_path, config)
    assert seen == [False, 0, [[0, True]]], seen


def test_a_launch_does_not_overtake_work_waiting_to_run_alone(tmp_path, config):
    seen = _run('''
        order = []
        running = until("running")
        wait_live(1)
        def exclusive():
            with mac.normal_key_launch_epoch():
                order.append("alone")
        first = in_thread(exclusive)
        deadline = time.monotonic() + 30
        while not turns._ALONE_WAITING:
            assert time.monotonic() < deadline
            time.sleep(0.01)
        real = mac._admit_normal_launch
        def admit(credentials):
            if threading.current_thread() is second[0]:
                order.append("launch")
            return real(credentials)
        mac._admit_normal_launch = admit
        second = in_thread(lambda: (time.sleep(0.2), attempt("/bin/true"))[1])
        time.sleep(3)  # Time to overtake, were that possible.
        stop("running")
        finish([running, first, second])
        print(json.dumps(order))
    ''', tmp_path, config)
    assert seen == ["alone", "launch"], seen


def test_the_live_mark_passes_to_the_launch_that_remains(tmp_path, config):
    seen = _run('''
        first = until("first")
        wait_live(1)
        second = until("second")
        wait_live(2)
        older = mac._NORMAL_DENIAL_ACTIVE
        stop("first")
        first[0].join(60)
        live = list(mac._NORMAL_LIVE_LAUNCHES.values())
        same = len(live) == 1 and mac._NORMAL_DENIAL_ACTIVE is live[0] and live[0] is not older
        stop("second")
        second[0].join(60)
        print(json.dumps([same, left_behind()]))
    ''', tmp_path, config)
    assert seen == [True, {}], seen
