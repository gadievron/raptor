"""A launch counts as over only when its helpers outside the namespace are too.

The relay of the egress proxy and the tracer of audit mode run outside the
launch's PID namespace, so the end of the namespace says nothing about them.
Every case has real children in a fresh interpreter; a new key is the witness,
because only a proven end of all launches admits one.
"""

import sys
import textwrap

import pytest

from core.security.tests.test_late_key_loaders import fresh  # noqa: F401 — fixture

pytestmark = pytest.mark.skipif(
    sys.platform != "linux", reason="Linux launch protection")

one_key = pytest.mark.parametrize("fresh", ["scorecard"], indirect=True)

_CASE = '''
import signal, socket
from core.sandbox import _helper_proof, _proxy_bridge, parser_jail
from core.security import _normal_launch_retirement as retirement

parser_jail._READY_TIMEOUT_S = 60  # A busy test machine is not the subject here.
PROXY = dict(block_network=False, use_egress_proxy=True, proxy_hosts=["example.invalid"])
AUDIT = dict(audit=True)

def stat(pid):
    try:
        text = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    state, parent = text.rpartition(")")[2].split()[:2]
    return state, int(parent)

def alive(pid):
    seen = stat(pid)
    return seen is not None and seen[0] not in "ZX"

def children(pid):
    return [int(entry) for entry in os.listdir("/proc")
            if entry.isdigit() and (stat(entry) or (0, 0))[1] == pid]

def depth(pid):
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith("NSpid:"):
            return len(line.split()) - 1

def tree():
    """The launch's own processes, once its command runs."""
    own = children(os.getpid())
    [setup] = [pid for pid in own if children(pid)]
    under = children(setup)
    [init] = [pid for pid in under if depth(pid) == 2]
    found = dict(setup=setup, init=init, target=min(children(init)))
    found.update(("relay", pid) for pid in under if depth(pid) == 1)
    found.update(("tracer", pid) for pid in own
                 if b"core.sandbox.tracer" in Path(f"/proc/{pid}/cmdline").read_bytes())
    return found

def during(work, script, **options):
    """Launch *script* on this thread and run *work* beside it once it is up."""
    folder = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
    box = []
    def wait():
        deadline = time.monotonic() + 60
        while not os.path.exists(folder + "/up"):
            if time.monotonic() > deadline:
                return
            time.sleep(0.01)
        box.append(attempt(work))
        Path(folder, "stop").touch()
    thread = threading.Thread(target=wait)
    thread.start()
    settings = {**PROXY, **options, "target": folder, "output": folder}
    done = attempt(lambda: launch("/usr/bin/python3", "-I", "-c", _UNTIL + script, folder,
                                  **settings).returncode)
    thread.join(90)
    assert box, f"the command never came up: {done}"
    return done, box[0]

_UNTIL = """
import os, socket, sys, time
folder = sys.argv[1]
def up_until_told():
    open(folder + "/up", "w").close()
    while not os.path.exists(folder + "/stop"):
        time.sleep(0.02)
def connect():
    host, port = os.environ["HTTPS_PROXY"].split("//")[1].rstrip("/").split(":")
    peer = socket.create_connection((host, int(port)), 20)
    peer.sendall(b"CONNECT example.invalid:443 HTTP/1.1\\\\r\\\\n")  # And never the rest.
    return peer
"""
'''


def _run(fresh, body, **options):  # noqa: F811
    return fresh(_CASE + textwrap.dedent(body), **options)


@pytest.mark.parametrize("config", [True, False], ids=["config", "no-config"])
def test_every_late_key_loads_after_a_proxied_launch(fresh, config):  # noqa: F811
    seen = _run(fresh, '''
        assert launch("/bin/true").returncode == 0
        assert launch("/bin/true", **PROXY).returncode == 0
        assert launch("/bin/true").returncode == 0
        report(loaded=load(), later=launch("/bin/true", **PROXY).returncode, again=load(),
               failed=mac._NORMAL_DENIAL_FAILURE)
    ''', config=config)
    assert seen == {"loaded": True, "later": 0, "again": True, "failed": False, "size": 32}


@one_key
@pytest.mark.parametrize("victim", ["setup", "relay", "init", "target"])
def test_a_killed_process_never_leaves_another_one_behind_a_new_key(fresh, victim):  # noqa: F811
    seen = _run(fresh, f'''
        def strike():
            pids = tree()
            os.kill(pids[{victim!r}], signal.SIGKILL)
            return pids
        code, pids = during(strike, "connect(); up_until_told()")
        left = [name for name, pid in pids.items() if alive(pid)]
        loaded = attempt(load) is True
        report(code=str(code), left=left, loaded=loaded, known=not retirement._UNKNOWN_HISTORY)
    ''')
    # Without the setup process, which ends the relay, the outcome depends on
    # the relay's own speed. A key may still load only when nothing is left.
    assert not (seen["loaded"] and seen["left"]), seen
    assert seen["loaded"] == seen["known"], seen
    if victim != "setup":
        assert seen["loaded"] and seen["left"] == [], seen


@one_key
def test_a_surviving_relay_with_an_open_proxy_socket_bars_new_keys(fresh):  # noqa: F811
    seen = _run(fresh, '''
        def strike():
            pids = tree()
            os.kill(pids["relay"], signal.SIGSTOP)  # It cannot notice the end.
            os.kill(pids["setup"], signal.SIGKILL)
            return pids
        code, pids = during(strike, "peer = connect(); up_until_told()")
        relay = pids["relay"]
        sockets = [link for link in (os.readlink(f"/proc/{relay}/fd/{fd}")
                   for fd in os.listdir(f"/proc/{relay}/fd")) if link.startswith("socket:")]
        outcome, survived = attempt(load), alive(relay)
        os.kill(relay, signal.SIGKILL)
        report(code=str(code), outcome=outcome, survived=survived, sockets=len(sockets),
               failed=mac._NORMAL_DENIAL_FAILURE, after=attempt(load))
    ''')
    assert seen["survived"] and seen["sockets"] >= 3, seen  # Listener and both ends.
    assert "Refused: " in seen["outcome"] and seen["failed"] is True, seen
    assert "Refused: " in seen["after"] and seen["size"] is None, seen
    assert seen["code"] == "-9", seen  # The launch still reports how it ended.


@one_key
def test_descendants_that_left_their_parent_are_gone_before_a_new_key(fresh):  # noqa: F811
    seen = _run(fresh, '''
        script = "\\n".join((  # Leave the parent and its session; keep the connection.
            "peer = connect()", "for turn in range(2):", "    if os.fork():",
            "        if turn == 0: os.wait(); up_until_told()", "        os._exit(0)",
            "    os.setsid()", "time.sleep(600)"))
        def look():
            pids = tree()
            deadline = time.monotonic() + 30
            while len(children(pids["init"])) < 2:  # Adopted by the namespace's first.
                assert time.monotonic() < deadline
                time.sleep(0.02)
            return children(pids["init"])
        code, inside = during(look, script)
        left = [pid for pid in inside if alive(pid)]
        report(code=code, inside=len(inside), left=left, loaded=attempt(load))
    ''')
    assert (seen["code"], seen["inside"], seen["left"], seen["loaded"]) == (0, 2, [], True), seen


@one_key
def test_the_relay_can_create_no_process_or_thread(fresh):  # noqa: F811
    seen = _run(fresh, '''
        out = Path(tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])) / "tried"
        real = _proxy_bridge._run_bridges
        def bridges(*args):
            import _thread
            tried = []
            for work in (os.fork, lambda: os.posix_spawn("/bin/true", ["true"], {}),
                         lambda: _thread.start_new_thread(time.sleep, (0,))):
                try:
                    if work() == 0:
                        os._exit(0)
                    tried.append("created")
                except (OSError, RuntimeError) as error:
                    tried.append(type(error).__name__)
            out.write_text(json.dumps(tried))
            real(*args)
        _proxy_bridge._run_bridges = bridges
        code = during(lambda: None, "connect(); up_until_told()")[0]
        report(code=code, tried=json.loads(out.read_text()), loaded=attempt(load))
    ''')
    assert seen["tried"] == ["PermissionError", "PermissionError", "RuntimeError"], seen
    assert seen["code"] == 0 and seen["loaded"] is True, seen


@one_key
@pytest.mark.parametrize("confined", [True, False])
def test_a_parser_worker_started_during_the_publication_is_gone_before_the_key(
        fresh, confined):  # noqa: F811
    seen = _run(fresh, f'''
        launch("/bin/true", **PROXY)
        real, pids = mac._normal_key_publication_available, []
        def available():
            free = real()
            if free and not pids:  # The proxy starts one after the check.
                jail = parser_jail.get_parser_jail()
                jail.start()
                pids.append(jail._proc.pid)
                if not {confined}: parser_jail._ran_unconfined.set()
            return free
        mac._normal_key_publication_available = available
        outcome = attempt(load)
        report(outcome=outcome, started=len(pids), left=[pid for pid in pids if alive(pid)])
    ''')
    assert (seen["started"], seen["left"]) == (1, []), seen
    if confined:
        assert (seen["outcome"], seen["size"]) == (True, 32), seen
    else:
        assert "Refused: " in str(seen["outcome"]) or "Error: " in str(seen["outcome"]), seen
        assert not seen["size"], seen  # No key bytes were written.


@one_key
def test_no_parser_worker_starts_until_the_new_key_is_loaded(fresh):  # noqa: F811
    seen = _run(fresh, """
        launch("/bin/true", **PROXY)
        parser_jail._ROUNDTRIP_TIMEOUT_S = 60
        real, box = retirement._commit_original_publication, []
        request = b"CONNECT a.example:443 HTTP/1.1\\r\\n"
        proxy = threading.Thread(target=lambda: box.append(
            attempt(lambda: parser_jail._jail.parse(request).host)))
        def commit(*args):  # The key is read or written once this returns.
            real(*args)
            proxy.start()
            proxy.join(3)
            box.append(parser_jail._jail._proc is None)
        retirement._commit_original_publication = commit
        loaded = attempt(load)
        proxy.join(90)
        report(loaded=loaded, box=box, later=launch("/bin/true", **PROXY).returncode)
    """)
    assert seen == {"loaded": True, "box": [True, "a.example"], "later": 0, "size": 32}


@one_key
def test_a_request_just_ahead_of_the_new_key_starts_no_parser_worker(fresh):  # noqa: F811
    # It passed the wait before starts were forbidden, and asks for the worker after.
    seen = _run(fresh, """
        launch("/bin/true", **PROXY)
        real, allowed, box = retirement._commit_original_publication, parser_jail.PARSER_STARTS_ALLOWED, []
        passed, go = threading.Event(), threading.Event()
        class Paused:
            def wait(self, timeout=None):
                answer = allowed.wait(timeout)
                passed.set()
                go.wait(60)
                return answer
            def __getattr__(self, name):
                return getattr(allowed, name)
        parser_jail.PARSER_STARTS_ALLOWED = Paused()
        request = b"CONNECT a.example:443 HTTP/1.1\\r\\n"
        parser_jail._ROUNDTRIP_TIMEOUT_S = 120  # The pause is not the subject here.
        proxy = threading.Thread(target=lambda: box.append(
            attempt(lambda: parser_jail._jail.parse(request).host)))
        proxy.start()
        assert passed.wait(60)
        def commit(*args):  # The key is read or written once this returns.
            real(*args)
            go.set()
            proxy.join(60)
            box.append(parser_jail._jail._proc is None)
        retirement._commit_original_publication = commit
        loaded = attempt(load)
        parser_jail.PARSER_STARTS_ALLOWED = allowed
        again = attempt(lambda: parser_jail._jail.parse(request).host)
        report(loaded=loaded, box=box, again=again, later=launch("/bin/true", **PROXY).returncode)
    """)
    refused, no_worker = seen.pop("box")
    assert "no parser worker may start while a new key is loaded" in refused and no_worker, refused
    assert seen == {"loaded": True, "again": "a.example", "later": 0, "size": 32}


@one_key
@pytest.mark.parametrize("idle", [True, False])
def test_an_interrupted_worker_check_keeps_no_lock(fresh, idle):  # noqa: F811
    # Ctrl-C at every line and after every call of the check, one at a time.
    seen = _run(fresh, f"""
        launch("/bin/true", **PROXY)
        jail, monitor, state = parser_jail._jail, sys.monitoring, dict(left=0, place=None)
        codes = [work.__code__ for work in (type(jail).retire, type(jail)._retire)]
        def due(where, what):
            if where in codes and state["left"]:
                state["left"] -= 1
                if not state["left"]:
                    state["place"] = str(what)
                    raise KeyboardInterrupt("planted")
        monitor.use_tool_id(4, "interrupts")
        events = monitor.events.LINE | monitor.events.CALL | monitor.events.PY_START
        monitor.register_callback(4, monitor.events.LINE, lambda where, line: due(where, line))
        monitor.register_callback(4, monitor.events.C_RETURN, lambda where, *_: due(where, "call"))
        monitor.register_callback(4, monitor.events.PY_START, lambda where, _:
                                  due(sys._getframe(2).f_code, "entering " + where.co_name))
        number, held = 0, []
        while True:
            number += 1
            state.update(left=number, place=None)
            monitor.set_events(4, events)
            try:
                jail.retire(idle={idle})
            except KeyboardInterrupt:
                pass
            finally:
                monitor.set_events(4, 0)
            if state["place"] is None:
                break
            if jail._lock.held():
                held.append(state["place"])
                jail._lock.release()
        report(number=number, held=held, parsed=attempt(
            lambda: jail.parse(b"CONNECT a.example:443 HTTP/1.1\\r\\n").host))
    """)
    assert seen["held"] == [] and seen["number"] > 10 and seen["parsed"] == "a.example", seen


@one_key
def test_a_worker_that_may_start_processes_bars_new_keys(fresh):  # noqa: F811
    seen = _run(fresh, """
        real = parser_jail.ParserJail._read_ready_frame
        def may_start_processes(self, sock):
            return {**real(self, sock), "childless": False}
        parser_jail.ParserJail._read_ready_frame = may_start_processes
        code = launch("/bin/true", **PROXY).returncode
        report(code=code, outcome=attempt(load))
    """)
    assert seen["code"] == 0 and seen["size"] is None, seen
    assert "Refused: " in str(seen["outcome"]), seen


@one_key
def test_parser_workers_start_again_after_a_key_that_failed_to_load(fresh):  # noqa: F811
    seen = _run(fresh, """
        launch("/bin/true", **PROXY)
        real = retirement._commit_original_publication
        def commit(*args):
            real(*args)
            raise OSError("disk full")
        retirement._commit_original_publication = commit
        loaded = attempt(load)
        parsed = attempt(lambda: parser_jail._jail.parse(b"CONNECT a.example:443 HTTP/1.1\\r\\n").host)
        report(loaded=str(loaded), parsed=parsed)
    """)
    assert seen["loaded"] != "True" and seen["parsed"] == "a.example", seen


@one_key
@pytest.mark.parametrize("how", ["loader", "own-reader"])
def test_a_key_beside_a_launch_that_cannot_be_proven_is_refused_for_good(fresh, how):  # noqa: F811
    # The launch is already uncertain, although nothing before it was.
    seen = _run(fresh, f"""
        def refuse(*_):
            raise _helper_proof.HelperProofUnavailable("not here")
        _helper_proof.prepare = refuse
        def ask():
            path = Path(os.environ["XDG_DATA_HOME"], "raptor", "another.key")
            return dict(asked=attempt(load if {how!r} == "loader" else lambda: mac.load_or_create_key(
                            path, key_len=32, warn=lambda *_: None)),
                        lost=retirement._UNKNOWN_HISTORY, failed=mac._NORMAL_DENIAL_FAILURE)
        code, seen = during(ask, "up_until_told()")
        report(code=code, **seen)
    """)
    assert (seen["code"], seen["lost"], seen["failed"], seen["size"]) == (0, False, False, None), seen
    if how == "loader":
        assert seen["asked"].startswith("ParentDataExclusionRefused: "), seen
        assert "Start RAPTOR again" in seen["asked"], seen
    else:
        assert seen["asked"].startswith("ExistingKeyRefused: "), seen


_UNPROVEN = {
    "unsupported": '''
        def refuse(*_):
            raise _helper_proof.HelperProofUnavailable("not here")
        _helper_proof.prepare = refuse
    ''',
    "filter-without-effect": '''
        _helper_proof._instructions = lambda *_: [(0x06, 0, 0, _helper_proof._ALLOW)]
    ''',
    "silent": '''
        _helper_proof.prove = lambda sock, _: sock.close()
    ''',
    "dead-before-it-spoke": '''
        _helper_proof.prove = lambda *_: os.kill(os.getpid(), signal.SIGKILL)
    ''',
    "handle-of-another-process": '''
        real_open, raptor = os.pidfd_open, os.getpid()
        os.pidfd_open = lambda pid, flags=0: real_open(
            pid if os.getpid() in (raptor, 1) else raptor, flags)
    ''',
    "handle-of-a-process-that-ends": '''
        decoy = subprocess.Popen(["/bin/sleep", "100"])  # Not started by this launch.
        real_open, raptor = os.pidfd_open, os.getpid()
        os.pidfd_open = lambda pid, flags=0: real_open(
            pid if os.getpid() in (raptor, 1) else decoy.pid, flags)
        real_helpers = retirement._Native.helpers_retired
        def check(self):
            decoy.kill()
            decoy.wait()
            return real_helpers(self)
        retirement._Native.helpers_retired = check
    ''',
    "handle-without-the-message": '''
        _helper_proof._PROVEN = b"H1"
        real_prove = _helper_proof.prove
        def prove(sock, prepared):
            _helper_proof._PROVEN = b"U1"
            real_prove(sock, prepared)
        _helper_proof.prove = prove
    ''',
    "forgotten-by-the-launcher": '''
        _helper_proof.receive = lambda sock, *_: sock.close()
    ''',
    "unconfined-parser": '''
        parser_jail._ran_unconfined.set()
    ''',
}


@one_key
@pytest.mark.parametrize("reason", _UNPROVEN)
def test_an_unproven_relay_bars_new_keys_for_good(fresh, reason):  # noqa: F811
    seen = _run(fresh, textwrap.dedent(_UNPROVEN[reason]) + textwrap.dedent('''
        code = attempt(lambda: launch("/bin/echo", "ran", **PROXY).stdout)
        later = launch("/bin/true").returncode
        report(code=code, later=later, outcome=attempt(load), failed=mac._NORMAL_DENIAL_FAILURE)
    '''))
    # The commands themselves still run.
    assert (seen["code"], seen["later"]) == ("ran\n", 0), seen
    assert "Refused: " in str(seen["outcome"]) and "Busy" not in seen["outcome"], seen
    assert seen["failed"] is True and seen["size"] is None, seen


@one_key
def test_a_key_beside_a_proxied_launch_is_busy_and_loads_after_it(fresh):  # noqa: F811
    seen = _run(fresh, '''
        calls = count_loads()
        code, outcome = during(load, "connect(); up_until_told()")
        report(code=code, outcome=outcome, touched=len(calls), after=attempt(load))
    ''')
    assert seen["outcome"].startswith("KeyBusyRefused: ") and seen["touched"] == 0, seen
    assert (seen["code"], seen["after"]) == (0, True), seen


@one_key
@pytest.mark.parametrize("first", ["proxied", "plain"])
def test_overlapping_proxied_launches_admit_no_new_key(fresh, first):  # noqa: F811
    seen = _run(fresh, f'''
        first, second = (PROXY, dict()) if {first!r} == "proxied" else (
            dict(block_network=True, use_egress_proxy=False, proxy_hosts=None), PROXY)
        code, inner = during(lambda: launch("/bin/true", **second).returncode,
                             "up_until_told()", **first)
        known = not retirement._UNKNOWN_HISTORY
        report(codes=[code, inner], known=known, busy=attempt(load),
               later=attempt(lambda: launch("/bin/true").returncode))
    ''')
    assert seen["codes"] == [0, 0] and seen["known"], seen
    assert "Refused: " in str(seen["busy"]), seen


@one_key
@pytest.mark.parametrize("moment", ["before-receive", "before-attach", "after-attach",
                                    "before-completion"])
def test_an_interrupt_leaves_no_handle_and_no_proof(fresh, moment):  # noqa: F811
    seen = _run(fresh, f'''
        assert launch("/bin/true").returncode == 0  # Imports and caches are warm.
        launch("/bin/true", **PROXY)
        lasting = set(children(os.getpid()))
        def handles():
            links = []
            for fd in os.listdir("/proc/self/fd"):
                try:
                    links.append(os.readlink(f"/proc/self/fd/{{fd}}"))
                except OSError:
                    pass
            return sum("pidfd" in link for link in links), sum("socket" in link for link in links)
        before, moment = handles(), {moment!r}
        def interrupt(*_):
            raise KeyboardInterrupt
        owner = retirement._Native
        attach, receive = owner.attach_helper_fd, _helper_proof.receive
        if moment == "before-receive":
            def stop(sock, *_):
                try:
                    interrupt()
                finally:
                    sock.close()
            _helper_proof.receive = stop
        elif moment == "before-attach":
            owner.attach_helper_fd = interrupt
        elif moment == "after-attach":
            def late(self, *args):
                attach(self, *args)
                self.dispatch.uncertain = True
                raise KeyboardInterrupt
            owner.attach_helper_fd = late
        else:
            complete = owner.complete_native_cleanup
            owner.complete_native_cleanup = interrupt
        outcome = attempt(lambda: launch("/bin/sleep", "60" if moment != "before-completion"
                                         else "0", **PROXY).returncode)
        owner.attach_helper_fd, _helper_proof.receive = attach, receive
        if moment == "before-completion":
            owner.complete_native_cleanup = complete
        left = [Path(f"/proc/{{pid}}/cmdline").read_text() for pid in children(os.getpid())
                if alive(pid) and pid not in lasting]
        report(outcome=outcome, same=before == handles(), left=left,
               live=len(mac._NORMAL_LIVE_LAUNCHES), later=launch("/bin/true").returncode,
               key=attempt(load))
    ''')
    assert seen["outcome"].startswith("KeyboardInterrupt"), seen
    assert seen["same"] and seen["left"] == [] and seen["live"] == 0 and seen["later"] == 0, seen
    assert "Refused: " in str(seen["key"]) and seen["size"] is None, seen


@pytest.mark.parametrize("config", [True, False], ids=["config", "no-config"])
def test_every_late_key_loads_after_an_audited_launch(fresh, config):  # noqa: F811
    seen = _run(fresh, '''
        assert launch("/bin/true", **AUDIT).returncode == 0
        assert launch("/bin/true", **AUDIT, **PROXY).returncode == 0
        report(loaded=load(), later=launch("/bin/true", **AUDIT).returncode, again=load(),
               failed=mac._NORMAL_DENIAL_FAILURE)
    ''', config=config)
    assert seen == {"loaded": True, "later": 0, "again": True, "failed": False, "size": 32}


@one_key
@pytest.mark.parametrize("victim", ["setup", "relay", "init", "target", "tracer"])
def test_audited_no_killed_process_leaves_another_behind_a_new_key(fresh, victim):  # noqa: F811
    seen = _run(fresh, f'''
        def strike():
            pids = tree()
            os.kill(pids[{victim!r}], signal.SIGKILL)
            return pids
        code, pids = during(strike, "connect(); up_until_told()", **AUDIT)
        left = [name for name, pid in pids.items() if alive(pid)]
        report(names=sorted(pids), left=left, loaded=attempt(load) is True,
               known=not retirement._UNKNOWN_HISTORY)
    ''')
    assert seen["names"] == ["init", "relay", "setup", "target", "tracer"], seen
    assert not (seen["loaded"] and seen["left"]), seen
    assert seen["loaded"] == seen["known"], seen


@one_key
def test_the_tracer_can_create_no_process(fresh):  # noqa: F811
    seen = _run(fresh, '''
        def look():
            text = Path(f"/proc/{tree()['tracer']}/status").read_text()
            mine = Path("/proc/self/status").read_text()
            read = lambda text: {name: value.strip() for name, _, value in
                                 (line.partition(":") for line in text.splitlines())}
            return read(text)["Seccomp"], (int(read(text)["Seccomp_filters"])
                                           - int(read(mine)["Seccomp_filters"]))
        code, seen = during(look, "up_until_told()", **AUDIT)
        report(code=code, seen=seen, loaded=attempt(load))
    ''')
    assert (seen["code"], seen["seen"], seen["loaded"]) == (0, ["2", 1], True), seen


@one_key
@pytest.mark.parametrize("reason", ["unsupported", "filter-without-effect", "silent",
                                    "handle-of-another-process", "handle-without-the-message",
                                    "forgotten-by-the-launcher"])
def test_an_unproven_tracer_bars_new_keys_for_good(fresh, reason):  # noqa: F811
    seen = _run(fresh, textwrap.dedent(_UNPROVEN[reason]) + textwrap.dedent('''
        code = attempt(lambda: launch("/bin/echo", "ran", **AUDIT).stdout)
        report(code=code, outcome=attempt(load), failed=mac._NORMAL_DENIAL_FAILURE)
    '''))
    assert seen["code"] == "ran\n", seen
    assert "Refused: " in str(seen["outcome"]) and seen["failed"] is True, seen
    assert seen["size"] is None, seen


@one_key
def test_a_tracer_that_outlives_its_launch_bars_new_keys(fresh):  # noqa: F811
    seen = _run(fresh, '''
        from core.sandbox import _spawn
        reaped = []
        _spawn._reap_tracer = lambda pid, timeout_s=2.0: reaped.append(pid)  # Gives up.
        real = os.execvpe
        def execvpe(file, argv, env):  # The tracer does its work and then stays.
            if "core.sandbox.tracer" not in argv:
                return real(file, argv, env)
            at = argv.index("-m")
            stay = ("import runpy, sys, time\\ntry:\\n    runpy.run_module(sys.argv.pop(1), "
                    "run_name='__main__')\\nfinally:\\n    time.sleep(100)")
            real(file, [*argv[:at], "-c", stay, *argv[at + 1:]], env)
        os.execvpe = execvpe
        code = launch("/bin/echo", "ran", **AUDIT).stdout
        [tracer] = reaped
        survived, outcome = alive(tracer), attempt(load)
        os.kill(tracer, signal.SIGKILL)
        report(survived=survived, outcome=outcome, code=code)
    ''')
    assert seen["code"] == "ran\n" and seen["survived"], seen
    assert "Refused: " in str(seen["outcome"]) and seen["size"] is None, seen


@one_key
def test_the_lasting_parser_worker_cannot_reach_a_key(fresh):  # noqa: F811
    # The proxy's shared worker reads a target's bytes and outlives the launch.
    seen = _run(fresh, '''
        from core.sandbox import _parser_jail_child as child
        from core.sandbox.landlock import _make_landlock_preexec, check_landlock_available
        assert launch("/bin/true", **PROXY).returncode == 0
        worker = parser_jail.get_parser_jail()
        status = Path(f"/proc/{worker._proc.pid}/limits").read_text()
        [forks] = [line.split()[2:4] for line in status.splitlines() if "processes" in line]
        loaded, box = load(), Path(tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])) / "seen"
        channel, peer = socket.socketpair()
        confined = check_landlock_available()
        if os.fork() == 0:  # The worker's own confinement, applied by its own code.
            _make_landlock_preexec([], readable_paths=child._readable_code_paths(),
                                   deny_all_tcp_connect=True, fail_raise=True)()
            tried = [attempt(lambda: KEY.read_bytes() and "read"),
                     attempt(lambda: KEY.with_name("new.key").write_bytes(b"x") and "written")]
            channel.sendall(json.dumps(tried).encode())
            os._exit(0)
        report(forks=forks, tried=json.loads(peer.recv(4096)), loaded=loaded,
               landlocked=worker.landlocked, confined=confined)
    ''')
    if not seen["confined"]:
        pytest.skip("this kernel has no Landlock; such a launch stays unproven")
    assert seen["loaded"] is True and seen["landlocked"] is True, seen
    assert seen["forks"] == ["0", "0"], seen
    assert all(text.startswith("PermissionError") for text in seen["tried"]), seen
