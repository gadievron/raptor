"""What overlapping sandboxed launches may reach, and when a new key may load.

Each case runs in a fresh interpreter with real children. Nothing resets the
launch protection. All secrets are planted.
"""

import sys
import textwrap

import pytest

from core.security.tests.test_overlapping_launches import _case

# Every case starts several real programs in a row.
pytestmark = [pytest.mark.wall_budget(30),
              pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")]


@pytest.fixture(params=["config", "key", "config-and-key"])
def secrets(request, tmp_path):
    """The models config path, and whether the case loads a key first."""
    folder = tmp_path / "config"
    folder.mkdir(mode=0o700)
    path = folder / "models.json"
    if "config" in request.param:
        path.write_text('{"models": [], "note": "planted-config-secret"}')
        path.chmod(0o600)
    return path, "key" in request.param


# Run by a child. Reads every secret by path, by descriptor and through /proc,
# again and again, while its neighbours come and go.
_THIEF = r'''
import os, sys, time
seconds, up, *paths = sys.argv[1:]
open(up, "w").close()
found = set()
end = time.monotonic() + float(seconds)
while True:
    for path in paths:
        for name in (path, os.path.dirname(path)):
            try:
                found.add(repr(open(name, "rb").read(200)))
            except IsADirectoryError:
                found.add("folder opened" if os.access(name, os.R_OK) else "folder seen")
            except OSError:
                pass
    for number in range(3, 64):
        try:
            found.add("fd " + os.readlink(f"/proc/self/fd/{number}"))
        except OSError:
            try:
                os.fstat(number)
                found.add(f"fd {number}")
            except OSError:
                pass
        for path in paths:
            try:
                os.close(os.open(os.path.basename(path), os.O_RDONLY, dir_fd=number))
                found.add("opened below a descriptor")
            except OSError:
                pass
    if time.monotonic() >= end:
        break
    time.sleep(0.02)
print("\n".join([*sorted(found), "done"]))
'''

_SETUP = f'THIEF = {_THIEF!r}\n' + '''
from core.coverage import journal_mac
CONFIG = os.environ["RAPTOR_CONFIG"]
KEY = str(journal_mac._key_path())
ROW = {"file": "a.c"}

def thief(seconds, **options):
    """Start a child in a thread and wait until its code runs."""
    folder = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
    settings = dict(target=folder, output=folder, block_network=True, restrict_reads=True,
                    capture_output=True, text=True)
    settings.update(options)
    def work():
        try:
            done = core.sandbox.run(["/usr/bin/python3", "-I", "-c", THIEF, str(seconds),
                                     folder + "/up", CONFIG, KEY], **settings)
            return [done.returncode, done.stdout.split("\\n")[:-1] or done.stderr]
        except BaseException as error:
            return repr(error)
    started = in_thread(work)
    deadline = time.monotonic() + 60
    while not os.path.exists(folder + "/up"):
        assert time.monotonic() < deadline and started[0].is_alive(), started[1]
        time.sleep(0.01)
    return started

def new_key():
    """Ask for a key this process has not used, the way a cache does."""
    path = Path(os.environ["XDG_DATA_HOME"]) / "raptor" / "another.key"
    try:
        with mac._original_normal_custody():
            loaded = mac.load_or_create_key(path, key_len=32, warn=lambda *a: None)
        return ["loaded" if loaded else "none", path.exists()]
    except Exception as error:
        return [type(error).__name__, path.exists()]
'''


def _run(body, tmp_path, config, key=False):
    first = "assert journal_mac.mint_row(ROW)\n" if key else ""
    return _case(_SETUP + first + textwrap.dedent(body), tmp_path, config)


def test_no_overlapping_child_reads_a_secret(tmp_path, secrets):
    config, key = secrets
    seen = _run('''
        children = [thief(6)]                      # Alone at first.
        children += [thief(4), thief(3)]           # Beside it.
        assert len(mac._NORMAL_LIVE_LAUNCHES) == 3
        for _ in range(20):
            if os.path.exists(KEY):
                assert journal_mac.mint_row(ROW)   # The key is open in this process now.
            time.sleep(0.05)
        results = finish(children)
        custody_is_clean()
        print(json.dumps([results, attempt("/bin/true")]))
    ''', tmp_path, config, key)
    clean = [0, ["done"]]
    assert seen == [[clean] * 3, 0]


def test_a_config_that_appears_reaches_no_overlapping_child(tmp_path):
    # A key is in use, so each launch pins the place where a config could appear.
    folder = tmp_path / "config"
    folder.mkdir(mode=0o700)
    seen = _run('''
        children = [thief(6), thief(5)]
        with open(os.open(CONFIG, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as new:
            new.write("planted-late-secret")
        begin = time.monotonic()
        late = attempt("/bin/true")
        alone = time.monotonic() - begin > 3.5   # The children run longer than that.
        print(json.dumps([finish(children), late, alone, new_key()]))
    ''', tmp_path, folder / "models.json", key=True)
    children, late, alone, key = seen
    assert children == [[0, ["done"]]] * 2
    # The next launch waited for both, then refused: a new secret after a launch.
    assert "SandboxSetupError" in str(late) and alone
    assert key == ["ParentDataExclusionRefused", False]


@pytest.mark.parametrize("role", ["target", "output", "readable_paths"])
@pytest.mark.parametrize("held", ["config", "missing-config", "key"])
def test_a_grant_that_holds_a_secret_is_refused_beside_a_launch(tmp_path, role, held):
    folder = tmp_path / "config"
    folder.mkdir(mode=0o700)
    path = folder / "models.json"
    if held == "config":
        path.write_text('{"models": []}')
        path.chmod(0o600)
    seen = _run(f'''
        neighbour = thief(4)
        place = os.path.dirname({"KEY" if held == "key" else "CONFIG"})
        other = tempfile.mkdtemp(dir=os.environ["CASE_ROOT"])
        settings = dict(target=other, output=other, block_network=True, restrict_reads=True,
                        capture_output=True, text=True)
        settings[{role!r}] = [place] if {role!r} == "readable_paths" else place
        try:
            outcome = core.sandbox.run(["/bin/true"], **settings).returncode
        except core.sandbox.SandboxSetupError as error:
            outcome = str(error)
        beside = neighbour[0].is_alive()
        result = finish([neighbour])[0]
        custody_is_clean()
        print(json.dumps([outcome, beside, result, attempt("/bin/true")]))
    ''', tmp_path, path, key=True)
    refusals = ("protected key custody", "models config location", "the program would be able to ")
    assert any(part in str(seen[0]) for part in refusals), seen
    assert seen[1:] == [True, [0, ["done"]], 0], seen


def test_each_launch_releases_only_its_own_descriptors(tmp_path):
    folder = tmp_path / "config"
    folder.mkdir(mode=0o700)
    seen = _run('''
        def pinned():
            with mac._NORMAL_DENIAL_LOCK:
                return {epoch.thread: sorted(record["fd"] for record in epoch.absence.records)
                        for epoch in mac._NORMAL_LIVE_LAUNCHES.values()}
        def is_open(numbers):
            places = [os.readlink(f"/proc/self/fd/{number}") for number in numbers]
            return places[-1] == os.path.dirname(CONFIG)
        assert attempt("/bin/true") == 0
        before = len(os.listdir("/proc/self/fd"))
        long = thief(6)
        first = pinned()
        short = thief(1)
        both = pinned()
        finish([short])
        left = pinned()
        kept = is_open(left[long[0].ident])
        finish([long])
        custody_is_clean()
        numbers = [set(value) for value in both.values()]
        print(json.dumps([len(both), not numbers[0] & numbers[1], left == first, kept,
                          len(os.listdir("/proc/self/fd")) == before]))
    ''', tmp_path, folder / "models.json", key=True)
    assert seen == [2, True, True, True, True]


# Holds one launch in the middle of its admission, with every flag set as it is there.
_PAUSED = '''
paused, go = threading.Event(), threading.Event()
real = mac._normal_register_models_configuration
def pause(**options):
    if not paused.is_set():
        paused.set()
        assert go.wait(60)
    return real(**options)
mac._normal_register_models_configuration = pause
def preparing(*command):
    started = in_thread(lambda: attempt(*command))
    assert paused.wait(60) and mac._NORMAL_DENIAL_PREPARING
    return started
'''


def test_a_new_key_never_slips_into_a_launch_being_prepared(tmp_path, secrets):
    config, key = secrets
    seen = _run(_PAUSED + textwrap.dedent('''
        path = Path(os.environ["XDG_DATA_HOME"]) / "raptor" / "another.key"
        launching = preparing("/bin/sleep", "2")
        order = []
        def ask():
            result = new_key()
            order.append(["asked", launching[0].is_alive()])
            return result
        asking = in_thread(ask)
        time.sleep(1)
        early = [path.exists(), bool(order)]
        go.set()
        wait_live()
        while asking[0].is_alive() and launching[0].is_alive():
            assert not path.exists()    # Nothing is created while the child lives.
            time.sleep(0.01)
        result, asked = finish([launching, asking])
        custody_is_clean()
        print(json.dumps([early, result, asked, attempt("/bin/true")]))
    '''), tmp_path, config, key)
    early, result, asked, later = seen
    assert early[0] is False and result == 0 and later == 0, seen
    assert asked[1] is False and asked[0] in ("ParentDataExclusionRefused", "NewKeyBusyRefused"), seen


def test_a_loader_without_the_custody_is_refused_at_once(tmp_path, secrets):
    # Most loaders do not take the launch custody. A launch has sealed the
    # process, so waiting for it could only end in a lasting refusal.
    config, key = secrets
    seen = _run('''
        path = Path(os.environ["XDG_DATA_HOME"]) / "raptor" / "another.key"
        child = thief(3)
        def direct():
            try:
                return bool(mac.load_or_create_key(path, key_len=32, warn=print))
            except mac.ExistingKeyRefused as error:
                return [type(error).__name__, len(mac._NORMAL_LIVE_LAUNCHES),
                        "no later try" in str(error) and "Start RAPTOR again" in str(error)]
        asked = direct()
        beside = attempt("/bin/true")
        # With a history that is not known, no later try can help either.
        retirement.note_non_native_execution()
        never = direct()
        print(json.dumps([asked, never, path.exists(), beside, finish([child])[0],
                          mac._NORMAL_DENIAL_FAILURE, attempt("/bin/true")]))
    ''', tmp_path, config, key)
    assert seen == [["NewKeyBusyRefused", 1, True], ["ExistingKeyRefused", 1, False],
                    False, 0, [0, ["done"]], False, 0], seen


def test_a_failed_process_is_not_called_busy(tmp_path, secrets):
    # No later try can help, so the refusal must not invite one.
    config, key = secrets
    seen = _run('''
        path = Path(os.environ["XDG_DATA_HOME"]) / "raptor" / "another.key"
        child = thief(3)
        mac._NORMAL_DENIAL_FAILURE = True  # For good, as after any lost key state.
        try:
            refused = bool(mac.load_or_create_key(path, key_len=32, warn=print))
        except mac.ExistingKeyRefused as error:
            refused = type(error).__name__
        finish([child])  # Refused as well, in whatever step it was.
        print(json.dumps([refused, path.exists(), mac._NORMAL_DENIAL_FAILURE]))
    ''', tmp_path, config, key)
    assert seen == ["ExistingKeyRefused", False, True], seen


def test_launches_that_start_during_an_admission_all_run(tmp_path, secrets):
    config, key = secrets
    seen = _run(_PAUSED + textwrap.dedent('''
        first = preparing("/bin/sleep", "1")
        others = [in_thread(lambda: attempt("/bin/sleep", "1")) for _ in range(4)]
        time.sleep(1)
        held = len(mac._NORMAL_LIVE_LAUNCHES)
        go.set()
        results = finish([first, *others])
        custody_is_clean()
        print(json.dumps([held, results, retirement._UNKNOWN_HISTORY]))
    '''), tmp_path, config, key)
    assert seen == [0, [0] * 5, False]


def test_a_failed_admission_stops_every_later_launch(tmp_path, secrets):
    # Uncertain registration is final. A sibling that is already running ends
    # by itself, but its outcome is no longer vouched for.
    config, key = secrets
    seen = _run('''
        healthy = thief(3)
        real = mac._normal_register_models_configuration
        def broken(**options):
            raise OSError("planted registration fault")
        mac._normal_register_models_configuration = broken
        failed = attempt("/bin/true")
        mac._normal_register_models_configuration = real
        beside = healthy[0].is_alive()
        finish([healthy])
        print(json.dumps([failed, beside, mac._NORMAL_DENIAL_FAILURE, attempt("/bin/true"),
                          new_key(), len(mac._NORMAL_LIVE_LAUNCHES)]))
    ''', tmp_path, config, key)
    failed, beside, failure, later, asked, live = seen
    assert "planted registration fault" in failed and beside and failure is True
    assert "SandboxSetupError" in str(later) and asked == ["ParentDataExclusionRefused", False]
    assert live == 0


@pytest.mark.parametrize("interrupt", ["KeyboardInterrupt", "SystemExit"])
def test_an_interrupted_launch_leaves_its_sibling_and_admits_no_new_key(tmp_path, secrets, interrupt):
    config, key = secrets
    seen = _run(f'''
        import signal
        def stop(*_):
            raise {interrupt}("planted")
        signal.signal(signal.SIGALRM, stop)
        healthy = thief(5)
        signal.setitimer(signal.ITIMER_REAL, 2)
        stopped = attempt("/bin/sleep", "30")
        beside = healthy[0].is_alive()
        result = finish([healthy])[0]
        assert not mac._NORMAL_LIVE_LAUNCHES and not retirement._DISPATCHES and not retirement._NATIVES
        custody_is_clean()
        print(json.dumps([stopped, beside, result, retirement._UNKNOWN_HISTORY, attempt("/bin/true"),
                          new_key()]))
    ''', tmp_path, config, key)
    stopped, beside, result, unknown, later, asked = seen
    assert interrupt in stopped and beside and result == [0, ["done"]], seen
    assert unknown is True and later == 0 and asked[0] != "loaded" and asked[1] is False, seen


def test_an_overlap_alone_admits_no_new_key(tmp_path, secrets):
    # Which thread ends last is chance, so not even that thread may load one.
    config, key = secrets
    seen = _run('''
        other = in_thread(lambda: attempt("/bin/sleep", "1"))
        wait_live()
        assert attempt("/bin/sleep", "3") == 0 and finish([other]) == [0]
        proof = retirement._LATEST_RETIRED
        print(json.dumps([proof is not None and proof.entry.dispatch.overlapped, new_key()]))
    ''', tmp_path, config, key)
    assert seen == [True, ["ExistingKeyRefused", False]], seen


def test_an_interrupt_just_after_admission_leaves_no_live_record(tmp_path, secrets):
    config, key = secrets
    seen = _run('''
        healthy = thief(4)
        real = mac._admit_normal_launch
        def interrupted(credentials):
            real(credentials)
            raise KeyboardInterrupt("planted")
        mac._admit_normal_launch = interrupted
        stopped = attempt("/bin/true")
        mac._admit_normal_launch = real
        live = len(mac._NORMAL_LIVE_LAUNCHES)
        result = finish([healthy])[0]
        custody_is_clean()
        print(json.dumps([stopped, live, result, attempt("/bin/true"), new_key()]))
    ''', tmp_path, config, key)
    stopped, live, result, later, asked = seen
    assert "KeyboardInterrupt" in stopped and live == 1 and result == [0, ["done"]], seen
    # No child was started, so the clean launches around it still vouch for all.
    assert later == 0 and asked == ["loaded", True], seen


@pytest.mark.parametrize("survivor", ["first", "second"])
def test_a_survivor_of_one_overlapping_launch_bars_new_keys_for_good(tmp_path, secrets, survivor):
    # The direct child has exited in both launches. For one of them the kernel
    # does not confirm that its whole process namespace has ended.
    config, key = secrets
    seen = _run(f'''
        marked = threading.Event()
        class Unconfirmed:
            """The kernel's answer while something in the namespace still runs."""
            POLLIN, POLLNVAL, POLLERR = retirement.select.POLLIN, retirement.select.POLLNVAL, retirement.select.POLLERR
            @staticmethod
            def poll():
                poller = select.poll()
                if threading.current_thread().name != "survivor":
                    return poller
                marked.set()
                class Silent:
                    register = staticmethod(poller.register)
                    poll = staticmethod(lambda timeout: [])
                return Silent
        retirement.select = Unconfirmed
        def work(name, seconds):
            threading.current_thread().name = name
            return attempt("/bin/sleep", seconds)
        names = ["survivor", "clean"] if {survivor!r} == "first" else ["clean", "survivor"]
        started = [in_thread(lambda: work(names[0], "1"))]
        wait_live()
        started.append(in_thread(lambda: work(names[1], "2")))
        wait_live(2)
        finish(started)
        solo = attempt("/bin/true")   # A clean launch afterwards pardons nothing.
        print(json.dumps([marked.is_set(), retirement._UNKNOWN_HISTORY,
                          retirement._LATEST_RETIRED is None, solo, new_key()]))
    ''', tmp_path, config, key)
    assert seen[:4] == [True, True, True, 0], seen
    assert seen[4][0] in ("ExistingKeyRefused", "ParentDataExclusionRefused") and seen[4][1] is False, seen


# Run by a child: ask its own proxy for both hosts, then try the neighbour's.
_ASK = r'''
import json, os, socket, sys, time
from urllib.parse import urlsplit
proxy = urlsplit(os.environ["HTTPS_PROXY"])
def ask(family, address, host):
    try:
        with socket.socket(family) as s:
            s.settimeout(10)
            s.connect(address)
            s.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
            answer = s.recv(200).split()
            return int(answer[1]) if answer else "closed"
    except OSError as error:
        return "unreachable"
open(sys.argv[1] + "/up", "w").close()
deadline = time.monotonic() + 60
while not os.path.exists(sys.argv[1] + "/go") and time.monotonic() < deadline:
    time.sleep(0.01)
own = (proxy.hostname, proxy.port)
seen = [ask(socket.AF_INET, own, host)
        for host in ("one.example", "two.example", "169.254.169.254")]
lanes = open(sys.argv[1] + "/lanes").read().split()
seen.append([ask(socket.AF_UNIX, lane, host) for lane in lanes for host in ("one.example", "two.example")])
print(json.dumps(seen))
'''


@pytest.mark.parametrize("audit", [False, True])
def test_overlapping_launches_keep_their_own_proxy_limits(tmp_path, secrets, audit):
    from core.sandbox import check_mount_available, check_net_available
    if not (check_mount_available() and check_net_available()):
        pytest.skip("needs the Linux mount and network namespace sandbox")
    config, key = secrets
    seen = _run(f'ASK, AUDIT = {_ASK!r}, {audit!r}\n' + textwrap.dedent('''
        import socket
        # A local upstream stands in for the network.
        upstream = socket.create_server(("127.0.0.1", 0))
        def serve():
            while True:
                conn, _ = upstream.accept()
                with conn:
                    if conn.recv(4096):
                        conn.sendall(b"HTTP/1.1 200 Connection established\\r\\n\\r\\n")
        threading.Thread(target=serve, daemon=True).start()
        for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
            os.environ[name] = f"http://127.0.0.1:{upstream.getsockname()[1]}"
        os.environ.pop("NO_PROXY", None), os.environ.pop("no_proxy", None)
        lookup = socket.getaddrinfo
        socket.getaddrinfo = lambda host, *a, **k: lookup(
            "93.184.215.14" if str(host).endswith(".example") else host, *a, **k)
        from core.sandbox import proxy
        lanes, bind = [], proxy.EgressProxy.bind_unix
        def record(self, path, **options):
            lanes.append(path)
            return bind(self, path, **options)
        proxy.EgressProxy.bind_unix = record
        folders = [tempfile.mkdtemp(dir=os.environ["CASE_ROOT"]) for _ in range(2)]
        def work(folder, host):
            done = core.sandbox.run(["/usr/bin/python3", "-I", "-c", ASK, folder], target=folder,
                                    output=folder, restrict_reads=True, use_egress_proxy=True,
                                    proxy_hosts=[host], capture_output=True, text=True,
                                    timeout=90, **({"audit": True} if AUDIT else {}))
            return json.loads(done.stdout) if done.stdout else done.stderr[-1500:]
        started = [in_thread(lambda f=f, h=h: work(f, h))
                   for f, h in zip(folders, ("one.example", "two.example"))]
        deadline = time.monotonic() + 60
        while not all(os.path.exists(folder + "/up") for folder in folders):
            assert time.monotonic() < deadline and all(t.is_alive() for t, _ in started), started
            time.sleep(0.01)
        live = len(mac._NORMAL_LIVE_LAUNCHES)
        for folder in folders:
            Path(folder, "lanes").write_text(" ".join(lanes))
            Path(folder, "go").touch()
        print(json.dumps([live, len(lanes), finish(started)]))
    '''), tmp_path, config, key)
    live, lanes, (one, two) = seen
    assert live == 2 and lanes == 2, seen
    assert one[:3] == [200, 403, 403] and two[:3] == [403, 200, 403], seen
    # No child reaches a lane socket directly, its own or its neighbour's.
    assert 200 not in one[3] + two[3], seen
