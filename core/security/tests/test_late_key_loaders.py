"""Purpose keys first needed after a guarded launch.

These loaders share one helper with the CodeQL cache key, whose tests are in
packages/codeql/tests/test_cache_key_after_launch.py; it runs here too, so all
four keep one rule. A launch seals its process, so every case runs in a fresh interpreter with real sandboxed
children, and nothing here resets or bypasses that state.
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

LOADERS = {
    "checkpoint": ("core.audit.sweep_checkpoint", "_mac_key_path", "_usable_mac_key"),
    "scorecard": ("core.llm.scorecard.integrity", "_key_path", "_load_or_create_key"),
    "verdict": ("core.run.verdict_mac", "_key_path", "_load_or_create_key"),
    "codeql": ("packages.codeql.cache_integrity", "_key_path", "_load_or_create_key"),
}
# These load only before the first launch, and serve afterwards.
EARLY_ONLY = {
    "memory-row": ("core.sage.rowmac", "_key_path", "_load_or_create_key"),
    "checklist": ("core.inventory.checklist_mac", "_key_path", "_load_or_create_key"),
    "learned-specs": ("core.iris.integrity", "_key_path", "_load_or_create_key"),
    "response-cache": ("core.llm.cache_integrity", "_key_path", "_load_or_create_key"),
    "code-graph": ("core.understand_graph.integrity", "_key_path", "_load_or_create_key"),
    "outcome-trail": ("core.labeled_attempts.trail_provenance", "_key_path", "_load_or_create_key"),
    "trust-consent": ("packages.exploitability_validation.trust_consent", "_key_path", "_load_or_create_key"),
    "binary-graph": ("packages.binary_analysis.graph_store", "_provenance_key_path",
                     "_load_or_create_provenance_key"),
}

_COMMON = '''
import importlib, json, os, subprocess, sys, tempfile, threading, time
from pathlib import Path
import core.sandbox
from core.security import mac_key as mac

module, path_name, load_name = json.loads(os.environ["CASE_LOADER"])
module = importlib.import_module(module)
KEY = getattr(module, path_name)()

def load():
    key = getattr(module, load_name)()
    return key is not None and key == KEY.read_bytes()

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

def on_thread(work):
    box = []
    thread = threading.Thread(target=lambda: box.append(attempt(work)))
    thread.start(); thread.join(60)
    assert not thread.is_alive()
    return box[0]

def while_live(work):
    """Run *work* on a second thread while the main thread has a live child."""
    box = []
    def wait():
        while mac._NORMAL_DENIAL_ACTIVE is None:
            time.sleep(0.01)
        time.sleep(0.5)
        started = time.monotonic()
        box.extend([attempt(work), time.monotonic() - started > 1])
    thread = threading.Thread(target=wait)
    thread.start()
    assert launch("/bin/sleep", "3").returncode == 0
    thread.join(60)
    assert not thread.is_alive()
    return box

def count_loads():
    """Record every call that could open or create the key file."""
    calls, real = [], mac.load_or_create_key
    mac.load_or_create_key = lambda *a, **k: (calls.append(1), real(*a, **k))[1]
    return calls

def report(**facts):
    facts["size"] = KEY.stat().st_size if KEY.exists() else None
    print(json.dumps(facts))
'''


@pytest.fixture(params=LOADERS)
def fresh(request, tmp_path):
    def run(body, *, config=True, key=None):
        root, data, settings = (tmp_path / name for name in ("case", "data", "config"))
        for folder in (root, data, settings, data / "raptor"):
            folder.mkdir(mode=0o700)
        if config:
            path = settings / "models.json"
            path.write_text('{"models": []}')
            path.chmod(0o600)
        env = {**os.environ, "PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1",
               "RAPTOR_CONFIG": str(settings / "models.json"), "RAPTOR_DIR": str(REPO),
               "XDG_DATA_HOME": str(data), "CASE_ROOT": str(root),
               "CASE_LOADER": json.dumps({**LOADERS, **EARLY_ONLY}[request.param]),
               # The database manager needs a CLI path; nothing here runs it.
               "CODEQL_CLI": sys.executable}
        setup = "" if key is None else f"KEY.write_bytes({key!r}); KEY.chmod(0o600)\n"
        done = subprocess.run(
            [sys.executable, "-c", _COMMON + setup + textwrap.dedent(body)], env=env,
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, check=False)
        assert done.returncode == 0, done.stderr[-3000:]
        return json.loads(done.stdout.splitlines()[-1])
    return run


KEYS = pytest.mark.parametrize("key", [None, b"K" * 32], ids=["new-key", "existing-key"])


@KEYS
@pytest.mark.parametrize("config", [True, False], ids=["config", "no-config"])
def test_key_loads_after_a_finished_launch(fresh, config, key):
    seen = fresh('''
        first = launch("/bin/true").returncode
        report(first=first, loaded=load(), later=launch("/bin/true").returncode, again=load())
    ''', config=config, key=key)
    assert seen == {"first": 0, "loaded": True, "later": 0, "again": True, "size": 32}


def test_later_child_cannot_read_the_new_key(fresh):
    seen = fresh('''
        assert launch("/bin/true").returncode == 0
        assert load()
        leaked = KEY.read_bytes().hex()
        probe = ("/bin/sh", "-c", 'echo ran; od -An -tx1 "$0"', str(KEY))
        flat = lambda text: "".join(str(text).split())
        plain = launch(*probe).stdout
        granted = attempt(lambda: launch(*probe, readable_paths=[str(KEY.parent)]).stdout)
        report(ran="ran" in plain, plain=leaked in flat(plain), granted=leaked in flat(granted))
    ''')
    assert (seen["ran"], seen["plain"], seen["granted"]) == (True, False, False)


UNCERTAIN = {
    # The target was never seen to start; test_timed_out_launch_retirement.py
    # has the time-outs after which everything is proven gone.
    "timeout": '''
        from core.sandbox import _spawn
        confirmed, _spawn._setup_confirmed = _spawn._setup_confirmed, lambda *_: False
        try:
            launch("/bin/sleep", "30", timeout=1)
        except subprocess.TimeoutExpired:
            _spawn._setup_confirmed = confirmed
        assert launch("/bin/true").returncode == 0
    ''',
    "another-thread": '''
        assert on_thread(lambda: launch("/bin/true").returncode) == 0
    ''',
    "no-namespace": '''
        assert launch("/bin/true").returncode == 0
        core.sandbox.run(["/bin/true"], profile="none", capture_output=True)
    ''',
    # A relay that never proved it can start no process; see
    # test_proxied_launch_retirement.py for the proven kind.
    "network-proxy": '''
        from core.sandbox import _helper_proof
        _helper_proof.prove = lambda sock, prepared: sock.close()
        assert launch("/bin/true", block_network=False, use_egress_proxy=True,
                      proxy_hosts=["example.invalid"]).returncode == 0
        assert launch("/bin/true").returncode == 0
    ''',
}


@KEYS
@pytest.mark.parametrize("history", UNCERTAIN)
def test_uncertain_history_still_refuses(fresh, history, key):
    seen = fresh(textwrap.dedent(UNCERTAIN[history])
                 + "report(outcome=attempt(load), failed=mac._NORMAL_DENIAL_FAILURE)\n",
                 config=False, key=key)
    assert "Refused: " in str(seen["outcome"]), seen
    assert "KeyBusyRefused" not in seen["outcome"] and seen["failed"] is True, seen
    assert seen["size"] == (None if key is None else 32)


@KEYS
def test_unregistered_key_refuses_beside_a_live_child(fresh, key):
    # The refusal must not stop later launches or audit rows.
    seen = fresh('''
        calls = count_loads()
        outcome, waited = while_live(load)
        report(outcome=outcome, waited=waited, touched=len(calls),
               failed=mac._NORMAL_DENIAL_FAILURE,
               later=launch("/bin/true").returncode, after=load())
    ''', key=key)
    assert seen["outcome"].startswith("KeyBusyRefused: ") and seen["waited"] is False, seen
    assert seen["touched"] == 0
    assert (seen["failed"], seen["later"], seen["after"]) == (False, 0, True)


@KEYS
def test_a_finished_launch_does_not_admit_a_key_beside_its_sibling(fresh, key):
    # The caller's own launch is over, another one overlapped it and still runs.
    seen = fresh('''
        calls = count_loads()
        def wait_live(count):
            while len(mac._NORMAL_LIVE_LAUNCHES) != count:
                time.sleep(0.01)
        stop = Path(os.environ["CASE_ROOT"]) / "sibling"
        stop.mkdir()
        def sibling():
            assert launch("/bin/sh", "-c", 'until [ -e "$0/stop" ]; do sleep 0.1; done',
                          str(stop), target=str(stop), output=str(stop)).returncode == 0
        thread = threading.Thread(target=sibling)
        thread.start(); wait_live(1)
        own = launch("/bin/true").returncode
        outcome = attempt(load)
        beside, touched, failed = thread.is_alive(), len(calls), mac._NORMAL_DENIAL_FAILURE
        (stop / "stop").touch()
        thread.join(60)
        # Verified retirement of a launch that ran alone admits the key.
        report(own=own, outcome=outcome, beside=beside, touched=touched, failed=failed,
               later=launch("/bin/true").returncode, after=load())
    ''', key=key)
    assert seen["outcome"].startswith("KeyBusyRefused: "), seen
    assert (seen["own"], seen["beside"], seen["touched"], seen["failed"]) == (0, True, 0, False)
    assert (seen["later"], seen["after"], seen["size"]) == (0, True, 32)


@KEYS
def test_an_overlap_that_has_ended_still_refuses(fresh, key):
    # Nothing runs any more, but which thread ended last is chance.
    seen = fresh('''
        thread = threading.Thread(target=lambda: launch("/bin/sleep", "2"))
        thread.start()
        while not mac._NORMAL_LIVE_LAUNCHES:
            time.sleep(0.01)
        own = launch("/bin/sleep", "4").returncode
        thread.join(60)
        report(own=own, live=len(mac._NORMAL_LIVE_LAUNCHES), outcome=attempt(load))
    ''', key=key)
    assert (seen["own"], seen["live"]) == (0, 0)
    assert "Refused: " in str(seen["outcome"]) and "KeyBusyRefused" not in seen["outcome"], seen
    assert seen["size"] == (None if key is None else 32)


def test_descendant_is_dead_before_the_key_loads(fresh):
    # The kernel kills the whole PID namespace before its first process is
    # reported finished; the check waits for that report, not for the child.
    seen = fresh('''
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
        during, real = [], mac.load_or_create_key
        mac.load_or_create_key = lambda *a, **k: (during.append(alive()), real(*a, **k))[1]
        done = launch("/bin/sh", "-c", f"setsid sleep {wait} >/dev/null 2>&1 & sleep 0.5; "
                      "kill -0 $! && echo up")
        report(started=done.stdout == "up\\n", loaded=load(), during=during)
    ''')
    assert (seen["started"], seen["during"], seen["loaded"]) == (True, [0], True)


def test_surviving_descendant_still_refuses(fresh):
    seen = fresh('''
        assert launch("/bin/true").returncode == 0
        pid_file = Path(os.environ["CASE_ROOT"]) / "pid"
        core.sandbox.run(
            ["/bin/sh", "-c", 'setsid sleep 60 >/dev/null 2>&1 & echo $! > "$0"', str(pid_file)],
            disabled=True, capture_output=True)
        survivor = int(pid_file.read_text())
        try:
            # The survivor is no temporary state, so the answer is not "busy", also
            # beside an expected child. That early answer marks nothing.
            beside = while_live(load)[0]
            healthy = not mac._NORMAL_DENIAL_FAILURE
            outcome = attempt(load)
        finally:
            os.kill(survivor, 9)  # Still there after the refusal.
        report(beside=beside, healthy=healthy, outcome=outcome, failed=mac._NORMAL_DENIAL_FAILURE,
               later=attempt(lambda: launch("/bin/true").returncode))
    ''', config=False)
    assert "Refused: " in seen["beside"] and "KeyBusyRefused" not in seen["beside"], seen
    assert seen["healthy"], seen
    assert "Refused: " in str(seen["outcome"]) and seen["size"] is None, seen
    assert "KeyBusyRefused" not in seen["outcome"], seen
    assert seen["failed"] is True and seen["later"] != 0, seen


def test_launch_waits_until_the_key_is_registered(fresh):
    # The launch starts while the loader is between its check and the key
    # file. It may begin only once the key is registered and excluded.
    seen = fresh('''
        assert launch("/bin/true").returncode == 0
        order, threads = [], []
        real_load, real_epoch = mac.load_or_create_key, mac._NormalKeyLaunchEpoch
        class Epoch(real_epoch):
            def __init__(self, *args):
                super().__init__(*args)
                order.append("launch")
        mac._NormalKeyLaunchEpoch = Epoch
        def slow(*args, **options):
            thread = threading.Thread(target=lambda: attempt(lambda: launch("/bin/true")))
            thread.start(); threads.append(thread)
            time.sleep(1)
            key = real_load(*args, **options)
            order.append("key")
            return key
        mac.load_or_create_key = slow
        loaded = load()
        threads[0].join(60)
        report(loaded=loaded, order=order[:1], ended=not threads[0].is_alive())
    ''', config=False)
    assert (seen["loaded"], seen["order"], seen["ended"]) == (True, ["key"], True)


def test_failed_creation_leaves_no_file_and_no_later_launch(fresh):
    # An uncertain registration stays sticky, as for every other key.
    seen = fresh('''
        assert launch("/bin/true").returncode == 0
        real = mac._NormalKeyDenialRecord.pin
        def pin(self, path, fd):
            assert KEY.stat().st_size == 0  # Registered before any key byte.
            raise mac.ExistingKeyRefused("cannot pin")
        mac._NormalKeyDenialRecord.pin = pin
        first = attempt(load)
        mac._NormalKeyDenialRecord.pin = real
        report(first=first, failed=mac._NORMAL_DENIAL_FAILURE,
               later=attempt(lambda: launch("/bin/true").returncode))
    ''')
    assert "cannot pin" in seen["first"] and seen["size"] is None, seen
    assert seen["failed"] is True and seen["later"] != 0


def test_registered_key_stays_usable_beside_a_live_child(fresh):
    seen = fresh('''
        assert load()
        outcome, waited = while_live(load)
        report(outcome=outcome, waited=waited, later=launch("/bin/true").returncode)
    ''')
    assert (seen["outcome"], seen["waited"], seen["later"]) == (True, False, 0)


def test_unregistered_key_refuses_while_the_first_launch_prepares(fresh):
    seen = fresh('''
        original, box = mac._normal_register_models_configuration, []
        def pause(**options):
            if not box:
                assert mac._NORMAL_DENIAL_PREPARING and not mac._NORMAL_DENIAL_SEALED
                box.append(on_thread(load))
            return original(**options)
        mac._normal_register_models_configuration = pause
        first = launch("/bin/true").returncode
        report(outcome=box[0], first=first, failed=mac._NORMAL_DENIAL_FAILURE,
               later=launch("/bin/true").returncode)
    ''')
    assert seen["outcome"].startswith("KeyBusyRefused: ") and seen["size"] is None, seen
    assert (seen["first"], seen["failed"], seen["later"]) == (0, False, 0)


@pytest.mark.parametrize("line", ["absence = _NormalConfigAbsence()",
                                  "_NORMAL_DENIAL_ACTIVE = epoch"])
@pytest.mark.parametrize("earlier", [False, True], ids=["first-launch", "later-launch"])
def test_a_launch_that_is_just_starting_is_busy(fresh, line, earlier):
    # At both lines the launch owns the mutex, but no state names it yet.
    seen = fresh(f"LINE, EARLIER = {line!r}, {earlier!r}\n" + textwrap.dedent('''
        import linecache
        if EARLIER:
            assert launch("/bin/true").returncode == 0
        calls, box = count_loads(), []
        thread = threading.Thread(target=lambda: box.append(attempt(load)))
        def trace(frame, event, value):
            if frame.f_code.co_name != "_admit_normal_launch":
                return None
            text = linecache.getline(frame.f_code.co_filename, frame.f_lineno).strip()
            if event == "line" and text == LINE and thread.ident is None:
                assert mac._NORMAL_DENIAL_ACTIVE is None and not mac._NORMAL_DENIAL_PREPARING
                thread.start(); time.sleep(0.5)
            return trace
        sys.settrace(trace)
        first = launch("/bin/sleep", "2").returncode
        sys.settrace(None)
        thread.join(60)
        report(outcome=box[0], touched=len(calls), first=first,
               failed=mac._NORMAL_DENIAL_FAILURE, later=launch("/bin/true").returncode,
               after=load())
    '''))
    assert seen["outcome"].startswith("KeyBusyRefused: ") and seen["touched"] == 0, seen
    assert (seen["first"], seen["failed"], seen["later"], seen["after"]) == (0, False, 0, True)


@KEYS
def test_an_unknown_history_is_not_busy_beside_a_live_child(fresh, key):
    seen = fresh('''
        from core.security import _normal_launch_retirement as retirement
        calls = count_loads()
        launch("/bin/true")
        retirement.note_non_native_execution()
        outcome, waited = while_live(load)
        report(outcome=outcome, waited=waited, touched=len(calls),
               failed=mac._NORMAL_DENIAL_FAILURE, later=launch("/bin/true").returncode)
    ''', key=key)
    assert "Refused: " in seen["outcome"] and "KeyBusyRefused" not in seen["outcome"], seen
    assert (seen["waited"], seen["touched"], seen["failed"], seen["later"]) == (False, 0, False, 0), seen
    assert seen["size"] == (None if key is None else 32)


def test_a_failed_process_is_not_busy_beside_a_live_child(fresh):
    seen = fresh('''
        box = []
        def fail_then_load():
            mac._NORMAL_DENIAL_FAILURE = True
            box.append(attempt(load))
        attempt(lambda: while_live(fail_then_load))  # The launch itself refuses too.
        report(outcome=box[0], after=attempt(load), failed=mac._NORMAL_DENIAL_FAILURE)
    ''')
    for outcome in (seen["outcome"], seen["after"]):
        assert "Refused: " in outcome and "KeyBusyRefused" not in outcome, seen
    assert seen["failed"] is True and seen["size"] is None


_LOG = '''
import logging
lines = []
class Keep(logging.Handler):
    def emit(self, record):
        lines.append(record.getMessage())
def listen(module):
    logger = getattr(module.logger, "logger", module.logger)  # RAPTOR's may be a wrapper.
    logger.addHandler(Keep()); logger.setLevel(logging.INFO)
'''


@pytest.mark.parametrize("fresh", ["checkpoint"], indirect=True)
def test_a_busy_checkpoint_is_asked_for_again(fresh):
    seen = fresh(_LOG + textwrap.dedent('''
        listen(module)
        run = Path(os.environ["CASE_ROOT"])
        busy = while_live(lambda: module.checkpoint_for_run(run) is None)[0]
        report(busy=busy, said=any("not saved" in line for line in lines),
               after=module.checkpoint_for_run(run) is not None)
    '''))
    assert (seen["busy"], seen["said"], seen["after"]) == (True, True, True)


@pytest.mark.parametrize("fresh", ["verdict"], indirect=True)
def test_a_busy_override_check_is_not_called_forged(fresh):
    seen = fresh(_LOG + textwrap.dedent('''
        listen(module)
        finding = {"id": "F-1", "file": "a.c", "function": "f", "manual_override": True}
        # Signed by another process: this one has not used the key yet.
        done = subprocess.run([sys.executable, "-c", "import json, sys; from core.run import "
            "verdict_mac as v; f = json.loads(sys.argv[1]); assert v.stamp_manual_override(f); "
            "print(json.dumps(f))", json.dumps(finding)], capture_output=True, text=True,
            stdin=subprocess.DEVNULL, check=True)
        finding = json.loads(done.stdout.splitlines()[-1])
        busy = while_live(lambda: module.verified_manual_override(finding))[0]
        said = list(lines); lines.clear()
        good = module.verified_manual_override(finding)
        bad = module.verified_manual_override({**finding, "function": "other"})
        report(busy=busy, said=said, good=good, bad=bad, later=list(lines))
    '''))
    assert (seen["busy"], seen["good"], seen["bad"]) == (False, True, False)
    assert len(seen["said"]) == 1 and "could not be checked" in seen["said"][0], seen
    assert "planted" not in seen["said"][0]
    assert len(seen["later"]) == 1 and "planted" in seen["later"][0], seen


@pytest.mark.parametrize("fresh", ["scorecard"], indirect=True)
def test_a_busy_scorecard_earns_no_trust_and_loses_nothing(fresh):
    seen = fresh('''
        from core.llm.scorecard.prefilter import prefilter_decision, record_prefilter_outcome
        from core.llm.scorecard.scorecard import ModelScorecard, Policy
        path = Path(os.environ["CASE_ROOT"]) / "scorecard.json"
        code = ("import sys; from core.llm.scorecard.scorecard import ModelScorecard, Policy; "
                "from pathlib import Path; ModelScorecard(Path(sys.argv[1])).set_policy_override("
                "'audit:test', 'm', 'force_short_circuit')")
        subprocess.run([sys.executable, "-c", code, str(path)], check=True,
                       stdin=subprocess.DEVNULL, capture_output=True)
        before = path.read_bytes()
        def record():
            record_prefilter_outcome(ModelScorecard(path), decision_class="audit:test", model="m",
                                     cheap_says_fp=True, full_says_fp=True)
        def decide():
            found = prefilter_decision(ModelScorecard(path), decision_class="audit:test",
                                       model="m", cheap_says_fp=True)
            return [found.short_circuit, found.policy == Policy.LEARNING]
        busy = while_live(lambda: [decide(), record()])[0]
        kept = path.read_bytes() == before
        report(busy=busy, kept=kept, after=decide(),
               aside=[p.name for p in path.parent.glob("*.unverified")])
    ''')
    assert (seen["busy"], seen["kept"], seen["aside"]) == ([[False, True], None], True, []), seen
    assert seen["after"] == [True, False]


@pytest.mark.parametrize("fresh", ["codeql"], indirect=True)
def test_a_busy_codeql_cache_is_a_miss_and_never_evicted(fresh):
    seen = fresh(_LOG + textwrap.dedent('''
        from packages.codeql import database_manager as dbm
        listen(dbm)
        code = ("import sys; from pathlib import Path; from packages.codeql import database_manager"
                " as d; m = d.DatabaseManager(db_root=Path(sys.argv[1])); m.save_metadata("
                "d.DatabaseMetadata.from_dict(eval(sys.argv[2])))")
        root = Path(os.environ["CASE_ROOT"]) / "dbs"
        manager = dbm.DatabaseManager(db_root=root)
        canonical = manager.get_database_dir("r" * 16, "cpp")
        canonical.mkdir(parents=True)
        entry = dict(repo_hash="r" * 16, repo_path="/x", language="cpp",
                     created_at=dbm.datetime.now(dbm.timezone.utc).isoformat(),
                     codeql_version="1", build_command="", build_system="", duration_seconds=1.0,
                     file_count=1, success=True, errors=[], database_path=str(canonical))
        subprocess.run([sys.executable, "-c", code, str(root), repr(entry)], check=True,
                       stdin=subprocess.DEVNULL, capture_output=True)
        os.utime(canonical, (1, 1))  # Old enough to evict if metadata were missing.
        def use():
            missed = manager.load_metadata("r" * 16, "cpp") is None
            manager._evict_stale_canonical("r" * 16, "cpp", max_age_days=7)
            other = dbm.DatabaseMetadata.from_dict({**entry, "language": "java",
                                        "database_path": str(canonical.with_name("java-db"))})
            manager.save_metadata(other)
            saved = json.loads(canonical.with_name("java-metadata.json").read_text())
            return [missed, canonical.exists(), "integrity" in saved]
        busy = while_live(use)[0]
        said = list(lines)
        report(busy=busy, said=said, after=manager.load_metadata("r" * 16, "cpp") is not None,
               unsigned=manager.load_metadata("r" * 16, "java") is None)
    '''))
    assert seen["busy"] == [True, True, False], seen
    assert any("could not be checked" in line for line in seen["said"]), seen
    assert any("saved unsigned" in line for line in seen["said"]), seen
    assert not any("tampered" in line for line in seen["said"]), seen
    assert seen["after"] is True and seen["unsigned"] is True


@pytest.mark.parametrize("fresh", ["scorecard"], indirect=True)
def test_a_passing_refusal_does_not_quarantine_the_scorecard(fresh):
    # A refusal can end with another thread's launch. "Could not check" must
    # not be read as "forged" because the next question is answered.
    seen = fresh('''
        from core.llm.scorecard.scorecard import ModelScorecard
        path = Path(os.environ["CASE_ROOT"]) / "scorecard.json"
        def use():
            ModelScorecard(path).register_uses([{"decision_class": "audit:test", "model": "m"}])
            return "written"
        assert use() == "written"
        before = path.read_bytes()
        real, calls = module._load_or_create_key, []
        def refused_once():
            calls.append(1)
            if len(calls) == 1:
                raise mac.ParentDataExclusionRefused("a launch is live")
            return real()
        module._load_or_create_key = refused_once
        first = attempt(use)
        kept = path.read_bytes() == before
        report(first=first, kept=kept, second=attempt(use),
               aside=[p.name for p in path.parent.glob("*.unverified")])
    ''')
    assert "Refused: " in seen["first"] and seen["kept"], seen
    assert (seen["second"], seen["aside"]) == ("written", [])


early_only = pytest.mark.parametrize("fresh", EARLY_ONLY, indirect=True)


@early_only
@pytest.mark.parametrize("config", [True, False], ids=["config", "no-config"])
def test_a_key_in_use_serves_after_and_beside_launches(fresh, config):
    seen = fresh('''
        before = load()
        launch("/bin/true")
        after = load()
        beside = while_live(load)
        report(before=before, after=after, beside=beside, elsewhere=on_thread(load),
               failed=mac._NORMAL_DENIAL_FAILURE, later=launch("/bin/true").returncode)
    ''', config=config)
    assert seen == {"before": True, "after": True, "beside": [True, False], "elsewhere": True,
                    "failed": False, "later": 0, "size": 32}


@early_only
@KEYS
def test_a_first_use_after_a_launch_is_refused_and_stops_no_launch(fresh, key):
    seen = fresh('''
        launch("/bin/true")
        report(outcome=attempt(load), failed=mac._NORMAL_DENIAL_FAILURE,
               later=launch("/bin/true").returncode)
    ''', key=key)
    assert seen["outcome"].startswith("ExistingKeyRefused: "), seen
    assert (seen["failed"], seen["later"], seen["size"]) == (False, 0, None if key is None else 32)


@early_only
@pytest.mark.parametrize("change", ["another-file", "another-reader"])
def test_only_the_key_in_use_is_served(fresh, change):
    seen = fresh(f"CHANGE = {change!r}\n" + textwrap.dedent('''
        assert load()
        entered = []
        if CHANGE == "another-file":
            other = KEY.with_name("other")
            other.write_bytes(b"N" * 32); other.chmod(0o600)
        launch("/bin/true")
        if CHANGE == "another-file":
            other.replace(KEY)
        else:
            reader = next(n for n in ("_read_existing_key", "_read_existing_provenance_key") if hasattr(module, n))
            setattr(module, reader, lambda path: entered.append(1) or b"N" * 32)
        report(outcome=attempt(load), entered=len(entered))
    '''))
    assert "Refused: " in str(seen["outcome"]) and seen["entered"] == 0, seen


@KEYS
@pytest.mark.parametrize("fresh", ["trust-consent"], indirect=True)
def test_consent_is_checked_after_a_launch_with_a_key_used_before(fresh, key):
    # Stage 0 of /validate stamps the consent; stage E checks it before its first launch.
    seen = fresh('''
        stamped = module.persist_consent(os.environ["CASE_ROOT"], dynamic=False, build=None) is not None
        first = launch("/bin/true").returncode
        found = module.load_consent(os.environ["CASE_ROOT"])
        report(stamped=stamped, first=first, found=list(found), later=launch("/bin/true").returncode)
    ''', key=key)
    assert seen == {"stamped": True, "first": 0, "found": [False, None, "record"], "later": 0, "size": 32}


@pytest.mark.parametrize("prepared", [True, False], ids=["prepared", "first-use"])
@pytest.mark.parametrize("fresh", ["trust-consent"], indirect=True)
def test_a_consent_first_checked_after_a_launch_never_raises(fresh, prepared):
    # Another process, like an earlier stage, has stored the consent.
    seen = fresh(f"PREPARED = {prepared}\n" + textwrap.dedent('''
        run = os.environ["CASE_ROOT"]
        subprocess.run([sys.executable, "-c", "import sys; from packages.exploitability_validation import "
                        "trust_consent as t; assert t.persist_consent(sys.argv[1], dynamic=True, build=None)", run],
                       check=True)
        if PREPARED:
            module.prepare_for_run(run)
        first = launch("/bin/true").returncode
        found = attempt(lambda: list(module.load_consent(run)))
        report(first=first, found=found, later=launch("/bin/true").returncode)
    '''))
    # Without its key the consent counts as denied, and later launches go on.
    found = [True, None, "record"] if prepared else [False, False, "fail-closed"]
    assert seen == {"first": 0, "found": found, "later": 0, "size": 32}
