"""The response-cache key around real sandboxed launches.

A launch seals its process, so every case runs in a fresh interpreter with
private folders, and nothing here resets or bypasses that state.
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
from pathlib import Path
import core.sandbox
from core.llm import cache_integrity as cache
from core.llm.client import LLMClient
from core.security import mac_key as mac

KEY = cache._key_path()
ROOT = Path(os.environ["CASE_ROOT"])

def sign():
    entry = cache.stamp("slot", {"content": "x"})
    return cache.verify_entry("slot", entry)

def launch(*command, **options):
    folder = tempfile.mkdtemp(dir=ROOT)
    settings = dict(target=folder, output=folder, block_network=True,
                    restrict_reads=True, capture_output=True, text=True)
    settings.update(options)
    return core.sandbox.run(list(command), **settings)

def attempt(work):
    try:
        return work()
    except BaseException as error:
        return f"{type(error).__name__}: {error}"

class Client:
    """The real cache methods, without providers or a budget."""
    class config:
        enable_caching = True
        cache_dir = ROOT / "cache"
        cache_ttl_seconds = None
    cache_tamper_events = 0
    _stats_lock = threading.RLock()
    _get_cached_response = LLMClient._get_cached_response
    _reject_cache_entry = LLMClient._reject_cache_entry
    _is_entry_stale = LLMClient._is_entry_stale

def report(**facts):
    facts.update(failed=mac._NORMAL_DENIAL_FAILURE,
                 size=KEY.stat().st_size if KEY.exists() else None)
    print(json.dumps(facts))
'''


def _fresh(body, tmp_path, *, key=None):
    root, data, settings = (tmp_path / name for name in ("case", "data", "config"))
    for folder in (root, data, settings, data / "raptor", root / "cache"):
        folder.mkdir(mode=0o700)
    config = settings / "models.json"
    config.write_text('{"models": []}')
    config.chmod(0o600)
    if key is not None:
        path = data / "raptor" / "llm-cache-mac.key"
        path.write_bytes(key)
        path.chmod(0o600)
    env = {**os.environ, "PYTHONPATH": str(REPO), "PYTHONDONTWRITEBYTECODE": "1",
           "RAPTOR_CONFIG": str(config), "RAPTOR_DIR": str(REPO),
           "XDG_DATA_HOME": str(data), "CASE_ROOT": str(root)}
    done = subprocess.run(
        [sys.executable, "-c", _COMMON + textwrap.dedent(body)], env=env,
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, check=False)
    assert done.returncode == 0, done.stderr[-3000:]
    return json.loads(done.stdout.splitlines()[-1])


KEYS = pytest.mark.parametrize("key", [None, b"K" * 32], ids=["new-key", "existing-key"])


@KEYS
def test_a_key_already_in_use_stays_usable_after_launches(tmp_path, key):
    seen = _fresh('''
        before = sign()
        first = launch("/bin/true").returncode
        after = attempt(sign)
        report(before=before, first=first, after=after,
               later=launch("/bin/true").returncode, again=attempt(sign))
    ''', tmp_path, key=key)
    assert seen == {"before": True, "first": 0, "after": True, "later": 0, "again": True,
                    "failed": False, "size": 32}


@KEYS
def test_first_use_after_a_launch_is_refused_and_harms_nothing(tmp_path, key):
    seen = _fresh('''
        first = launch("/bin/true").returncode
        report(first=first, outcome=attempt(sign), later=launch("/bin/true").returncode)
    ''', tmp_path, key=key)
    assert "ExistingKeyRefused: " in seen["outcome"], seen
    assert (seen["first"], seen["later"], seen["failed"]) == (0, 0, False)
    assert seen["size"] == (None if key is None else 32)


def test_no_child_can_read_the_key(tmp_path):
    seen = _fresh('''
        assert sign()
        leaked = KEY.read_bytes().hex()
        flat = lambda text: "".join(str(text).split())
        probe = ("/bin/sh", "-c", 'echo ran; od -An -tx1 "$0"', str(KEY))
        plain = launch(*probe).stdout
        assert sign()
        again = launch(*probe).stdout
        granted = attempt(lambda: launch(*probe, readable_paths=[str(KEY.parent)]).stdout)
        report(ran=[("ran" in text) for text in (plain, again)],
               leaked=[leaked in flat(text) for text in (plain, again, granted)])
    ''', tmp_path)
    assert (seen["ran"], seen["leaked"]) == ([True, True], [False, False, False])


@pytest.mark.parametrize("moment", ["before-the-check", "after-the-check"])
def test_a_replaced_key_file_is_refused(tmp_path, moment):
    seen = _fresh(f"LATE = {moment == 'after-the-check'!r}\n" + textwrap.dedent('''
        assert sign()
        assert launch("/bin/true").returncode == 0
        other = KEY.with_name("other")
        other.write_bytes(b"Z" * 32); other.chmod(0o600)
        real = cache._is_registered
        def check(path):
            found = real(path)
            if LATE and other.exists():
                os.replace(other, KEY)
            return found
        cache._is_registered = check
        if not LATE:
            os.replace(other, KEY)
        report(outcome=attempt(sign), later=attempt(lambda: launch("/bin/true").returncode))
    '''), tmp_path)
    assert "Refused: " in str(seen["outcome"]) and seen["later"] != 0, seen


def test_an_unchecked_entry_is_a_miss_and_not_tampering(tmp_path):
    # Signed by another process; this one first needs the key after a launch.
    seen = _fresh('''
        import subprocess
        entry = Client.config.cache_dir / "abc.json"
        subprocess.run([sys.executable, "-c",
            "import sys; from pathlib import Path; from core.json import save_json; "
            "from core.llm import cache_integrity as c; "
            "save_json(Path(sys.argv[1]), c.stamp('abc', {'content': 'answer'}))", str(entry)],
            check=True, stdin=subprocess.DEVNULL, capture_output=True)
        assert launch("/bin/true").returncode == 0
        client = Client()
        answer = client._get_cached_response("abc")
        report(answer=answer, kept=entry.exists(), tampered=client.cache_tamper_events)
    ''', tmp_path)
    assert (seen["answer"], seen["kept"], seen["tampered"]) == (None, True, 0), seen
    assert seen["failed"] is False


def test_hits_and_tamper_detection_work_after_a_launch(tmp_path):
    seen = _fresh('''
        from core.json import save_json
        for name in ("good", "bad"):
            save_json(Client.config.cache_dir / f"{name}.json",
                      cache.stamp(name, {"content": name}))
        path = Client.config.cache_dir / "bad.json"
        path.write_text(path.read_text().replace('"bad"', '"forged"'))
        assert launch("/bin/true").returncode == 0
        client = Client()
        report(good=client._get_cached_response("good"), bad=client._get_cached_response("bad"),
               tampered=client.cache_tamper_events, kept=path.exists())
    ''', tmp_path)
    assert (seen["good"], seen["bad"], seen["tampered"], seen["kept"]) == ("good", None, 1, False)


@KEYS
def test_a_key_prepared_for_the_run_works_after_a_launch(tmp_path, key):
    seen = _fresh('''
        ready = cache.prepare_for_run()
        first = launch("/bin/true").returncode
        report(ready=ready, first=first, signed=attempt(sign), later=launch("/bin/true").returncode)
    ''', tmp_path, key=key)
    assert seen == {"ready": True, "first": 0, "signed": True, "later": 0,
                    "failed": False, "size": 32}


def test_a_late_preparation_is_refused_and_harms_nothing(tmp_path):
    seen = _fresh('''
        first = launch("/bin/true").returncode
        report(ready=cache.prepare_for_run(), first=first, later=launch("/bin/true").returncode)
    ''', tmp_path)
    assert seen == {"ready": False, "first": 0, "later": 0, "failed": False, "size": None}


def test_no_key_is_loaded_when_the_cache_is_off(tmp_path, monkeypatch):
    monkeypatch.setenv("RAPTOR_LLM_CACHE", "off")
    seen = _fresh("report(ready=cache.prepare_for_run())", tmp_path)
    assert seen == {"ready": False, "failed": False, "size": None}


@pytest.mark.parametrize("state, usable", [
    ("folder.chmod(0o700)", True),
    ("KEY.unlink()", True),
    ("KEY.unlink(); folder.rmdir()", True),
    ("folder.chmod(0o750)", False),
    ("folder.chmod(0o755)", False),
    ("folder.chmod(0o775)", False),
    ("KEY.unlink(); folder.chmod(0o755)", False),
    ("KEY.unlink(); folder.chmod(0o775)", False),
    ("os.link(KEY, ROOT / 'second')", False),
    ("KEY.rename(ROOT / 'moved'); KEY.symlink_to(ROOT / 'moved')", False),
    ("folder.rename(ROOT / 'moved'); folder.symlink_to(ROOT / 'moved')", False),
    ("KEY.chmod(0o640)", False),
    ("KEY.write_bytes(b'short')", False),
])
def test_no_state_of_the_key_stops_a_later_launch(tmp_path, state, usable):
    seen = _fresh(f"""
        folder = KEY.parent
        {state}
        ready = cache.prepare_for_run()
        first = attempt(lambda: launch("/bin/true").returncode)
        attempt(sign)
        report(ready=ready, first=first, later=attempt(lambda: launch("/bin/true").returncode))
    """, tmp_path, key=b"K" * 32)
    assert (seen["ready"], seen["first"], seen["later"]) == (usable, 0, 0), seen
