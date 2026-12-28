"""Synthetic key owners retire healthy descriptors without clearing uncertainty."""
import json
from pathlib import Path
import subprocess
import sys
import textwrap

import pytest

ROOT = Path(__file__).resolve().parents[3]

SCRIPT = r'''
import json, os, sys
from pathlib import Path
from core.security import mac_key as mac
from core.security import _journal_child_descriptors as descriptors
from core.testing.key_metadata import _owned_test_key_metadata
root = Path(sys.argv[1])
mode = sys.argv[2]
def key(home):
    path = home / "raptor" / "fixture.key"
    result = mac.load_or_create_key(path, key_len=32, warn=lambda *args: None)
    assert type(result) is bytes and len(result) == 32
    return path
if mode == "healthy":
    for index in range(mac._NORMAL_DENIAL_CAP + 4):
        home = root / str(index)
        os.environ["XDG_DATA_HOME"] = str(home)
        with _owned_test_key_metadata(home):
            path = key(home)
            assert len(mac._NORMAL_DENIAL_RECORDS) == 1
            owner = next(iter(mac._NORMAL_DENIAL_RECORDS.values()))
            scope = mac._NORMAL_METADATA_SCOPE
            tokens = tuple(scope.records)
            descriptors_before = tuple(record["fd"] for record in owner.records)
            assert all(os.fstat(fd) for fd in descriptors_before)
        assert not mac._NORMAL_DENIAL_RECORDS and mac._NORMAL_METADATA_SCOPE is None
        assert not descriptors._ACTIVE and descriptors._UNCERTAIN is False
        assert scope.closed and all(token.state == "closed" for token in tokens)
        for fd in descriptors_before:
            try:
                os.fstat(fd)
            except OSError:
                pass
            else:
                raise AssertionError("owned descriptor not retired")
        assert mac._NORMAL_DENIAL_FAILURE is False and mac._NORMAL_DENIAL_SEALED is False
    assert mac._NORMAL_DENIAL_CAP == 16
elif mode == "wrong-task":
    import asyncio
    home = root / "owned"
    os.environ["XDG_DATA_HOME"] = str(home)
    with _owned_test_key_metadata(home):
        key(home)
        scope = mac._NORMAL_METADATA_SCOPE
        async def other_task():
            try:
                mac._original_process_metadata_scope()
            except descriptors.DescriptorCustodyRefused as error:
                assert str(error) == "original descriptor cleanup owner unavailable"
            else:
                raise AssertionError("foreign async task borrowed original metadata owner")
        asyncio.run(other_task())
        assert mac._NORMAL_METADATA_SCOPE is scope and not scope.closed
        assert mac._NORMAL_DENIAL_FAILURE is False
    assert scope.closed and not mac._NORMAL_DENIAL_RECORDS
else:
    home = root / "owned"
    foreign = root / "foreign"
    actual = foreign if mode == "foreign" else home
    os.environ["XDG_DATA_HOME"] = str(actual)
    primary = KeyboardInterrupt("owned primary")
    caught = None
    try:
        with _owned_test_key_metadata(home):
            path = key(actual)
            owner = next(iter(mac._NORMAL_DENIAL_RECORDS.values()))
            scope = mac._NORMAL_METADATA_SCOPE
            if mode in {"dirty", "primary"}:
                mac._NORMAL_DENIAL_FAILURE = True
            elif mode == "sealed":
                mac._NORMAL_DENIAL_SEALED = True
            elif mode == "drift":
                path.chmod(0o644)
            if mode == "primary":
                raise primary
    except BaseException as error:
        caught = error
    assert caught is not None, "unsafe fixture retirement accepted"
    assert len(mac._NORMAL_DENIAL_RECORDS) == 1
    assert mac._NORMAL_METADATA_SCOPE is scope and not scope.closed
    assert all(not record["attempted"] for record in owner.records)
    assert all(os.fstat(record["fd"]) for record in owner.records)
    if mode in {"dirty", "primary"}:
        assert mac._NORMAL_DENIAL_FAILURE is True
    if mode == "sealed":
        assert mac._NORMAL_DENIAL_SEALED is True
    if mode == "primary":
        assert caught is primary
print(json.dumps({"mode": mode, "pass": True}))
'''


@pytest.mark.skipif(sys.platform != "linux", reason="Linux original process metadata")
@pytest.mark.parametrize("mode", ["healthy", "dirty", "sealed", "foreign", "drift", "primary", "wrong-task"])
def test_owned_metadata_retirement_preserves_original_refusals(tmp_path, mode):
    # Each fault case preserves its sticky state in a separate original process.
    result = subprocess.run([sys.executable, "-c", textwrap.dedent(SCRIPT), str(tmp_path), mode],
                            cwd=ROOT, text=True, capture_output=True, timeout=15)
    assert result.returncode == 0, result.stdout + result.stderr
    assert json.loads(result.stdout) == {"mode": mode, "pass": True}


HEALTHY_SCRIPT = r'''
import json, os, sys, threading
from pathlib import Path
from core.testing.key_metadata import _healthy_test_key_metadata
root = Path(sys.argv[1])
mode = sys.argv[2]
with _healthy_test_key_metadata(root / "owned"):
    pass
assert "core.security.mac_key" not in sys.modules, "cleanup imported the key module"
from core.security import mac_key as mac
def key(home):
    os.environ["XDG_DATA_HOME"] = str(home)
    path = home / "raptor" / "fixture.key"
    result = mac.load_or_create_key(path, key_len=32, warn=lambda *args: None)
    assert type(result) is bytes and len(result) == 32
    return path
owned = root / "owned"
if mode == "healthy":
    for index in range(mac._NORMAL_DENIAL_CAP + 4):
        with _healthy_test_key_metadata(owned):
            key(owned / str(index))
        assert mac._NORMAL_METADATA_SCOPE is None and not mac._NORMAL_DENIAL_RECORDS
    assert mac._NORMAL_DENIAL_FAILURE is False and mac._NORMAL_DENIAL_SEALED is False
    error = RuntimeError("owned body")
    try:
        with _healthy_test_key_metadata(owned):
            key(owned / "raised")
            raise error
    except RuntimeError as caught:
        assert caught is error
    assert not mac._NORMAL_DENIAL_RECORDS
elif mode == "simulated-linux":
    import core.coverage.journal_mac  # Some Linux Pythons lack modules it loads on macOS.
    sys.platform = "darwin"
    with _healthy_test_key_metadata(owned):
        sys.platform = "linux"
        key(owned / "0")
        sys.platform = "darwin"
        assert len(mac._NORMAL_DENIAL_RECORDS) == 1
    assert mac._NORMAL_METADATA_SCOPE is None and not mac._NORMAL_DENIAL_RECORDS
    with _healthy_test_key_metadata(owned):
        key(owned / "1")  # The platform itself keeps no record of a key.
        assert mac._NORMAL_METADATA_SCOPE is None and not mac._NORMAL_DENIAL_RECORDS
    assert mac._NORMAL_DENIAL_FAILURE is False and mac._NORMAL_DENIAL_SEALED is False
else:
    if mode == "incoming":
        key(owned / "incoming")
    with _healthy_test_key_metadata(owned):
        if mode == "foreign":
            key(root / "foreign")
        elif mode == "thread":
            thread = threading.Thread(target=key, args=(owned / "thread",))
            thread.start(); thread.join()
        elif mode != "incoming":
            path = key(owned / "0")
        if mode == "dirty":
            mac._NORMAL_DENIAL_FAILURE = True
        elif mode == "sealed":
            mac._NORMAL_DENIAL_SEALED = True
        elif mode == "drift":
            path.chmod(0o644)
        scope = mac._NORMAL_METADATA_SCOPE
        before = dict(mac._NORMAL_DENIAL_RECORDS)
    assert len(before) == 1 and mac._NORMAL_DENIAL_RECORDS == before
    assert mac._NORMAL_METADATA_SCOPE is scope and not scope.closed
    owner = next(iter(before.values()))
    assert all(not record["attempted"] and os.fstat(record["fd"]) for record in owner.records)
    assert mac._NORMAL_DENIAL_FAILURE is (mode == "dirty")
    assert mac._NORMAL_DENIAL_SEALED is (mode == "sealed")
print(json.dumps({"mode": mode, "pass": True}))
'''


@pytest.mark.skipif(sys.platform != "linux", reason="Linux original process metadata")
@pytest.mark.parametrize("mode", ["healthy", "incoming", "foreign", "thread", "dirty", "sealed", "drift"])
def test_healthy_metadata_cleanup_leaves_all_other_state_alone(tmp_path, mode):
    result = subprocess.run([sys.executable, "-c", HEALTHY_SCRIPT, str(tmp_path), mode],
                            cwd=ROOT, text=True, capture_output=True, timeout=15)
    assert result.returncode == 0, result.stdout + result.stderr
    assert json.loads(result.stdout) == {"mode": mode, "pass": True}


def test_key_recorded_under_a_simulated_linux_is_retired_on_macos(tmp_path):
    """The platform patch of a test ends before the cleanup runs."""
    result = subprocess.run([sys.executable, "-c", HEALTHY_SCRIPT, str(tmp_path), "simulated-linux"],
                            cwd=ROOT, text=True, capture_output=True, timeout=15)
    assert result.returncode == 0, result.stdout + result.stderr
    assert json.loads(result.stdout) == {"mode": "simulated-linux", "pass": True}
