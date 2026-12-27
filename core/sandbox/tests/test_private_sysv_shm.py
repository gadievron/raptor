"""AFL++'s shared memory is admitted only behind a private IPC namespace."""

from __future__ import annotations

import ast
import ctypes
import json
from pathlib import Path
import sys
from unittest.mock import patch

import pytest

from core.sandbox import SandboxSetupError, _spawn, run
from core.sandbox.tests.capability import (
    requires_landlock,
    requires_mount,
    requires_userns,
)
from core.testing.config_pair import reports_with_and_without_config

pytestmark = pytest.mark.skipif(
    sys.platform != "linux", reason="Linux namespaces and seccomp")

_REPO = Path(__file__).resolve().parents[3]
_IPC_CREAT, _IPC_RMID, _IPC_STAT = 0o1000, 0, 2
_PROBE = f"""
import ctypes, json, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.shmat.restype = ctypes.c_long
def call(name, *args):
    ctypes.set_errno(0)
    value = getattr(libc, name)(*args)
    return value, ctypes.get_errno()
seen = {{}}
segment, seen["create"] = call("shmget", 0, 4096, {_IPC_CREAT} | 0o600)
address, seen["attach"] = call("shmat", segment, None, 0)
seen["detach"] = call("shmdt", ctypes.c_void_p(address))[1]
seen["stat"] = call("shmctl", segment, {_IPC_STAT}, ctypes.create_string_buffer(512))[1]
seen["by_key"] = call("shmget", 0x52415054, 4096, {_IPC_CREAT} | 0o600)[1]
seen["remove"] = call("shmctl", segment, {_IPC_RMID}, None)[1]
seen["semget"] = call("semget", 0, 1, {_IPC_CREAT} | 0o600)[1]
seen["msgget"] = call("msgget", 0, {_IPC_CREAT} | 0o600)[1]
seen["host_segment"] = call("shmat", int(sys.argv[1]), None, 0)[1]
print(json.dumps(seen))
"""
_EPERM, _EINVAL = 1, 22


def _launch(tmp_path, segment=0, **options):
    done = run(["/usr/bin/python3", "-c", _PROBE, str(segment)],
               block_network=True, restrict_reads=True,
               target=str(tmp_path), output=str(tmp_path),
               capture_output=True, text=True, timeout=60, **options)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


@pytest.fixture
def host_segment():
    libc = ctypes.CDLL(None, use_errno=True)
    segment = libc.shmget(0, 4096, _IPC_CREAT | 0o600)
    assert segment >= 0
    yield segment
    libc.shmctl(segment, _IPC_RMID, None)


@pytest.mark.fresh_process
@requires_mount
@requires_userns
@requires_landlock
def test_only_the_needed_operations_are_admitted(tmp_path, host_segment):
    seen = _launch(tmp_path, host_segment, private_sysv_shm=True)
    # The host's segment id means nothing in the child's namespace.
    assert seen.pop("host_segment") == _EINVAL
    assert seen == {
        "create": 0, "attach": 0, "detach": 0, "remove": 0,
        "stat": _EPERM, "by_key": _EPERM, "semget": _EPERM, "msgget": _EPERM}


@pytest.mark.fresh_process
@requires_mount
@requires_userns
@requires_landlock
def test_other_restricted_launches_keep_the_whole_deny(tmp_path):
    assert set(_launch(tmp_path).values()) == {_EPERM}


@pytest.mark.fresh_process
@requires_mount
@requires_userns
@requires_landlock
def test_a_shared_ipc_namespace_is_refused_before_exec(tmp_path):
    ran = tmp_path / "ran"
    with patch.object(_spawn, "CLONE_NEWIPC", 0), pytest.raises(SandboxSetupError):
        run(["/usr/bin/touch", str(ran)], block_network=True,
            restrict_reads=True, target=str(tmp_path), output=str(tmp_path),
            private_sysv_shm=True, capture_output=True, timeout=60)
    assert not ran.exists()


_FALLBACK_WORKER = r"""
import json, sys
from pathlib import Path
from unittest.mock import patch
from core.sandbox import SandboxSetupError, _spawn, run
work = Path(sys.argv[1])
with patch.object(_spawn, "run_sandboxed",
                  side_effect=RuntimeError("forced native setup failure")):
    try:
        run(["/usr/bin/touch", str(work / "ran")], restrict_reads=True,
            target=str(work), output=str(work), private_sysv_shm=True,
            capture_output=True, timeout=60)
        message = ""
    except SandboxSetupError as error:
        message = str(error)
print(json.dumps([message, (work / "ran").exists()]))
"""


@requires_mount
@requires_landlock
def test_a_lane_without_an_ipc_namespace_is_refused(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    beside, without = reports_with_and_without_config(
        _FALLBACK_WORKER, tmp_path, str(work))
    assert "private IPC namespace" in without[0]
    assert "afl-system-config will not help" in without[0]
    # Beside a config the credential guard refuses that lane first.
    assert "live key" in beside[0]
    assert beside[1] is without[1] is False


@pytest.mark.fresh_process
@pytest.mark.parametrize("change", [
    {"restrict_reads": False}, {"seccomp_profile": "debug"}])
def test_backend_refuses_other_postures(tmp_path, change):
    from core.testing.spawn_kwargs import SECURITY_KWARG_FLOOR
    options = {**SECURITY_KWARG_FLOOR, "restrict_reads": True,
               "seccomp_profile": "full", **change}
    with pytest.raises(SandboxSetupError, match="shared memory"):
        _spawn.run_sandboxed(["/usr/bin/true"], private_sysv_shm=True, **options)


def test_only_the_afl_launches_ask_for_it():
    callers = {}
    for path in sorted([*_REPO.glob("*.py"), *_REPO.glob("core/**/*.py"),
                        *_REPO.glob("packages/**/*.py")]):
        text = path.read_text(encoding="utf-8", errors="replace")
        if "tests" in path.parts or "private_sysv_shm" not in text:
            continue
        count = sum(
            isinstance(node, ast.Call)
            and any(word.arg == "private_sysv_shm" for word in node.keywords)
            for node in ast.walk(ast.parse(text)))
        if count:
            callers[path.relative_to(_REPO).as_posix()] = count
    assert callers == {
        "core/sandbox/_spawn.py": 1,   # filter construction
        "core/sandbox/context.py": 1,  # hand-off to that backend
        "packages/fuzzing/afl_runner.py": 2,
    }
