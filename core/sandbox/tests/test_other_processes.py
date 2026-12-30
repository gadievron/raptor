"""Without a process namespace a child must not change other processes."""

from __future__ import annotations

import errno
import json
import platform
import subprocess
import sys

import pytest

from core.sandbox import check_seccomp_available, seccomp

pytestmark = [
    pytest.mark.skipif(sys.platform != "linux", reason="Linux seccomp"),
    pytest.mark.skipif(not check_seccomp_available(), reason="seccomp unavailable"),
    pytest.mark.skipif(platform.machine() not in ("x86_64", "aarch64"),
                       reason="call numbers not listed for this architecture"),
]

_NUMBERS = {name: row[platform.machine() == "aarch64"]
            for name, row in seccomp._PROCESS_CONTROL.items()}

# Every value is one that the target could keep: no limit is lowered.
_PROBE = """
import ctypes, json, os, resource, sys
numbers, pid = json.loads(sys.argv[1]), int(sys.argv[2])
libc = ctypes.CDLL(None, use_errno=True)
word = ctypes.c_long
limits = (ctypes.c_ulong * 2)(*[value % 2**64 for value in resource.getrlimit(resource.RLIMIT_CORE)])
policy = (ctypes.c_int * 1)(0)
cpus = (ctypes.c_ulong * 16)(*[sum(1 << b for b in range(64) if 64 * i + b in os.sched_getaffinity(0))
                               for i in range(16)])
attributes = (ctypes.c_uint * 12)(48)
attributes[4] = os.getpriority(0, 0) % 2**32
def calls(pid):
    return {
        "prlimit64": (pid, 4, limits, None),
        "setpriority": (0, pid, os.getpriority(0, 0)),
        "sched_setaffinity": (pid, 128, cpus),
        "sched_setscheduler": (pid, 0, policy),
        "sched_setparam": (pid, policy),
        "sched_setattr": (pid, attributes, 0),
        "ioprio_set": (1, pid, 0),
    }
def errors(pid):
    found = {}
    for name, arguments in calls(pid).items():
        ctypes.set_errno(0)
        result = libc.syscall(word(numbers[name]), *[word(a) if type(a) is int else a for a in arguments])
        found[name] = ctypes.get_errno() if result < 0 else 0
    return found
libc.syscall(word(469), word(-100), b"", None, word(0), word(0))
flags = ctypes.get_errno()
print(json.dumps({"other": errors(pid), "own": errors(0), "file_setattr": flags}))
"""


def _errors(preexec_fn) -> dict:
    other = subprocess.Popen(["/bin/sleep", "60"])
    try:
        probe = subprocess.run(
            [sys.executable, "-I", "-c", _PROBE, json.dumps(_NUMBERS), str(other.pid)],
            preexec_fn=preexec_fn, capture_output=True, text=True, timeout=30, check=False)
    finally:
        other.kill()
        other.wait()
    assert probe.returncode == 0, probe.stderr
    return json.loads(probe.stdout)


@pytest.mark.parametrize("profile", ["default", "debug"])
def test_only_the_calling_process_can_be_changed(profile):
    free = _errors(None)
    if any(free["other"].values()):
        pytest.skip(f"this computer refuses the calls itself: {free['other']}")
    found = _errors(seccomp._make_seccomp_preexec(profile))
    assert found["other"] == dict.fromkeys(_NUMBERS, errno.EPERM)
    assert found["own"] == free["own"]


def test_a_process_namespace_needs_no_rules():
    free = _errors(None)
    assert _errors(seccomp._make_seccomp_preexec("default", own_processes=True))["other"] == free["other"]


def test_flags_of_a_file_cannot_be_set_beside_a_key():
    found = _errors(seccomp._make_seccomp_preexec("default", deny_metadata_mutation=True))
    assert found["file_setattr"] == errno.EPERM


def test_a_name_that_the_library_does_not_know_falls_back_to_the_number():
    x86_64, aarch64 = 0xC000003E, 0xC00000B7
    for position, arch in enumerate((x86_64, aarch64)):
        plan = seccomp._process_control_plan(lambda name: -1, lambda arch=arch: arch)
        assert {rule[0] for rule in plan} == {row[position] for row in seccomp._PROCESS_CONTROL.values()}
    with pytest.raises(RuntimeError, match="prlimit64"):
        seccomp._process_control_plan(lambda name: -1, lambda: 0)
