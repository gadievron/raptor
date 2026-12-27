"""AFL++ launches get their shared memory, settings and honest advice."""

import logging
import sys

import pytest

from core.testing.config_pair import reports_with_and_without_config
from packages.fuzzing.afl_runner import AFLRunner

# The real launch wrapper around a stand-in tool, so no AFL++ is needed. The
# tool does what afl-fuzz does first: create, attach and remove its map.
_WORKER = r'''
import json, sys
from pathlib import Path
from packages.fuzzing.afl_runner import _SandboxedAFLInstance
out = Path(sys.argv[1])
tool = """
import ctypes, json, os
libc = ctypes.CDLL(None, use_errno=True)
libc.shmat.restype = ctypes.c_long
segment = libc.shmget(0, 65536, 0o1600)
attached = libc.shmat(segment, None, 0) != -1
removed = libc.shmctl(segment, 0, None) == 0
print(json.dumps([segment >= 0, attached, removed,
                  os.environ.get("AFL_PATH"), os.environ.get("ASAN_OPTIONS")]))
"""
instance = _SandboxedAFLInstance(
    name="main", cmd=["/usr/bin/python3", "-c", tool],
    env={"PATH": "/usr/bin", "AFL_PATH": "/x; touch y $(id)", "ASAN_OPTIONS": "a=1:b=2"},
    stdout_path=out / "stdout", stderr_path=out / "stderr", output_dir=out,
    readable_paths=[], timeout_s=60)
instance._run()
if instance.error is not None:
    raise instance.error
assert instance.returncode() == 0, (out / "stderr").read_text()
print((out / "stdout").read_text().strip())
'''


@pytest.mark.skipif(sys.platform != "linux", reason="Linux sandbox lane")
def test_instance_has_shared_memory_and_settings(tmp_path):
    from core.sandbox import check_landlock_available, check_mount_available
    if not (check_mount_available() and check_landlock_available()):
        pytest.skip("requires mount namespaces and Landlock")
    out = tmp_path / "out"
    out.mkdir()
    expected = [True, True, True, "/x; touch y $(id)", "a=1:b=2"]
    assert reports_with_and_without_config(
        _WORKER, tmp_path, str(out)) == (expected, expected)


def _advice(caplog, text):
    caplog.clear()
    with caplog.at_level(logging.ERROR):
        AFLRunner._log_common_afl_startup_error(text)
    return caplog.text


def test_a_refused_segment_is_not_called_a_system_limit(caplog):
    # What afl-fuzz 4.33c prints, its own wrong suggestion included.
    advice = _advice(caplog, (
        "[-]  SYSTEM ERROR : shmget() failed, try running afl-system-config\n"
        "    Stop location : afl_shm_init(), src/afl-sharedmem.c:303\n"
        "       OS message : Operation not permitted\n"))
    assert "BLOCKED BY THE SANDBOX" in advice
    assert "sudo" not in advice


def test_a_real_limit_still_names_the_system_tool(caplog):
    advice = _advice(caplog, (
        "[-]  SYSTEM ERROR : shmget() failed, try running afl-system-config\n"
        "       OS message : No space left on device\n"))
    assert "sudo afl-system-config" in advice
