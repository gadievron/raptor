"""Timed-out CPG builds never abandon the dying JVM's handle.

A SIGKILLed multi-GB JVM can outlive the post-kill grace in kernel-side
address-space teardown. The stall-monitor timeout path must hand the
unreaped handle to the background reaper instead of leaving it
unobserved (a zombie, or a still-dying JVM nobody waits on) for the
parent's lifetime. Hermetic: an injected Popen substitute, no process.
"""

from __future__ import annotations

import subprocess

from packages.joern import runner
from packages.joern import server


class _UnkillableBuild:
    """Popen stand-in whose wait() never succeeds (JVM stuck dying)."""

    instances: list["_UnkillableBuild"] = []

    def __init__(self, command, **kwargs):
        self.command = command
        self.pid = 4242  # never signalled: kill() below is recorded only
        self.returncode = None
        self.stdout = None
        self.stderr = None
        self.stdin = None
        self.kills = 0
        _UnkillableBuild.instances.append(self)

    def wait(self, timeout=None):
        raise subprocess.TimeoutExpired(self.command, timeout)

    def kill(self):
        self.kills += 1


def test_timeout_path_hands_unkillable_build_to_background_reaper(
        tmp_path, monkeypatch):
    _UnkillableBuild.instances = []
    reaped = []
    monkeypatch.setattr(server, "_reap_in_background", reaped.append)
    monkeypatch.setattr(runner.subprocess, "Popen", _UnkillableBuild)

    result = runner._build_cpg_with_stall_monitor(
        ["joern-parse", str(tmp_path)], tmp_path / "cpg.bin", tmp_path,
        None, 1, lambda message: None,
    )

    assert result.build_failed
    assert len(_UnkillableBuild.instances) == 1
    proc = _UnkillableBuild.instances[0]
    assert proc.kills >= 1, "timeout never tried to kill the build"
    assert reaped == [proc], (
        "unkillable build was abandoned instead of handed to the reaper"
    )
