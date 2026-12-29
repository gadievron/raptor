"""Check atomic replacement and cleanup on a temporary hosts file."""

import os
import stat
import sys

import pytest

from core.testing.llm_hosts_tripwire import _write_file_atomically

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux /proc ownership")


def test_atomic_write_preserves_content_mode_and_cleans_tmp(tmp_path):
    target = tmp_path / "hosts"
    target.write_text("before\n")
    target.chmod(0o604)
    _write_file_atomically(target, "after\n")
    assert target.read_text() == "after\n"
    assert stat.S_IMODE(target.stat().st_mode) == 0o604
    assert not list(tmp_path.glob("*.raptor-tripwire-tmp"))


def test_atomic_write_failure_keeps_original(tmp_path, monkeypatch):
    # A crash mid-write must never leave a truncated hosts file: the
    # temp absorbs the failure and the published file stays intact.
    target = tmp_path / "hosts"
    target.write_text("before\n")

    def boom(fd):
        raise OSError("simulated device failure")

    monkeypatch.setattr(os, "fsync", boom)
    with pytest.raises(OSError, match="simulated device failure"):
        _write_file_atomically(target, "after\n")
    assert target.read_text() == "before\n"
    assert not list(tmp_path.glob("*.raptor-tripwire-tmp"))
