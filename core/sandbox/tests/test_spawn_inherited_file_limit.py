"""The native child must not raise an inherited protective file-size cap."""

from types import SimpleNamespace

import pytest

from core.sandbox import _spawn, preexec


MIB = 1024 * 1024


@pytest.mark.parametrize("inherited,requested,expected", [
    ((8 * MIB, 8 * MIB), 32, 8 * MIB),
    ((4 * MIB, 64 * MIB), 32, 4 * MIB),
    ((0, 8 * MIB), 32, 0),
    ((-1, -1), 32, 32 * MIB),
    ((64 * MIB, 64 * MIB), 8, 8 * MIB),
])
def test_file_cap_never_raises_inherited_soft_or_hard(monkeypatch, inherited, requested, expected):
    calls = []
    warnings = []
    monkeypatch.setattr(preexec, "_apply_stack_limit", lambda *_: None)
    monkeypatch.setattr(_spawn, "warn_post_fork", warnings.append)
    monkeypatch.setattr(_spawn, "resource", SimpleNamespace(
        RLIMIT_FSIZE=1, RLIMIT_CORE=2, RLIM_INFINITY=-1,
        getrlimit=lambda which: inherited,
        setrlimit=lambda which, values: calls.append((which, values)),
    ))
    _spawn._set_rlimits({"memory_mb": 0, "max_file_mb": requested,
                        "cpu_seconds": 0, "nofile": 0})
    assert calls == [(1, (expected, expected)), (2, (0, 0))]
    assert warnings == []


def test_disabled_file_setting_leaves_inherited_limit_alone(monkeypatch):
    calls = []
    monkeypatch.setattr(preexec, "_apply_stack_limit", lambda *_: None)
    monkeypatch.setattr(_spawn, "resource", SimpleNamespace(
        RLIMIT_CORE=2,
        setrlimit=lambda which, values: calls.append((which, values)),
    ))
    _spawn._set_rlimits({"memory_mb": 0, "max_file_mb": 0,
                        "cpu_seconds": 0, "nofile": 0})
    assert calls == [(2, (0, 0))]


def test_file_limit_failure_still_warns_and_applies_core_limit(monkeypatch):
    calls = []
    warnings = []

    def failed(which, values):
        calls.append((which, values))
        if which == 1:
            raise PermissionError("file limit unavailable")

    monkeypatch.setattr(preexec, "_apply_stack_limit", lambda *_: None)
    monkeypatch.setattr(_spawn, "warn_post_fork", warnings.append)
    monkeypatch.setattr(_spawn, "resource", SimpleNamespace(
        RLIMIT_FSIZE=1, RLIMIT_CORE=2, RLIM_INFINITY=-1,
        getrlimit=lambda which: (-1, -1), setrlimit=failed,
    ))
    _spawn._set_rlimits({"memory_mb": 0, "max_file_mb": 8,
                        "cpu_seconds": 0, "nofile": 0})
    assert calls == [(1, (8 * MIB, 8 * MIB)), (2, (0, 0))]
    assert warnings == [
        b"sandbox: _set_rlimits RLIMIT_FSIZE setrlimit failed -- file-size cap not applied\n"]
