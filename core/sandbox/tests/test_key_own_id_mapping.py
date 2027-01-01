"""Protected mapping policy; mocked mechanics are not namespace proof."""

from types import SimpleNamespace

import pytest

from core.sandbox import _spawn
from core.sandbox.errors import SandboxSetupError


def _identity(monkeypatch, ids=(2600, 2601, 2600, 2601)):
    uid, gid, effective_uid, effective_gid = ids
    monkeypatch.setattr(_spawn, "os", SimpleNamespace(
        getuid=lambda: uid, getgid=lambda: gid,
        geteuid=lambda: effective_uid, getegid=lambda: effective_gid,
    ))


def test_protected_mapping_delegates_only_original_single_id_mapper(monkeypatch):
    _identity(monkeypatch)
    calls = []
    monkeypatch.setattr(_spawn, "_map_own_ids_unprivileged", lambda *args: calls.append(args))
    monkeypatch.setattr(_spawn, "_find_sandbox_binary", lambda *_: pytest.fail("privileged helper lookup"))
    _spawn._map_key_ids_unprivileged(123, 1000)
    assert calls == [(123, 1000)]


@pytest.mark.parametrize("ids", [
    (0, 0, 0, 0), (2600, 2601, 0, 2601), (2600, 2601, 2600, 0),
    (2600, 2601, 2602, 2601), (2600, 2601, 2600, 2602),
])
def test_elevated_or_drifted_identity_refused_before_any_map(monkeypatch, ids):
    _identity(monkeypatch, ids)
    monkeypatch.setattr(_spawn, "_map_own_ids_unprivileged", lambda *_: pytest.fail("map reached"))
    with pytest.raises(SandboxSetupError, match="non-root matching real/effective"):
        _spawn._map_key_ids_unprivileged(123, 1000)


@pytest.mark.parametrize("inside", [0, 1, -1, 65534])
def test_other_namespace_identity_refused_before_mapping(monkeypatch, inside):
    _identity(monkeypatch)
    monkeypatch.setattr(_spawn, "_map_own_ids_unprivileged", lambda *_: pytest.fail("map reached"))
    with pytest.raises(SandboxSetupError, match="namespace identity is unsupported"):
        _spawn._map_key_ids_unprivileged(123, inside)


@pytest.mark.parametrize("error", [PermissionError("denied"), KeyboardInterrupt()])
def test_partial_mapping_failure_preserves_instance_without_helper_retry(monkeypatch, error):
    _identity(monkeypatch)
    calls = []

    def failed(*args):
        calls.append(args)
        raise error

    monkeypatch.setattr(_spawn, "_map_own_ids_unprivileged", failed)
    monkeypatch.setattr(_spawn, "_find_sandbox_binary", lambda *_: pytest.fail("helper fallback"))
    with pytest.raises(type(error)) as caught:
        _spawn._map_key_ids_unprivileged(123, 1000)
    assert caught.value is error
    assert calls == [(123, 1000)]
