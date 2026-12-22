"""Direct entry denial, using input callbacks that abort BEFORE native setup.

No subprocess, namespace probe, key/config payload read or close fault is invoked.
The failed-selection state comes from the genuine original lexical API; it is
used only to require refusal and never as an authority/permission receipt.
"""
from contextlib import nullcontext
import pytest


@pytest.fixture(autouse=True)
def isolated_uninstalled_entry_state(monkeypatch, tmp_path):
    # These cells stop at input conversion or an incomplete selection. They
    # never install a store, allocate metadata, or launch a child. Do not
    # discard genuine custody or reset registered atfork callbacks.
    from core.security import mac_key
    from core.security import _private_key_store as store
    from core.startup import _journal_initial_origin as origin
    assert store._STORE is None
    assert mac_key._NORMAL_METADATA_SCOPE is None
    assert not mac_key._NORMAL_DENIAL_RECORDS
    assert mac_key._NORMAL_DENIAL_ACTIVE is None
    assert origin._CURRENT.get() is None
    assert mac_key._NORMAL_DENIAL_FAILURE is False
    assert mac_key._NORMAL_DENIAL_SEALED is False
    assert store._FAILURE is False
    # This control is genuinely key-free. The mandatory tripwire normally
    # supplies a real synthetic models file, which now correctly requires
    # protected launch. No target is executed by these input-stop controls.
    absent_config = tmp_path / "absent-models-for-entry-control.json"
    assert not absent_config.exists()
    monkeypatch.setenv("RAPTOR_CONFIG", str(absent_config))
    monkeypatch.setattr(mac_key, "_NORMAL_DENIAL_FAILURE", False)
    monkeypatch.setattr(mac_key, "_NORMAL_DENIAL_SEALED", False)
    monkeypatch.setattr(store, "_FAILURE", False)
    yield
    assert store._STORE is None
    assert mac_key._NORMAL_METADATA_SCOPE is None
    assert mac_key._NORMAL_DENIAL_ACTIVE is None
    assert origin._CURRENT.get() is None


class _ReachedEndpointInput(RuntimeError):
    pass


class _CaptureInput(int):
    def __new__(cls):
        value = super().__new__(cls, 1)
        value.calls = 0
        return value

    def __int__(self):
        self.calls += 1
        raise _ReachedEndpointInput("capture conversion reached before denial")


class _StdioInput:
    def __init__(self):
        self.calls = 0

    def fileno(self):
        self.calls += 1
        raise _ReachedEndpointInput("stdio consumption reached before denial")


@pytest.mark.parametrize("entry", ["native", "supervised"])
@pytest.mark.parametrize("selection", ["none", "empty", "incomplete"])
def test_original_execution_entries_refuse_before_inputs(entry, selection):
    from core.startup._journal_initial_origin import (
        original_journal_invocation, _begin_original_selection,
        InitialJournalOriginRefused,
    )
    from core.sandbox import _spawn, supervised
    if entry == "native":
        probe = _CaptureInput()
        def invoke():
            _spawn.run_sandboxed(
                ["never-launched"], target=None, output=None,
                block_network=True, nproc_limit=1, limits={},
                writable_paths=(), readable_paths=None, allowed_tcp_ports=None,
                seccomp_profile=None, seccomp_block_udp=True,
                env={}, cwd=None, timeout=1, max_capture_bytes=probe,
            )
    else:
        probe = _StdioInput()
        def invoke():
            supervised.spawn_supervised(
                ["never-launched"], on_parent_death="kill", env={},
                stdout=probe, pid_ns="off",
            )
    lifetime = nullcontext() if selection == "none" else original_journal_invocation()
    with lifetime:
        if selection == "incomplete":
            _begin_original_selection()  # No account/config/key lookup.
            with pytest.raises(InitialJournalOriginRefused):
                invoke()
            assert probe.calls == 0
        else:
            # Unowned/empty invocation must preserve the original input path.
            # The callback raises before FD use/probes/fork or target launch.
            with pytest.raises(_ReachedEndpointInput):
                invoke()
            assert probe.calls == 1
