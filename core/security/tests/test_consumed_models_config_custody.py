"""Consumer custody controls with self-authored synthetic configurations.

No provider request, original selected-origin forgery, sandbox target or native
policy is exercised. Existing finite metadata fixture owns all new denial FDs."""
import json
import os

import pytest

from core.security.tests.test_key_metadata_enrollment import metadata_owner as metadata_owner

pytestmark = pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py


class SyntheticStore:
    def __init__(self):
        self.values = {}

    def get(self, provider):
        return self.values.get(provider)

    def set(self, provider, value):
        self.values[provider] = value


def config(tmp_path, name, *, entries=None, mode=0o600):
    parent = tmp_path / name
    parent.mkdir(mode=0o700)
    path = parent / "models.json"
    path.write_text(json.dumps({"models": entries or []}))
    path.chmod(mode)
    return path


@pytest.fixture(autouse=True)
def no_selected_authority():
    from core.security import _private_key_store as store
    from core.startup import _journal_initial_origin as origin
    from core.security import mac_key
    assert mac_key._NORMAL_DENIAL_FAILURE is False
    assert mac_key._NORMAL_DENIAL_SEALED is False
    assert store._STORE is None and not store._FAILURE
    assert origin._CURRENT.get() is None
    yield
    assert store._STORE is None and not store._FAILURE
    assert origin._CURRENT.get() is None


def test_two_actual_consumers_retain_A_after_active_path_switches_to_B(
    tmp_path, metadata_owner, monkeypatch,
):
    from core.llm import detection
    from core.llm.dispatcher.auth import seed_from_config
    from core.security import mac_key
    from core.sandbox import _protected_paths
    from core.sandbox.errors import SandboxSetupError

    # Non-Anthropic entries ensure original resolution performs no paid call.
    a = config(tmp_path, "A", entries=[{"provider": "fixture", "api_key": "synthetic-A"}])
    b = config(tmp_path, "B", entries=[{"provider": "fixture", "api_key": "synthetic-B"}])
    monkeypatch.setenv("RAPTOR_CONFIG", str(a))
    cached = detection._read_config_models()
    assert cached == [{"provider": "fixture", "api_key": "synthetic-A"}]
    monkeypatch.setenv("RAPTOR_CONFIG", str(b))
    credentials = SyntheticStore()
    seed_from_config(credentials)
    assert credentials.get("fixture") == "synthetic-B"
    identities = {mac_key._retained_fd_identity(path.stat()) for path in (a, b)}
    assert identities <= set(mac_key._NORMAL_DENIAL_RECORDS)
    assert not mac_key._NORMAL_DENIAL_FAILURE
    with mac_key.normal_key_launch_epoch():
        actual = mac_key.existing_key_launch_exclusions()
        assert identities <= actual
        for path in (a, b):
            fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
            try:
                with pytest.raises(SandboxSetupError, match="protected key custody"):
                    _protected_paths.require_key_descriptor_exclusion([fd], actual)
                os.fstat(fd)  # Original checker never takes borrowed close duty.
            finally:
                os.close(fd)


@pytest.mark.parametrize("consumer", ["detection", "auth"])
@pytest.mark.parametrize("kind", ["budget", "journal"])
def test_registration_terminal_precedes_payload_and_preserves_identity(
    tmp_path, metadata_owner, monkeypatch, consumer, kind,
):
    from core.llm import detection
    from core.llm.budget_errors import LLMBudgetExceededError
    from core.llm.dispatcher.auth import seed_from_config
    from core.security import mac_key
    from core.security._journal_refusal import JournalProtectionRefused
    from core.source import gated

    path = config(tmp_path, "fault")
    monkeypatch.setenv("RAPTOR_CONFIG", str(path))
    error = (LLMBudgetExceededError if kind == "budget" else JournalProtectionRefused)(
        "synthetic registration terminal")
    opened, reads, registered = [], [], []
    original_open = gated._open_gated

    class ObservedStream:
        def __init__(self, stream):
            self.stream = stream

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return self.stream.__exit__(*args)

        def fileno(self):
            return self.stream.fileno()

        def read(self, *args):
            reads.append(True)
            return self.stream.read(*args)

    def observe(*args, **kwargs):
        stream, info = original_open(*args, **kwargs)
        opened.append(stream)
        return ObservedStream(stream), info

    def fail(actual_path, fd, *, selected_key):
        assert actual_path == path and selected_key is False
        assert os.fstat(fd).st_ino == path.stat().st_ino
        registered.append(fd)
        raise error

    monkeypatch.setattr(gated, "_open_gated", observe)
    monkeypatch.setattr(mac_key, "_normal_register_consumed_key", fail)
    with pytest.raises(type(error)) as caught:
        if consumer == "detection":
            detection._read_config_models()
        else:
            seed_from_config(SyntheticStore())
    assert caught.value is error
    assert len(registered) == len(opened) == 1
    assert reads == [] and opened[0].closed


@pytest.mark.fresh_process
def test_keyless_loose_config_keeps_read_result_but_cannot_claim_registration(
    tmp_path, metadata_owner, monkeypatch,
):
    from core.llm import detection
    from core.security import mac_key
    path = config(tmp_path, "keyless", mode=0o644)
    monkeypatch.setenv("RAPTOR_CONFIG", str(path))
    assert detection._read_config_models() == []
    assert mac_key._NORMAL_DENIAL_FAILURE
    with pytest.raises(mac_key.ExistingKeyRefused):
        with mac_key.normal_key_launch_epoch():
            pytest.fail("ordinary metadata uncertainty cannot authorize launch")


def test_generic_jsonc_consumption_does_not_enroll_models_objects(tmp_path, metadata_owner):
    from core.json import load_json_with_comments
    from core.security import mac_key
    path = config(tmp_path, "generic")
    assert load_json_with_comments(path) == {"models": []}
    assert not mac_key._NORMAL_DENIAL_RECORDS
    assert not mac_key._NORMAL_DENIAL_FAILURE
