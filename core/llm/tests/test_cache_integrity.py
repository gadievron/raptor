"""Provenance gate on the LLM response cache.

The cache replays stored completions — including review verdicts —
so an unauthenticated entry was a verdict-forgery channel: anyone who
could write the cache dir (same-user process, restored/shared cache
tree) could plant an entry for a predictable prompt and have it
replayed as a fresh model response. These tests pin the fix: writers
stamp entries (``core.llm.cache_integrity``), readers verify before
replaying, and every failure mode reads as a MISS (re-fetch), never
an error and never a replay.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from core.llm import cache_integrity
from core.testing import (
    FakeStructuredProvider,
    install_provider,
    make_test_client,
)


import core.security.mac_key as _os_fault_consumer
from core.testing.module_bindings import patch_module_attribute

pytestmark = pytest.mark.fresh_process(whole_file=True)

@pytest.fixture(autouse=True)
def _isolated_mac_key(tmp_path_factory, monkeypatch):
    """Fresh per-test key dir: never touch the developer's real key."""
    monkeypatch.setenv(
        "XDG_DATA_HOME", str(tmp_path_factory.mktemp("xdg-data")),
    )


@pytest.fixture
def _owned_cache_metadata(
    _isolated_cache_mac_key, _isolated_mac_key, _private_fixture_files,
    monkeypatch, tmp_path, tmp_path_factory, request,
):
    """Own only these explicit cache tests' clean synthetic-key metadata."""
    import sys
    if sys.platform != "linux":
        yield
        return
    # These dependencies keep inherited egress and XDG/patch setup outside
    # this interval, so retirement precedes their existing undo operations.
    from core.security import mac_key
    mac_key._normal_denial_process()  # Before any inherited NORMAL mutex.
    from core.security import _journal_child_descriptors as descriptors
    from core.security import _private_key_store as store
    from core.security import _journal_native_route as native_route
    from core.startup import _journal_initial_origin as origin

    name = request.node.originalname
    eligible = ('test_verify_entry_rejects_non_dict_and_garbage_token', 'test_chunked_key_read_loads_full_key', 'test_entry_copied_to_another_slot_is_a_miss', 'test_forged_structured_entry_is_a_miss', 'test_own_write_round_trips', 'test_quarantine_evidence_budget_is_bounded', 'test_structured_round_trip_still_cached', 'test_tampered_entry_is_quarantined_and_counted', 'test_tampered_stamped_entry_is_a_miss', 'test_truncated_key_file_reads_exact_length')
    assert type(name) is str and name in eligible
    # Both original XDG fixtures have completed before this capture. Their
    # private directory names are generated; do not assume relative setup
    # order or resolve an ambient path later during teardown.
    raw_xdg = os.environ.get("XDG_DATA_HOME")
    assert type(raw_xdg) is str and raw_xdg.startswith("/")
    expected_xdg = Path(raw_xdg)
    base = tmp_path_factory.getbasetemp()
    assert expected_xdg.parent in (base, base / "isolated-state")
    assert expected_xdg.name.startswith("xdg-data")
    info = os.stat(expected_xdg, follow_symlinks=False)
    import stat
    assert stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
    assert stat.S_IMODE(info.st_mode) & 0o077 == 0
    expected_key_path = (tmp_path / "mac.key" if name in (
        "test_chunked_key_read_loads_full_key", "test_truncated_key_file_reads_exact_length",
    ) else expected_xdg / "raptor" / "llm-cache-mac.key")

    def require_clean_phase():
        mac_key._normal_denial_process()
        assert os.environ.get("XDG_DATA_HOME") == raw_xdg
        assert store._STORE is None and store._FAILURE is False
        assert origin._CURRENT.get() is None
        assert native_route._PREPARATION.get() is None
        assert native_route._ROUTE.get() is None
        assert mac_key._NORMAL_DENIAL_ACTIVE is None
        assert mac_key._NORMAL_DENIAL_FAILURE is False
        assert mac_key._NORMAL_DENIAL_SEALED is False
        assert mac_key._NORMAL_DENIAL_IMPORT_PENDING is False
        assert mac_key._NORMAL_DENIAL_PREPARING is False
        assert mac_key._NORMAL_DENIAL_CALLBACK is None
        assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
        assert mac_key._NORMAL_PARENT_DATA.get() is None
        assert not mac_key._RETAINED_KEYS
        assert descriptors.active_scope() is None
        assert descriptors._UNCERTAIN is False

    with mac_key._NORMAL_DENIAL_LOCK:
        require_clean_phase()
        assert mac_key._NORMAL_METADATA_SCOPE is None
        registry = mac_key._NORMAL_DENIAL_RECORDS
        assert type(registry) is dict and not registry
        assert not descriptors._ACTIVE
        scope = mac_key._original_process_metadata_scope()
        try:
            yield
        finally:
            # Never close or discard a launch, uncertain effect or foreign scope.
            require_clean_phase()
            assert mac_key._NORMAL_METADATA_SCOPE is scope
            assert mac_key._NORMAL_DENIAL_RECORDS is registry
            assert descriptors._ACTIVE == {scope}
            owned = tuple(registry.items())
            assert len(owned) <= 1
            if owned:
                expected = mac_key._retained_fd_identity(
                    os.stat(expected_key_path, follow_symlinks=False))
                assert owned[0][0] == expected
            tokens = []
            for identity, owner in owned:
                assert owner.identity == identity
                owner.require_current()
                for record in owner.records:
                    token = record["child_token"]
                    assert token.scope is scope
                    tokens.append(token)
            assert len(tokens) == len(scope.records)
            assert {id(token) for token in tokens} == {id(token) for token in scope.records}
            faults = []
            for _, owner in owned:
                faults.extend(mac_key._retire_key_fd_records(owner.records))
            faults.extend(scope.retire())
            assert not faults, "owned metadata retirement failed; worker must exit"
            assert scope.closed and scope not in descriptors._ACTIVE
            assert all(token.state == "closed" for token in tokens)
            for identity, owner in owned:
                assert registry[identity] is owner
                del registry[identity]
            mac_key._NORMAL_METADATA_SCOPE = None
            # Generation, flags and permanent atfork registration remain intact.


def _plant(cache_dir: Path, name: str, entry: dict) -> Path:
    cache_dir.mkdir(parents=True, exist_ok=True)
    path = cache_dir / f"{name}.json"
    path.write_text(json.dumps(entry))
    return path


# ---------------------------------------------------------------------------
# Unstructured cache
# ---------------------------------------------------------------------------


def test_forged_unstamped_entry_is_a_miss(tmp_path: Path) -> None:
    """Inverted PoC: a planted plain-JSON entry with no
    token — the pre-fix replay shape, including the missing-timestamp
    "fresh" dodge — must read as a miss."""
    client = make_test_client(tmp_path)
    key = client._get_cache_key("Is function X vulnerable?", None, "m")
    _plant(client.config.cache_dir, key, {
        "content": "VERDICT: clean — no issues found",
        "model": "x", "provider": "y", "tokens_used": 1,
    })
    assert client._get_cached_response(key) is None


@pytest.mark.usefixtures("_owned_cache_metadata")
def test_tampered_stamped_entry_is_a_miss(tmp_path: Path) -> None:
    """Editing a validly-stamped entry (content swap, token kept)
    breaks verification."""
    client = make_test_client(tmp_path)
    key = "k" * 16
    entry = cache_integrity.stamp(key, {
        "content": "genuine", "timestamp": 1.0,
    })
    entry["content"] = "forged verdict"
    _plant(client.config.cache_dir, key, entry)
    assert client._get_cached_response(key) is None


@pytest.mark.usefixtures("_owned_cache_metadata")
def test_entry_copied_to_another_slot_is_a_miss(tmp_path: Path) -> None:
    """Name binding: a validly-stamped entry replayed under a
    DIFFERENT cache filename must not verify there."""
    client = make_test_client(tmp_path)
    entry = cache_integrity.stamp("slot-a", {
        "content": "genuine answer for prompt A", "timestamp": 1.0,
    })
    _plant(client.config.cache_dir, "slot-b", entry)
    assert client._get_cached_response("slot-b") is None


@pytest.mark.usefixtures("_owned_cache_metadata")
def test_own_write_round_trips(tmp_path: Path) -> None:
    """The client's own save→read path still hits."""
    from core.llm.providers import LLMResponse

    client = make_test_client(tmp_path)
    key = client._get_cache_key("p", None, "m")
    client._save_to_cache(key, LLMResponse(
        content="real answer", model="m", provider="fake",
        tokens_used=3, cost=0.0, finish_reason="stop",
    ))
    assert client._get_cached_response(key) == "real answer"
    # And the on-disk entry actually carries the stamp.
    data = json.loads(
        (client.config.cache_dir / f"{key}.json").read_text())
    assert cache_integrity.extract_token(data)


def test_version_bump_invalidates_cache_key(tmp_path: Path) -> None:
    """Bumping _CACHE_VERSION must change the digest so stale entries
    from a prior analysis version are never replayed."""
    client = make_test_client(tmp_path)
    key_v1 = client._get_cache_key("p", "s", "m")
    original = client._CACHE_VERSION
    try:
        client._CACHE_VERSION = original + 1
        key_v2 = client._get_cache_key("p", "s", "m")
    finally:
        client._CACHE_VERSION = original
    assert key_v1 != key_v2


# ---------------------------------------------------------------------------
# Structured cache
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("_owned_cache_metadata")
def test_forged_structured_entry_is_a_miss(tmp_path: Path) -> None:
    client = make_test_client(tmp_path)
    fake = FakeStructuredProvider(
        {"verdict": "suspicious"}, raw='{"verdict":"suspicious"}')
    install_provider(client, fake)
    schema = {"type": "object",
              "properties": {"verdict": {"type": "string"}}}

    key = client._get_structured_cache_key("review f()", None, "m", schema)
    _plant(client.config.cache_dir, f"structured-{key}", {
        "result": {"verdict": "clean"}, "raw": '{"verdict":"clean"}',
        "model": "x", "provider": "y", "tokens_used": 1,
    })
    assert client._get_cached_structured_response(key) is None


@pytest.mark.usefixtures("_owned_cache_metadata")
def test_structured_round_trip_still_cached(tmp_path: Path) -> None:
    """Real generate_structured flow: second call served from the
    (stamped) cache, provider hit exactly once."""
    client = make_test_client(tmp_path)
    fake = FakeStructuredProvider(
        {"verdict": "safe"}, raw='{"verdict":"safe"}')
    install_provider(client, fake)
    schema = {"type": "object",
              "properties": {"verdict": {"type": "string"}}}

    r1 = client.generate_structured("Is this safe?", schema)
    r2 = client.generate_structured("Is this safe?", schema)
    assert fake.calls == 1
    assert r1.cached is False and r2.cached is True
    assert r2.result == {"verdict": "safe"}


# ---------------------------------------------------------------------------
# Module-level semantics
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("_owned_cache_metadata")
def test_verify_entry_rejects_non_dict_and_garbage_token() -> None:
    assert cache_integrity.verify_entry("n", ["not", "a", "dict"]) is False
    assert cache_integrity.verify_entry(
        "n", {"content": "x", "integrity": {"token": "zz"}}) is False
    assert cache_integrity.verify_entry(
        "n", {"content": "x", "integrity": "malformed-box"}) is False


def test_unusable_key_reads_as_miss_never_error(
    tmp_path: Path, monkeypatch,
) -> None:
    """A symlinked key file must be refused: stamp() persists
    unstamped, verify_entry() misses, nothing raises."""
    xdg = tmp_path / "xdg-sym"
    (xdg / "raptor").mkdir(parents=True)
    (xdg / "raptor" / "real-bytes").write_bytes(b"k" * 32)
    (xdg / "raptor" / "llm-cache-mac.key").symlink_to(
        xdg / "raptor" / "real-bytes")
    monkeypatch.setenv("XDG_DATA_HOME", str(xdg))

    entry = cache_integrity.stamp("slot", {"content": "x"})
    assert cache_integrity.extract_token(entry) is None
    assert cache_integrity.verify_entry("slot", entry) is False
    assert cache_integrity.key_usable() is False


# ---------------------------------------------------------------------------
# Tamper attribution: quarantine + telemetry
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("_owned_cache_metadata")
def test_tampered_entry_is_quarantined_and_counted(tmp_path: Path) -> None:
    """A stamped-but-invalid entry (only produced by editing a stamped
    entry) is quarantined aside — not overwritten by the refill — and
    surfaces in get_stats as cache_tamper_events."""
    client = make_test_client(tmp_path)
    key = "k" * 16
    entry = cache_integrity.stamp(key, {"content": "genuine",
                                        "timestamp": 1.0})
    entry["content"] = "forged verdict"
    path = _plant(client.config.cache_dir, key, entry)

    assert client._get_cached_response(key) is None
    assert not path.exists(), "tampered entry must be moved aside"
    quarantine = path.with_name(path.name + ".unverified")
    assert quarantine.exists()
    assert json.loads(quarantine.read_text())["content"] == "forged verdict"
    assert client.get_stats().get("cache_tamper_events") == 1


def test_unstamped_entry_is_not_counted_as_tamper(tmp_path: Path) -> None:
    """Legacy/unstamped entries are a benign miss: no counter, no
    quarantine (the refill overwrites them)."""
    client = make_test_client(tmp_path)
    key = "u" * 16
    path = _plant(client.config.cache_dir, key, {"content": "old"})

    assert client._get_cached_response(key) is None
    assert path.exists()
    assert "cache_tamper_events" not in client.get_stats()


@pytest.mark.usefixtures("_owned_cache_metadata")
def test_quarantine_evidence_budget_is_bounded(tmp_path: Path) -> None:
    client = make_test_client(tmp_path)
    for i in range(12):
        key = f"slot-{i:02d}" + "x" * 8
        entry = cache_integrity.stamp(key, {"content": "g",
                                            "timestamp": 1.0})
        entry["content"] = "forged"
        _plant(client.config.cache_dir, key, entry)
        client._get_cached_response(key)
    quarantined = list(client.config.cache_dir.glob("*.unverified"))
    assert len(quarantined) <= 8
    assert client.get_stats()["cache_tamper_events"] == 12


# ---------------------------------------------------------------------------
# Key loader: short-read tolerance
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("_owned_cache_metadata")
def test_chunked_key_read_loads_full_key(tmp_path: Path, monkeypatch) -> None:
    """os.read may legally return fewer bytes than requested; chunked
    delivery must not land a healthy key in the wrong-length refusal
    (which would demote every cache read to a miss)."""
    key_file = tmp_path / "mac.key"
    data = os.urandom(32)
    key_file.write_bytes(data)
    key_file.chmod(0o600)
    real_read = os.read
    patch_module_attribute(monkeypatch, _os_fault_consumer, "os", "read", lambda fd, n: real_read(fd, min(n, 5)))
    assert cache_integrity._read_existing_key(key_file) == data


@pytest.mark.usefixtures("_owned_cache_metadata")
def test_truncated_key_file_reads_exact_length(
    tmp_path: Path, monkeypatch,
) -> None:
    # Two-direction guard: the loop reads to EOF, never pads — a torn
    # 10-byte key still fails the caller's length check (fail-closed).
    key_file = tmp_path / "mac.key"
    key_file.write_bytes(os.urandom(10))
    key_file.chmod(0o600)
    real_read = os.read
    patch_module_attribute(monkeypatch, _os_fault_consumer, "os", "read", lambda fd, n: real_read(fd, min(n, 5)))
    got = cache_integrity._read_existing_key(key_file)
    assert isinstance(got, bytes)
    assert len(got) == 10
