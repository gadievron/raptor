"""Tests for core/coverage/journal_mac.py — key-loader read discipline.

The mint/verify/tier semantics are exercised end-to-end by the journal
and fold suites; these tests pin the key *loader* mechanics that those
paths depend on.
"""

from __future__ import annotations

import itertools
import os
from pathlib import Path

import pytest

from core.coverage import journal_mac
from core.security import mac_key

from core.testing.module_bindings import patch_module_attribute


# ---------------------------------------------------------------------------
# Key loader: short-read tolerance
# ---------------------------------------------------------------------------


import core.security.mac_key as _os_fault_consumer


@pytest.fixture
def _owned_raw_key_metadata(_isolated_mac_keys, _owned_tool_scratch, monkeypatch, tmp_path, request):
    """Own only these explicit cache tests' clean synthetic-key metadata."""
    import os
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
    eligible = ('test_chunked_key_read_loads_full_key', 'test_truncated_key_file_reads_exact_length')
    assert type(name) is str and name in eligible
    expected_key_path = tmp_path / "journal-mac.key"

    def require_clean_phase():
        mac_key._normal_denial_process()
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


@pytest.mark.usefixtures("_owned_raw_key_metadata")
def test_chunked_key_read_loads_full_key(tmp_path: Path, monkeypatch) -> None:
    """os.read may legally return fewer bytes than requested; chunked
    delivery must not land a healthy key in the wrong-length refusal
    (which would demote every stamped journal row to the unstamped
    tier)."""
    key_file = tmp_path / "journal-mac.key"
    data = os.urandom(32)
    key_file.write_bytes(data)
    key_file.chmod(0o600)
    real_read = os.read
    patch_module_attribute(monkeypatch, _os_fault_consumer, "os", "read", lambda fd, n: real_read(fd, min(n, 5)))
    assert journal_mac._read_existing_key(key_file) == data


@pytest.mark.usefixtures("_owned_raw_key_metadata")
def test_truncated_key_file_reads_exact_length(
    tmp_path: Path, monkeypatch,
) -> None:
    # Two-direction guard: the loop reads to EOF, never pads — a torn
    # 10-byte key still fails the caller's length check (fail-closed).
    key_file = tmp_path / "journal-mac.key"
    key_file.write_bytes(os.urandom(10))
    key_file.chmod(0o600)
    real_read = os.read
    patch_module_attribute(monkeypatch, _os_fault_consumer, "os", "read", lambda fd, n: real_read(fd, min(n, 5)))
    got = journal_mac._read_existing_key(key_file)
    assert isinstance(got, bytes)
    assert len(got) == 10


# ---------------------------------------------------------------------------
# Key-creation race: the loser must tolerate the winner's write gap
# ---------------------------------------------------------------------------


@pytest.fixture()
def _race_warn_calls(monkeypatch):
    calls: list[tuple] = []
    monkeypatch.setattr(
        journal_mac, "_warn_once_suspect_key",
        lambda *args: calls.append(args),
    )
    return calls


@pytest.fixture()
def _lose_creation_race(
    monkeypatch, tmp_path, _isolated_mac_keys, _owned_tool_scratch,
):
    """Use actual original reads and a naturally losing creation attempt."""
    import stat
    import sys

    data_home = tmp_path / "xdg"
    data_home.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_DATA_HOME", str(data_home))
    original_reader = journal_mac._read_existing_key
    expected_key = data_home / "raptor" / "journal-mac.key"

    def scripted_reader(payloads):
        payloads = iter(payloads)
        current_payload = next(payloads)
        winner_identity = None
        retries_read = 0

        def require_winner(fd, path):
            info = os.fstat(fd)
            linked = os.stat(path, follow_symlinks=False)
            for observed in (info, linked):
                assert stat.S_ISREG(observed.st_mode)
                assert observed.st_uid == os.geteuid()
                assert stat.S_IMODE(observed.st_mode) == 0o600
                assert observed.st_nlink == 1
                assert (observed.st_dev, observed.st_ino) == winner_identity
            return info

        def write_payload(fd, path, payload):
            require_winner(fd, path)
            assert os.fstat(fd).st_size == 0
            remaining = memoryview(payload)
            while remaining:
                written = os.write(fd, remaining)
                if written <= 0:
                    raise OSError("race winner write made no progress")
                remaining = remaining[written:]
            require_winner(fd, path)
            assert os.fstat(fd).st_size == len(payload)

        def read(path):
            nonlocal current_payload, winner_identity, retries_read
            assert path == expected_key
            if winner_identity is None:
                # Preserve actual absence and original participation, then
                # create the winner BEFORE returning to loader O_EXCL.
                result = original_reader(path)
                read.calls += 1
                assert result is None
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                parent = os.stat(path.parent, follow_symlinks=False)
                assert stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid()
                assert stat.S_IMODE(parent.st_mode) & 0o077 == 0
                fd = os.open(
                    path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                    | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                )
                try:
                    info = os.fstat(fd)
                    winner_identity = info.st_dev, info.st_ino
                    write_payload(fd, path, current_payload)
                finally:
                    os.close(fd)
                return result
            if retries_read:
                payload = next(payloads)
                if payload != current_payload:
                    # Fill only the captured, still-empty winner inode.
                    fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                    try:
                        write_payload(fd, path, payload)
                    finally:
                        os.close(fd)
                    current_payload = payload
            linked = os.stat(path, follow_symlinks=False)
            assert (linked.st_dev, linked.st_ino) == winner_identity
            assert stat.S_ISREG(linked.st_mode) and linked.st_uid == os.geteuid()
            assert stat.S_IMODE(linked.st_mode) == 0o600 and linked.st_nlink == 1
            result = original_reader(path)
            read.calls += 1
            retries_read += 1
            return result  # Exact original result object, including empty bytes.

        read.calls = 0
        return read

    # Keep only the existing no-delay seam. Actual os.open is never patched;
    # loader O_EXCL naturally loses to the already-created winner inode.
    patch_module_attribute(monkeypatch, mac_key, "time", "sleep", lambda s: None)
    if sys.platform != "linux":
        yield scripted_reader
        return
    from core.security import _journal_child_descriptors as descriptors
    from core.security import _private_key_store as store
    from core.security import _journal_native_route as native_route
    from core.startup import _journal_initial_origin as origin
    from core.llm.budget_errors import LLMBudgetExceededError

    data_home_text = os.environ.get("XDG_DATA_HOME")
    assert type(data_home_text) is str and Path(data_home_text).is_absolute()
    data_home = Path(data_home_text)
    assert data_home.resolve() == data_home
    expected_key = data_home / "raptor" / "journal-mac.key"
    selector = journal_mac._key_path
    selector_code = selector.__code__
    record_type = mac_key._NormalKeyDenialRecord
    owner = mac_key._parent_owner_state()
    credentials = mac_key._normal_launch_credentials()

    def data_home_identity():
        info = os.stat(data_home, follow_symlinks=False)
        assert stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
        assert stat.S_IMODE(info.st_mode) & 0o077 == 0
        return info.st_dev, info.st_ino

    home_identity = data_home_identity()

    def require_owner():
        current = mac_key._parent_owner_state()
        assert current[:2] == owner[:2] and current[2] is owner[2]
        assert current[3] == owner[3]
        assert mac_key._normal_launch_credentials() == credentials
        assert os.environ.get("XDG_DATA_HOME") == data_home_text
        assert data_home_identity() == home_identity
        assert journal_mac._key_path is selector and selector.__code__ is selector_code
        assert mac_key._NormalKeyDenialRecord is record_type
        assert selector() == expected_key

    def require_clean_phase():
        mac_key._normal_denial_process()
        require_owner()
        assert store._STORE is None and store._FAILURE is False
        assert origin._CURRENT.get() is None
        assert native_route._PREPARATION.get() is None and native_route._ROUTE.get() is None
        assert mac_key._NORMAL_DENIAL_ACTIVE is None
        assert mac_key._NORMAL_DENIAL_FAILURE is False
        assert mac_key._NORMAL_DENIAL_SEALED is False
        assert mac_key._NORMAL_DENIAL_IMPORT_PENDING is False
        assert mac_key._NORMAL_DENIAL_PREPARING is False
        assert mac_key._NORMAL_DENIAL_CALLBACK is None
        assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
        assert mac_key._NORMAL_PARENT_DATA.get() is None
        assert not mac_key._RETAINED_KEYS
        assert descriptors.active_scope() is None and descriptors._UNCERTAIN is False

    # Mechanical metadata ownership only: never load/create/read a key here.
    mac_key._normal_denial_process()  # Before a possibly inherited mutex.
    with mac_key._NORMAL_DENIAL_LOCK:
        require_clean_phase()
        assert mac_key._NORMAL_METADATA_SCOPE is None
        registry = mac_key._NORMAL_DENIAL_RECORDS
        assert type(registry) is dict and not registry
        assert not descriptors._ACTIVE
        try:
            os.stat(expected_key, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise AssertionError("race winner key must start absent")
        scope = mac_key._original_process_metadata_scope()
        assert type(scope) is descriptors._ProcessMetadataScope
    body_error = None
    try:
        yield scripted_reader  # No NORMAL/material lock spans the body.
    except BaseException as error:
        body_error = error
        raise
    finally:
        faults = []
        try:
            mac_key._normal_denial_process()  # Never take an inherited mutex.
            require_owner()
            with mac_key._NORMAL_DENIAL_LOCK:
                require_clean_phase()
                assert mac_key._NORMAL_METADATA_SCOPE is scope
                assert mac_key._NORMAL_DENIAL_RECORDS is registry
                assert descriptors._ACTIVE == {scope}
                scope.require_active()
                scope.require_cleanup_owner()
                owned = tuple(registry.items())
                # One source-proven purpose, never two arbitrary key objects.
                assert len(owned) <= 1
                try:
                    info = os.stat(expected_key, follow_symlinks=False)
                except FileNotFoundError:
                    assert not owned
                else:
                    assert len(owned) == 1
                    assert owned[0][0] == mac_key._normal_key_metadata(info)
                tokens = []
                for identity, record_owner in owned:
                    assert type(record_owner) is record_type
                    assert record_owner.identity == identity
                    record_owner.require_current()
                    for record in record_owner.records:
                        token = record["child_token"]
                        assert token.scope is scope
                        tokens.append(token)
                assert len(tokens) == len(scope.records)
                assert {id(token) for token in tokens} == {id(token) for token in scope.records}
                try:
                    for _, record_owner in owned:
                        try:
                            faults.extend(mac_key._retire_key_fd_records(record_owner.records))
                        except BaseException as error:
                            faults.append(error)
                finally:
                    # Scope retirement is independent of every record close,
                    # including a protected exception raised by the closer.
                    try:
                        faults.extend(scope.retire())
                    except BaseException as error:
                        faults.append(error)
                if not faults:
                    assert scope.closed and not descriptors._ACTIVE
                    assert all(token.state == "closed" for token in tokens)
                    require_clean_phase()
                    for identity, record_owner in owned:
                        assert registry[identity] is record_owner
                        del registry[identity]
                    assert not registry and mac_key._NORMAL_METADATA_SCOPE is scope
                    mac_key._NORMAL_METADATA_SCOPE = None
        except BaseException as error:
            faults.append(error)
        if faults:
            # Keep uncertain/foreign/partially retired state unavailable. The
            # original selector preserves protected body/retirement failures.
            mac_key._finish_parent_context(body_error, faults, LLMBudgetExceededError)

def test_race_loser_retries_through_empty_read(
        monkeypatch, _race_warn_calls, _lose_creation_race) -> None:
    """Between the winner's O_EXCL create and its write the key file
    exists with 0 bytes. The loser must keep polling through that
    transient shape and stamp with the winner's full key — aborting on
    the first short read left the loser's rows unstamped (no verdict
    reuse) and flagged the operator's healthy key as suspect."""
    full_key = b"k" * 32
    reads = _lose_creation_race([b"", full_key])
    monkeypatch.setattr(
        journal_mac, "_read_existing_key", reads,
    )

    assert journal_mac._load_or_create_key() == full_key
    assert _race_warn_calls == []
    assert reads.calls == 3


def test_persistent_wrong_length_warns_after_retries(
        monkeypatch, _race_warn_calls, _lose_creation_race) -> None:
    """A key file that STAYS short is genuinely suspect: the loop runs
    out of retries, warns once, and refuses (None)."""
    reads = _lose_creation_race(itertools.repeat(b"short"))
    monkeypatch.setattr(
        journal_mac, "_read_existing_key", reads,
    )

    assert journal_mac._load_or_create_key() is None
    assert len(_race_warn_calls) == 1
    assert "wrong length" in _race_warn_calls[0][1]
    assert reads.calls == 1 + mac_key._RACE_RETRIES


class TestAdditiveFieldForwardCompat:
    """The measured basis for persisting new facts in EXISTING row
    fields (the mark-context body) instead of additive schema fields:
    this reader's dataclass round-trip drops unknown fields before the
    MAC recompute, so an additive field covered by a newer writer's
    token demotes the whole row here."""

    def _stamped_row(self, tmp_path, monkeypatch):
        import json

        from core.coverage.journal import (
            ReviewJournalEntry,
            append_entry,
            now_iso,
        )
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
        run = tmp_path / "run1"
        run.mkdir()
        append_entry(run, ReviewJournalEntry(
            ts=now_iso(), run_id="run1", file="a.c", function="f",
            verdict="clean", source_hash="", line_start=1, line_end=2,
        ))
        return run, json.loads((run / "review-journal.jsonl").read_text())

    def test_covered_additive_field_demotes_to_tampered(
            self, tmp_path, monkeypatch):
        import json

        from core.coverage.journal import load_entries
        run, row = self._stamped_row(tmp_path, monkeypatch)
        row.pop(journal_mac.TOKEN_KEY, None)
        row["future_field"] = {"sid": "inherited"}
        row[journal_mac.TOKEN_KEY] = journal_mac.mint_row(row)
        (run / "review-journal.jsonl").write_text(json.dumps(row) + "\n")
        entry = load_entries(run)[0]
        assert "future_field" not in entry.to_dict()
        assert journal_mac.entry_provenance(entry) == journal_mac.ROW_TAMPERED

    def test_uncovered_additive_field_is_ignored_and_unauthenticated(
            self, tmp_path, monkeypatch):
        # The complementary fact: an unknown field OUTSIDE the token's
        # coverage does not break verification — the reader ignores
        # unknown JSON keys — which is exactly why authority-bearing
        # facts must ride a COVERED field, never a loose key.
        import json

        from core.coverage.journal import load_entries
        run, row = self._stamped_row(tmp_path, monkeypatch)
        row["future_field"] = "attacker-appended, not MAC-covered"
        (run / "review-journal.jsonl").write_text(json.dumps(row) + "\n")
        entry = load_entries(run)[0]
        assert journal_mac.entry_provenance(entry) == journal_mac.ROW_VERIFIED
        assert "future_field" not in entry.to_dict()

    def test_run_path_stamped_resolved_and_mac_covered(
            self, tmp_path, monkeypatch):
        """``append_entry`` stamps the RESOLVED run-dir path into the
        MAC-covered ``run_path`` field (never caller-supplied) — the
        findings re-import gate keys raw-receipt scope on it, so an
        attacker redirecting the field must demote the row. Writing
        through a symlink alias stamps the real path (writer/reader
        symmetry)."""
        import json

        from core.coverage.journal import (
            ReviewJournalEntry,
            append_entry,
            load_entries,
            now_iso,
        )
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
        real = tmp_path / "real-run"
        real.mkdir()
        alias = tmp_path / "alias-run"
        alias.symlink_to(real)
        append_entry(alias, ReviewJournalEntry(
            ts=now_iso(), run_id="alias-run", file="a.c", function="f",
            verdict="clean", source_hash="", line_start=1, line_end=2,
            run_path="/attacker/supplied",  # overwritten by the stamp
        ))
        entry = load_entries(real)[0]
        assert entry.run_path == str(real.resolve())
        assert journal_mac.entry_provenance(entry) == journal_mac.ROW_VERIFIED
        # Redirecting the persisted field breaks the token.
        row = json.loads(
            (real / "review-journal.jsonl").read_text())
        row["run_path"] = str(tmp_path / "other-run")
        (real / "review-journal.jsonl").write_text(json.dumps(row) + "\n")
        tampered = load_entries(real, fresh=True)[0]
        assert (journal_mac.entry_provenance(tampered)
                == journal_mac.ROW_TAMPERED)

    def test_covered_body_field_round_trips_verified(
            self, tmp_path, monkeypatch):
        from core.coverage.journal import (
            ReviewJournalEntry,
            append_entry,
            load_entries,
            now_iso,
        )
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
        run = tmp_path / "run2"
        run.mkdir()
        note = "[mark-context] tty=stdin sid=inherited envm=none"
        append_entry(run, ReviewJournalEntry(
            ts=now_iso(), run_id="run2", file="a.c", function="f",
            verdict="clean", source_hash="", body=note,
        ))
        entry = load_entries(run)[0]
        assert entry.body == note
        assert journal_mac.entry_provenance(entry) == journal_mac.ROW_VERIFIED


@pytest.mark.parametrize("replace_reader", [False, True], ids=["original", "replaced"])
def test_journal_loader_selects_shared_default_or_preserves_replacement(
        tmp_path, monkeypatch, replace_reader):
    """The default uses shared dispatch; replacements stay opaque to the caller."""
    path = tmp_path / "journal-mac.key"
    calls = []

    def replacement(_path):
        raise AssertionError("the journal caller must not invoke a custom reader")

    if replace_reader:
        monkeypatch.setattr(journal_mac, "_read_existing_key", replacement)
    monkeypatch.setattr(journal_mac, "_key_path", lambda: path)

    def capture(selected_path, *, key_len, warn, read_existing):
        calls.append((selected_path, key_len, warn, read_existing))
        return None

    monkeypatch.setattr(mac_key, "load_or_create_key", capture)
    assert journal_mac._legacy_load_or_create_key() is None
    assert len(calls) == 1
    selected_path, key_len, warn, reader = calls[0]
    assert selected_path is path
    assert key_len == journal_mac._KEY_LEN
    assert warn is journal_mac._warn_once_suspect_key
    assert reader is (replacement if replace_reader else None)


@pytest.mark.parametrize("replace_reader", [False, True], ids=["original", "replaced"])
def test_journal_loader_propagates_shared_key_refusal(
        tmp_path, monkeypatch, replace_reader):
    """Reader selection never turns a shared-loader refusal into key material."""
    path = tmp_path / "journal-mac.key"
    stop = mac_key.ExistingKeyRefused("owned journal loader refusal")
    calls = []

    def replacement(_path):
        raise AssertionError("the journal caller must not invoke a custom reader")

    if replace_reader:
        monkeypatch.setattr(journal_mac, "_read_existing_key", replacement)
    monkeypatch.setattr(journal_mac, "_key_path", lambda: path)

    def refuse(selected_path, *, key_len, warn, read_existing):
        calls.append((selected_path, read_existing))
        raise stop

    monkeypatch.setattr(mac_key, "load_or_create_key", refuse)
    with pytest.raises(mac_key.ExistingKeyRefused) as caught:
        journal_mac._legacy_load_or_create_key()
    assert caught.value is stop
    assert len(calls) == 1
    assert calls[0][0] is path
    assert calls[0][1] is (replacement if replace_reader else None)


@pytest.fixture(autouse=True)
def _owned_additive_journal_metadata(request):
    """Own the four declared DATA-only journal operations, lazily."""
    selected = request.node.cls is TestAdditiveFieldForwardCompat and request.node.originalname in (
        "test_covered_additive_field_demotes_to_tampered",
        "test_uncovered_additive_field_is_ignored_and_unauthenticated",
        "test_run_path_stamped_resolved_and_mac_covered",
        "test_covered_body_field_round_trips_verified",
    )
    if not selected:
        yield
        return
    # These are genuine coverage fixtures; teardown stays inside their
    # existing patch, egress, scratch and inherited-XDG lifetimes.
    for dependency in ("_isolated_mac_keys", "_owned_tool_scratch"):
        request.getfixturevalue(dependency)
    tmp_path = request.getfixturevalue("tmp_path")
    import stat
    import sys
    if sys.platform != "linux":
        yield
        return
    from core.security import _journal_child_descriptors as descriptors
    from core.security import _private_key_store as store
    from core.security import _journal_native_route as native_route
    from core.startup import _journal_initial_origin as origin
    from core.llm.budget_errors import LLMBudgetExceededError

    owner = mac_key._parent_owner_state()
    credentials = mac_key._normal_launch_credentials()
    inherited_text = os.environ.get("XDG_DATA_HOME")
    assert type(inherited_text) is str and Path(inherited_text).is_absolute()
    inherited = Path(inherited_text)
    final_home = tmp_path / "xdg"
    final_text = str(final_home)
    assert inherited != final_home
    expected_key = final_home / "raptor" / "journal-mac.key"
    selector = journal_mac._key_path
    selector_code = selector.__code__
    record_type = mac_key._NormalKeyDenialRecord
    scope_type = descriptors._ProcessMetadataScope

    def private_directory_identity(path):
        assert path.is_absolute() and path.resolve() == path
        info = os.stat(path, follow_symlinks=False)
        assert stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
        assert stat.S_IMODE(info.st_mode) & 0o077 == 0
        return info.st_dev, info.st_ino

    inherited_identity = private_directory_identity(inherited)
    temporary_identity = private_directory_identity(tmp_path)

    def require_owner(*, final):
        current = mac_key._parent_owner_state()
        assert current[:2] == owner[:2] and current[2] is owner[2]
        # Only the bodies' declared XDG transition is permitted. HOME and
        # explicit configuration, process/task and credentials stay original.
        assert current[3][0] == owner[3][0] and current[3][2] == owner[3][2]
        assert current[3][1] == (final_text if final else inherited_text)
        assert mac_key._normal_launch_credentials() == credentials
        assert private_directory_identity(inherited) == inherited_identity
        assert private_directory_identity(tmp_path) == temporary_identity
        assert journal_mac._key_path is selector and selector.__code__ is selector_code
        assert mac_key._NormalKeyDenialRecord is record_type
        assert descriptors._ProcessMetadataScope is scope_type
        if final:
            private_directory_identity(final_home)
            assert selector() == expected_key
        else:
            assert selector() == inherited / "raptor" / "journal-mac.key"

    def require_clean_phase(*, final):
        mac_key._normal_denial_process()
        require_owner(final=final)
        assert store._STORE is None and store._FAILURE is False
        assert origin._CURRENT.get() is None
        assert native_route._PREPARATION.get() is None and native_route._ROUTE.get() is None
        assert mac_key._NORMAL_DENIAL_ACTIVE is None
        assert mac_key._NORMAL_DENIAL_FAILURE is False
        assert mac_key._NORMAL_DENIAL_SEALED is False
        assert mac_key._NORMAL_DENIAL_IMPORT_PENDING is False
        assert mac_key._NORMAL_DENIAL_PREPARING is False
        assert mac_key._NORMAL_DENIAL_CALLBACK is None
        assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
        assert mac_key._NORMAL_PARENT_DATA.get() is None
        assert not mac_key._RETAINED_KEYS
        assert descriptors.active_scope() is None and descriptors._UNCERTAIN is False

    mac_key._normal_denial_process()  # Before any possibly inherited mutex.
    with mac_key._NORMAL_DENIAL_LOCK:
        require_clean_phase(final=False)
        assert mac_key._NORMAL_METADATA_SCOPE is None
        registry = mac_key._NORMAL_DENIAL_RECORDS
        assert type(registry) is dict and not registry
        assert not descriptors._ACTIVE
        # No final root or key is acquired here. Original bodies create it
        # only after their explicit final-XDG selection and actual append.
        try:
            os.stat(final_home, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise AssertionError("additive journal data home must start absent")
        scope = mac_key._original_process_metadata_scope()
        assert type(scope) is scope_type
    body_error = None
    try:
        yield  # No NORMAL/material lock or material context spans the body.
    except BaseException as error:
        body_error = error
        raise
    finally:
        faults = []
        try:
            mac_key._normal_denial_process()
            require_owner(final=True)
            with mac_key._NORMAL_DENIAL_LOCK:
                require_clean_phase(final=True)
                assert mac_key._NORMAL_METADATA_SCOPE is scope
                assert mac_key._NORMAL_DENIAL_RECORDS is registry
                assert descriptors._ACTIVE == {scope}
                scope.require_active()
                scope.require_cleanup_owner()
                owned = tuple(registry.items())
                assert len(owned) == 1  # Exactly the real journal purpose.
                info = os.stat(expected_key, follow_symlinks=False)
                assert owned[0][0] == mac_key._normal_key_metadata(info)
                tokens = []
                for identity, record_owner in owned:
                    assert type(record_owner) is record_type
                    assert record_owner.identity == identity
                    record_owner.require_current()  # Original root/name/FD chain.
                    for record in record_owner.records:
                        token = record["child_token"]
                        assert token.scope is scope
                        tokens.append(token)
                assert len({id(token) for token in tokens}) == len(tokens)
                assert len(tokens) == len(scope.records)
                assert {id(token) for token in tokens} == {id(token) for token in scope.records}
                try:
                    for _, record_owner in owned:
                        try:
                            faults.extend(mac_key._retire_key_fd_records(record_owner.records))
                        except BaseException as error:
                            faults.append(error)
                finally:
                    try:
                        faults.extend(scope.retire())
                    except BaseException as error:
                        faults.append(error)
                if not faults:
                    assert scope.closed and not descriptors._ACTIVE
                    assert all(token.state == "closed" for token in tokens)
                    require_clean_phase(final=True)
                    for identity, record_owner in owned:
                        assert registry[identity] is record_owner
                        del registry[identity]
                    assert not registry and mac_key._NORMAL_METADATA_SCOPE is scope
                    mac_key._NORMAL_METADATA_SCOPE = None
        except BaseException as error:
            faults.append(error)
        if faults:
            mac_key._finish_parent_context(body_error, faults, LLMBudgetExceededError)
