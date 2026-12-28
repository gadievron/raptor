"""core.security.mac_key — shared per-purpose MAC key discipline.

The load-or-create contract: O_EXCL atomic creation with complete
writes, fd-fstat read discipline (symlink / foreign-owner / permissive
mode refusal), immediate fail-closed on stable wrong-length content,
and race-loser tolerance of the winner's create-to-write window with
no suspect-key warning on the benign race.
"""

from __future__ import annotations

from contextlib import ExitStack
import itertools
import multiprocessing
import os

from core.testing.module_bindings import patch_module_attribute
import stat
import time
from pathlib import Path
from threading import BrokenBarrierError

import pytest

from core.security import mac_key

_KEY_LEN = 32


@pytest.fixture
def _owned_selected_read_metadata(key_path, monkeypatch, tmp_path, request):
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
    eligible = ('test_stale_empty_key_refused_immediately_without_retry_stall', 'test_stale_short_key_refused', 'test_far_future_mtime_reads_stale_and_refuses', 'test_recreate_hint_lands_in_remedy', 'test_chunked_read_delivers_full_key')
    assert type(name) is str and name in eligible
    expected_key_path = key_path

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


@pytest.fixture()
def key_path(tmp_path: Path) -> Path:
    return tmp_path / "data" / "test-mac.key"


@pytest.fixture()
def warn_calls() -> list[tuple]:
    return []


def _warn_into(calls: list[tuple]):
    def _warn(path: Path, reason: str, remedy: str) -> None:
        calls.append((path, reason, remedy))
    return _warn


class TestCreate:
    @pytest.fixture(autouse=True)
    def _owned_no_launch_metadata(self):
        """Retire only this clean test's metadata; never reset launch state."""
        import sys
        if sys.platform != "linux":
            yield
            return
        mac_key._normal_denial_process()  # Refuse inherited mutexes before use.
        from core.security import _journal_child_descriptors as descriptors
        from core.security import _private_key_store as store
        from core.startup import _journal_initial_origin as origin

        def require_clean_phase():
            mac_key._normal_denial_process()
            assert store._STORE is None and not store._FAILURE
            assert origin._CURRENT.get() is None
            assert mac_key._NORMAL_DENIAL_ACTIVE is None
            assert not mac_key._NORMAL_DENIAL_FAILURE
            assert not mac_key._NORMAL_DENIAL_SEALED
            assert not mac_key._NORMAL_DENIAL_IMPORT_PENDING
            assert not mac_key._NORMAL_DENIAL_PREPARING
            assert mac_key._NORMAL_DENIAL_CALLBACK is None
            assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
            assert mac_key._NORMAL_PARENT_DATA.get() is None
            assert not mac_key._RETAINED_KEYS
            assert descriptors.active_scope() is None
            assert not descriptors._UNCERTAIN

        # Keep other cooperating threads out through the entire owned interval.
        with mac_key._NORMAL_DENIAL_LOCK:
            require_clean_phase()
            assert mac_key._NORMAL_METADATA_SCOPE is None
            assert not mac_key._NORMAL_DENIAL_RECORDS
            assert not descriptors._ACTIVE
            scope = mac_key._original_process_metadata_scope()
            try:
                yield
            finally:
                # Refuse any launch, uncertainty or foreign ownership BEFORE
                # cleanup; an unsafe worker must exit, not become clean here.
                require_clean_phase()
                assert mac_key._NORMAL_METADATA_SCOPE is scope
                assert descriptors._ACTIVE == {scope}
                owned = tuple(mac_key._NORMAL_DENIAL_RECORDS.items())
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
                    assert mac_key._NORMAL_DENIAL_RECORDS[identity] is owner
                    del mac_key._NORMAL_DENIAL_RECORDS[identity]
                mac_key._NORMAL_METADATA_SCOPE = None
                # Generation and permanent atfork registration stay intact.

    def test_creates_key_with_private_modes(
            self, key_path: Path, warn_calls: list[tuple]) -> None:
        key = mac_key.load_or_create_key(
            key_path, key_len=_KEY_LEN, warn=_warn_into(warn_calls))
        assert isinstance(key, bytes)
        assert len(key) == _KEY_LEN
        assert key_path.read_bytes() == key
        assert os.stat(key_path).st_mode & 0o777 == 0o600
        assert os.stat(key_path.parent).st_mode & 0o777 == 0o700
        assert warn_calls == []

    def test_existing_key_reused_not_rotated(
            self, key_path: Path, warn_calls: list[tuple]) -> None:
        warn = _warn_into(warn_calls)
        first = mac_key.load_or_create_key(
            key_path, key_len=_KEY_LEN, warn=warn)
        second = mac_key.load_or_create_key(
            key_path, key_len=_KEY_LEN, warn=warn)
        assert first == second
        assert warn_calls == []

    def test_short_os_write_still_lands_full_key(
            self, key_path: Path, warn_calls: list[tuple],
            monkeypatch: pytest.MonkeyPatch) -> None:
        """os.write may write fewer bytes than asked; an unchecked
        short write would leave a torn key every later load refuses."""
        real_write = os.write

        def one_byte_write(fd: int, data) -> int:
            return real_write(fd, bytes(data)[:1])

        patch_module_attribute(monkeypatch, mac_key, "os", "write", one_byte_write)
        key = mac_key.load_or_create_key(
            key_path, key_len=_KEY_LEN, warn=_warn_into(warn_calls))
        monkeypatch.undo()
        assert isinstance(key, bytes)
        assert key_path.read_bytes() == key
        assert len(key) == _KEY_LEN
        assert warn_calls == []


class TestKeyDirectoryPosture:
    """Creation refuses an untrustworthy pre-existing leaf directory.

    ``mkdir(exist_ok=True)`` accepts any pre-existing directory, and a
    foreign-owned or group/other-writable parent lets another uid
    delete and re-plant the key path wholesale — so no key is ever
    minted into one.
    """

    @pytest.mark.parametrize(
        "mode", [0o720, 0o702], ids=["group-writable", "other-writable"])
    def test_writable_by_others_refuses_creation(
            self, key_path: Path, warn_calls: list[tuple],
            mode: int) -> None:
        key_path.parent.mkdir(mode=0o700, parents=True)
        key_path.parent.chmod(mode)
        got = mac_key.load_or_create_key(
            key_path, key_len=_KEY_LEN, warn=_warn_into(warn_calls))
        assert got is None
        assert not key_path.exists()
        assert "grants group/other write" in warn_calls[0][1]
        assert "chmod 700" in warn_calls[0][2]

    @pytest.mark.fresh_process  # The open folder bars every later key of the process.
    def test_group_other_read_on_directory_is_tolerated(
            self, key_path: Path, warn_calls: list[tuple]) -> None:
        """Only WRITE bits are forbidden: listing the directory leaks
        no key bytes, and refusing read bits would break shared
        data-home layouts the file policy already tolerates."""
        key_path.parent.mkdir(mode=0o700, parents=True)
        key_path.parent.chmod(0o755)
        key = mac_key.load_or_create_key(
            key_path, key_len=_KEY_LEN, warn=_warn_into(warn_calls))
        assert isinstance(key, bytes) and len(key) == _KEY_LEN
        assert warn_calls == []

    def test_foreign_owned_directory_refuses_creation(
            self, key_path: Path, warn_calls: list[tuple],
            monkeypatch: pytest.MonkeyPatch) -> None:
        key_path.parent.mkdir(mode=0o700, parents=True)
        real_lstat = os.lstat

        def foreign(target) -> os.stat_result:
            st = real_lstat(target)
            values = list(st)
            values[4] = st.st_uid + 1  # st_uid slot
            return os.stat_result(values)

        patch_module_attribute(monkeypatch, mac_key, "os", "lstat", foreign)
        got = mac_key.load_or_create_key(
            key_path, key_len=_KEY_LEN, warn=_warn_into(warn_calls))
        assert got is None
        assert not key_path.exists()
        assert "key directory owned by uid=" in warn_calls[0][1]

    def test_symlinked_parent_directory_refuses_creation(
            self, tmp_path: Path, warn_calls: list[tuple]) -> None:
        """A symlink leaf retargets the key path silently; lstat (not
        stat) must see it."""
        real = tmp_path / "real"
        real.mkdir(mode=0o700)
        link = tmp_path / "data"
        link.symlink_to(real)
        key_path = link / "test-mac.key"
        got = mac_key.load_or_create_key(
            key_path, key_len=_KEY_LEN, warn=_warn_into(warn_calls))
        assert got is None
        assert not (real / "test-mac.key").exists()
        assert "not a directory" in warn_calls[0][1]

    @pytest.mark.fresh_process  # As above.
    def test_existing_usable_key_reads_before_the_directory_gate(
            self, key_path: Path, warn_calls: list[tuple]) -> None:
        """The gate guards MINTING a key into a replaceable path. An
        existing intact key is governed by the read path's own
        fd-fstat discipline (foreign-owned or exposed FILES already
        refuse), so it keeps verifying even if the directory's mode
        later degrades — refusing here would brick every consumer on
        a surprise chmod with no tamper evidence on the key itself."""
        warn = _warn_into(warn_calls)
        key = mac_key.load_or_create_key(
            key_path, key_len=_KEY_LEN, warn=warn)
        key_path.parent.chmod(0o770)
        again = mac_key.load_or_create_key(
            key_path, key_len=_KEY_LEN, warn=warn)
        assert again == key
        assert warn_calls == []


def _backdate(path: Path, seconds: float = 60.0) -> None:
    """Age *path* past the freshness window (explicit utime — never a
    real sleep)."""
    old = time.time() - seconds
    os.utime(path, (old, old))


class TestStaleCorruptKey:
    @pytest.mark.usefixtures("_owned_selected_read_metadata")
    def test_stale_empty_key_refused_immediately_without_retry_stall(
            self, key_path: Path, warn_calls: list[tuple],
            monkeypatch: pytest.MonkeyPatch) -> None:
        """A STALE 0-byte key (torn write from a past crash, needing
        operator rm) must refuse with a wrong-length warning and MUST
        NOT spin the creation-race retry budget — that stall (plus a
        race-window message) would repeat on every mint/verify."""
        key_path.parent.mkdir(mode=0o700, parents=True)
        key_path.touch(mode=0o600)
        _backdate(key_path)
        sleeps: list[float] = []
        patch_module_attribute(monkeypatch, mac_key, "time", "sleep", sleeps.append)

        got = mac_key.load_or_create_key(
            key_path, key_len=_KEY_LEN, warn=_warn_into(warn_calls))

        assert got is None
        assert sleeps == []
        assert len(warn_calls) == 1
        assert "wrong length (0 bytes" in warn_calls[0][1]
        # Never replaced: the torn key is left for investigation.
        assert key_path.read_bytes() == b""

    @pytest.mark.usefixtures("_owned_selected_read_metadata")
    def test_stale_short_key_refused(
            self, key_path: Path, warn_calls: list[tuple]) -> None:
        key_path.parent.mkdir(mode=0o700, parents=True)
        key_path.write_bytes(b"short")
        key_path.chmod(0o600)
        _backdate(key_path)
        got = mac_key.load_or_create_key(
            key_path, key_len=_KEY_LEN, warn=_warn_into(warn_calls))
        assert got is None
        assert len(warn_calls) == 1
        assert "wrong length (5 bytes" in warn_calls[0][1]
        assert key_path.read_bytes() == b"short"

    @pytest.mark.usefixtures("_owned_selected_read_metadata")
    def test_far_future_mtime_reads_stale_and_refuses(
            self, key_path: Path, warn_calls: list[tuple],
            monkeypatch: pytest.MonkeyPatch) -> None:
        """A torn key whose mtime landed in the FAR future (corrupt
        timestamp / gross clock skew) cannot be a peer writing "just
        now" — pre-fix the negative age read as fresh forever, so
        every call re-entered the race poll instead of refusing with
        the operator-visible wrong-length warning."""
        key_path.parent.mkdir(mode=0o700, parents=True)
        key_path.write_bytes(b"short")
        key_path.chmod(0o600)
        future = time.time() + 3600
        os.utime(key_path, (future, future))
        sleeps: list[float] = []
        patch_module_attribute(monkeypatch, mac_key, "time", "sleep", sleeps.append)

        got = mac_key.load_or_create_key(
            key_path, key_len=_KEY_LEN, warn=_warn_into(warn_calls))

        assert got is None
        assert sleeps == []
        assert len(warn_calls) == 1
        assert "wrong length (5 bytes" in warn_calls[0][1]
        assert key_path.read_bytes() == b"short"

    def test_slightly_future_mtime_still_reads_fresh(
            self, key_path: Path, warn_calls: list[tuple]) -> None:
        """Skew INSIDE the window keeps the fresh classification — a
        racing peer on an NFS mount with sub-window clock skew must
        not be misdiagnosed as a stale torn key."""
        key_path.parent.mkdir(mode=0o700, parents=True)
        key_path.write_bytes(b"")
        key_path.chmod(0o600)
        near_future = time.time() + 1.0
        os.utime(key_path, (near_future, near_future))
        assert mac_key._recently_modified(key_path) is True

    @pytest.mark.usefixtures("_owned_selected_read_metadata")
    def test_recreate_hint_lands_in_remedy(
            self, key_path: Path, warn_calls: list[tuple]) -> None:
        key_path.parent.mkdir(mode=0o700, parents=True)
        key_path.write_bytes(b"short")
        key_path.chmod(0o600)
        _backdate(key_path)
        mac_key.load_or_create_key(
            key_path, key_len=_KEY_LEN, warn=_warn_into(warn_calls),
            recreate_hint="a fresh key is created on the next store")
        assert "next store" in warn_calls[0][2]


class TestFreshWrongLengthKey:
    """Fresh wrong-length content (possible concurrent cold-start
    winner mid-write) routes through the race-tolerant create path —
    the other direction of the freshness gate."""

    @pytest.mark.fresh_process  # Its own reader bars every later key.
    def test_fresh_empty_key_converges_on_winner(
            self, key_path: Path, warn_calls: list[tuple],
            monkeypatch: pytest.MonkeyPatch) -> None:
        """The initial read sees a concurrent winner's freshly-created
        0-byte file; the loser must land in the O_EXCL poll and read
        the winner's completed key — no suspect-key warning."""
        key_path.parent.mkdir(mode=0o700, parents=True)
        key_path.touch(mode=0o600)  # winner created, not yet written
        patch_module_attribute(monkeypatch, mac_key, "time", "sleep", lambda s: None)
        full_key = b"k" * _KEY_LEN
        reads = iter([b"", b"", full_key])
        got = mac_key.load_or_create_key(
            key_path, key_len=_KEY_LEN, warn=_warn_into(warn_calls),
            read_existing=lambda path: next(reads))
        assert got == full_key
        assert warn_calls == []

    @pytest.mark.fresh_process  # Its own reader bars every later key.
    def test_fresh_stable_short_key_warns_after_poll(
            self, key_path: Path, warn_calls: list[tuple],
            monkeypatch: pytest.MonkeyPatch) -> None:
        """A genuinely torn FRESH key exhausts the poll and refuses
        with the wrong-length diagnosis (never a race-window one)."""
        key_path.parent.mkdir(mode=0o700, parents=True)
        key_path.write_bytes(b"short")
        key_path.chmod(0o600)
        patch_module_attribute(monkeypatch, mac_key, "time", "sleep", lambda s: None)
        got = mac_key.load_or_create_key(
            key_path, key_len=_KEY_LEN, warn=_warn_into(warn_calls),
            read_existing=lambda path: b"short")
        assert got is None
        assert len(warn_calls) == 1
        assert "wrong length (5 bytes" in warn_calls[0][1]


class TestReadDiscipline:
    def test_symlinked_key_refused_and_not_replaced(
            self, key_path: Path, warn_calls: list[tuple],
            tmp_path: Path) -> None:
        key_path.parent.mkdir(mode=0o700, parents=True)
        target = tmp_path / "attacker-controlled"
        target.write_bytes(b"k" * _KEY_LEN)
        target.chmod(0o600)
        key_path.symlink_to(target)

        warn = _warn_into(warn_calls)
        assert mac_key.read_existing_key(
            key_path, key_len=_KEY_LEN, warn=warn) is mac_key.REFUSED
        assert mac_key.load_or_create_key(
            key_path, key_len=_KEY_LEN, warn=warn) is None
        assert key_path.is_symlink()
        assert any("symlink" in remedy for _, _, remedy in warn_calls)

    def test_group_other_readable_key_refused(
            self, key_path: Path, warn_calls: list[tuple]) -> None:
        key_path.parent.mkdir(mode=0o700, parents=True)
        key_path.write_bytes(os.urandom(_KEY_LEN))
        key_path.chmod(0o644)
        got = mac_key.read_existing_key(
            key_path, key_len=_KEY_LEN, warn=_warn_into(warn_calls))
        assert got is mac_key.REFUSED
        assert "chmod 600" in warn_calls[0][2]

    def test_foreign_owner_refused(
            self, key_path: Path, warn_calls: list[tuple],
            monkeypatch: pytest.MonkeyPatch) -> None:
        key_path.parent.mkdir(mode=0o700, parents=True)
        key_path.write_bytes(os.urandom(_KEY_LEN))
        key_path.chmod(0o600)
        real_fstat = os.fstat

        def foreign(fd: int) -> os.stat_result:
            st = real_fstat(fd)
            values = list(st)
            values[4] = st.st_uid + 1  # st_uid slot
            return os.stat_result(values)

        patch_module_attribute(monkeypatch, mac_key, "os", "fstat", foreign)
        got = mac_key.read_existing_key(
            key_path, key_len=_KEY_LEN, warn=_warn_into(warn_calls))
        assert got is mac_key.REFUSED
        assert "owned by uid=" in warn_calls[0][1]

    def test_non_regular_file_refused(
            self, key_path: Path, warn_calls: list[tuple]) -> None:
        key_path.parent.mkdir(mode=0o700, parents=True)
        key_path.mkdir(mode=0o700)  # a directory at the key path
        got = mac_key.read_existing_key(
            key_path, key_len=_KEY_LEN, warn=_warn_into(warn_calls))
        assert got is mac_key.REFUSED
        assert "not a regular file" in warn_calls[0][1]

    @pytest.mark.usefixtures("_owned_selected_read_metadata")
    def test_chunked_read_delivers_full_key(
            self, key_path: Path, warn_calls: list[tuple],
            monkeypatch: pytest.MonkeyPatch) -> None:
        """os.read may legally return fewer bytes than requested; the
        read loop must not land a healthy key in the wrong-length
        refusal."""
        key_path.parent.mkdir(mode=0o700, parents=True)
        data = os.urandom(_KEY_LEN)
        key_path.write_bytes(data)
        key_path.chmod(0o600)
        real_read = os.read
        patch_module_attribute(monkeypatch, mac_key, "os", "read", lambda fd, n: real_read(fd, min(n, 5)))
        got = mac_key.read_existing_key(
            key_path, key_len=_KEY_LEN, warn=_warn_into(warn_calls))
        assert got == data
        assert warn_calls == []

    def test_absent_key_reads_none(
            self, key_path: Path, warn_calls: list[tuple]) -> None:
        got = mac_key.read_existing_key(
            key_path, key_len=_KEY_LEN, warn=_warn_into(warn_calls))
        assert got is None
        assert warn_calls == []


class TestCreationRace:
    @pytest.fixture()
    def lose_creation_race(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Make the key-create os.open lose the O_EXCL race."""
        real_open = os.open

        def fake_open(path, flags, mode=0o777):
            if flags & os.O_EXCL:
                raise FileExistsError(path)
            return real_open(path, flags, mode)

        patch_module_attribute(monkeypatch, mac_key, "os", "open", fake_open)
        patch_module_attribute(monkeypatch, mac_key, "time", "sleep", lambda s: None)

    @pytest.mark.fresh_process  # Its own reader bars every later key.
    def test_race_loser_retries_through_empty_read(
            self, key_path: Path, warn_calls: list[tuple],
            lose_creation_race: None) -> None:
        """First re-read sees the winner's 0-byte file, second sees
        the full key — hit, no suspect-key warning on the benign
        race."""
        full_key = b"k" * _KEY_LEN
        reads = iter([None, b"", full_key])
        got = mac_key.load_or_create_key(
            key_path, key_len=_KEY_LEN, warn=_warn_into(warn_calls),
            read_existing=lambda path: next(reads))
        assert got == full_key
        assert warn_calls == []

    @pytest.mark.fresh_process  # Its own reader bars every later key.
    def test_persistent_wrong_length_warns_after_retries(
            self, key_path: Path, warn_calls: list[tuple],
            lose_creation_race: None) -> None:
        """Bounded budget, other direction: a key file that STAYS
        short is genuinely suspect — the loop runs out of retries,
        warns once, and refuses (None)."""
        reads = itertools.chain([None], itertools.repeat(b"short"))
        got = mac_key.load_or_create_key(
            key_path, key_len=_KEY_LEN, warn=_warn_into(warn_calls),
            read_existing=lambda path: next(reads))
        assert got is None
        assert len(warn_calls) == 1
        assert "wrong length" in warn_calls[0][1]

    @pytest.mark.fresh_process  # Its own reader bars every later key.
    def test_refused_read_mid_race_refuses(
            self, key_path: Path, warn_calls: list[tuple],
            lose_creation_race: None) -> None:
        reads = iter([None, mac_key.REFUSED])
        got = mac_key.load_or_create_key(
            key_path, key_len=_KEY_LEN, warn=_warn_into(warn_calls),
            read_existing=lambda path: next(reads))
        assert got is None


def _parallel_creator(path_str: str, barrier, queue) -> None:
    """Cross-process worker: create/load the shared key, report
    (key hex or None, suspect-key warn reasons)."""
    warns: list[str] = []
    try:
        barrier.wait()  # line all creators up on the O_EXCL race
    except BrokenBarrierError:
        return
    key = mac_key.load_or_create_key(
        Path(path_str), key_len=_KEY_LEN,
        warn=lambda path, reason, remedy: warns.append(reason))
    queue.put((None if key is None else key.hex(), warns))


def _retire_creator(process):
    import sys
    from core.llm.budget_errors import LLMBudgetExceededError

    primary = sys.exception()
    faults = []
    deadline = time.monotonic() + 5
    if process.pid is not None:
        try:
            if process.is_alive():
                process.kill()
        except BaseException as error:
            faults.append(error)
        # A boundary fault may precede the actual join. One drain shares
        # the original five-second budget and never re-enters the barrier.
        for _ in range(2):
            try:
                process.join(timeout=max(0, deadline - time.monotonic()))
                break
            except BaseException as error:
                faults.append(error)
    try:
        assert process.pid is None or not process.is_alive(), (
            "test-owned key creator survived cleanup")
        process.close()
    except BaseException as error:
        faults.append(error)
    if faults:
        choices = ([primary] if primary is not None else []) + faults
        selected = next((error for error in choices
                         if not isinstance(error, Exception)
                         or isinstance(error, LLMBudgetExceededError)),
                        choices[0])
        if selected is primary:
            raise selected from faults[0]
        raise selected from primary


class TestParallelCreators:
    def test_parallel_creators_converge_on_one_key_without_warnings(
            self, key_path: Path) -> None:
        """Concurrency regression: N processes cold-start the same key
        file. Every loser of the O_EXCL creation race must end up with
        the winner's full key — one consistent key everywhere, no
        suspect-key warnings for the benign race."""
        n = 8
        # Independent invocations race here. A forked child is refused key
        # operations on Linux, so it could never reach the creation race.
        methods = multiprocessing.get_all_start_methods()
        ctx = multiprocessing.get_context(
            "spawn" if "spawn" in methods else "fork")
        barrier = ctx.Barrier(n)
        with ExitStack() as cleanup:
            queue = ctx.Queue()
            # This parent only reads: it may have no feeder finalizer to
            # close the pipe endpoints when a retained traceback owns it.
            cleanup.callback(queue._writer.close)
            cleanup.callback(queue._reader.close)
            cleanup.callback(queue.join_thread)
            cleanup.callback(queue.close)
            procs = []
            for _ in range(n):
                p = ctx.Process(target=_parallel_creator,
                                args=(str(key_path), barrier, queue))
                cleanup.callback(_retire_creator, p)
                procs.append(p)
            # Abrupt child exit can leave barrier state locked; retire children directly.
            for p in procs:
                p.start()
            results = [queue.get(timeout=30) for _ in range(n)]
            for p in procs:
                p.join(timeout=30)
            assert all(p.exitcode == 0 for p in procs)

        keys = {key_hex for key_hex, _ in results}
        assert None not in keys, results
        assert len(keys) == 1, results
        all_warns = [w for _, warns in results for w in warns]
        assert all_warns == []
        on_disk = key_path.read_bytes()
        assert stat.S_IMODE(os.stat(key_path).st_mode) == 0o600
        assert on_disk.hex() in keys
