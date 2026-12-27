#!/usr/bin/env python3
"""Read-side guard on the row-MAC key.

Regression: creation set 0700/0600 with ``O_EXCL``, but READING an
existing key enforced nothing — a bare ``read_bytes()`` followed
symlinks and accepted any mode/owner. An exposed key means forged row
MACs, i.e. attacker-minted "verified" rows mechanically replayed into
sweeps. Reads now refuse symlinks (``O_NOFOLLOW`` + fstat), foreign
owners and group/other-readable modes; refusal never uses the key,
never replaces it, warns loudly once, and demotes to hint-only.
"""

from pkgutil import resolve_name as _mock_owner
from core.testing.module_bindings import mock_module_attribute


import logging
import os
import tempfile
import unittest
from contextlib import contextmanager as _keyguard_contextmanager
from pathlib import Path
from unittest.mock import patch

from core.sage import rowmac
from core.testing.module_state import isolated_module_state

import pytest
from core.testing.module_bindings import patch_module_attribute


@pytest.fixture(autouse=True)
def _isolate_os_patch_targets(monkeypatch):
    """Keep OS patch decorators and contexts on consumer-owned views."""
    import core.sage.rowmac as consumer_0

    patch_module_attribute(
        monkeypatch, consumer_0, "os", "getpid", consumer_0.os.getpid,
    )
    # The reader delegates its descriptor check; keep the fault local there.
    reader = consumer_0.mac_key
    patch_module_attribute(
        monkeypatch, reader, "os", "fstat",
        lambda *args, **kwargs: consumer_0.os.fstat(*args, **kwargs),
    )


_FIELDS = {"kind": "test_row", "value": "x"}



@_keyguard_contextmanager
def _owned_key_guard_metadata(case):
    """One exact unittest case; exit registered after its original cleanups."""
    import sys
    from core.security import mac_key
    if sys.platform != "linux":
        yield
        return
    mac_key._normal_denial_process()  # PID before any inherited NORMAL mutex.
    from core.security import _journal_child_descriptors as descriptors
    from core.security import _private_key_store as store
    from core.startup import _journal_initial_origin as origin

    eligible = (('TestHealthyKey', 'test_0600_key_mints_and_verifies'), ('TestHealthyKey', 'test_absent_key_is_created_and_usable'), ('TestShortReadDelivery', 'test_chunked_read_loads_full_key'), ('TestShortReadDelivery', 'test_truncated_key_reads_exact_length'))
    assert type(case).__module__ == __name__
    assert (type(case).__name__, case._testMethodName) in eligible
    expected_key_path = Path(case._tmp.name) / "raptor" / "rowmac.key"
    assert case.key_path == expected_key_path

    def require_clean_phase():
        mac_key._normal_denial_process()
        assert store._STORE is None and store._FAILURE is False
        assert origin._CURRENT.get() is None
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
        route = sys.modules.get("core.security._journal_native_route")
        if route is not None:
            assert route._ROUTE.get() is None
            assert route._PREPARATION.get() is None
        journal = sys.modules.get("core.coverage.journal_mac")
        if journal is not None:
            assert journal._EXISTING_VERIFICATION.get() is None
            assert journal._JOURNAL_MATERIAL.get() is None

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
            # Dirty/foreign resources are not permission to repair a worker.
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
            # FAILURE/SEALED/uncertainty/PID/generation/hooks are never reset.


class _KeyDirCase(unittest.TestCase):
    def setUp(self):
        self.enterContext(isolated_module_state(rowmac, {"_warned_paths": set()}))
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.key_path = Path(self._tmp.name) / "raptor" / "rowmac.key"
        patcher = patch(
            "core.sage.rowmac._key_path", return_value=self.key_path,
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        # Register LAST: unittest LIFO retires metadata before patch.stop,
        # TemporaryDirectory cleanup and the original module-state restoration.
        if (type(self).__name__, self._testMethodName) in (('TestHealthyKey', 'test_0600_key_mints_and_verifies'), ('TestHealthyKey', 'test_absent_key_is_created_and_usable'), ('TestShortReadDelivery', 'test_chunked_read_loads_full_key'), ('TestShortReadDelivery', 'test_truncated_key_reads_exact_length')):
            self.enterContext(_owned_key_guard_metadata(self))

    def _make_key(self, mode=0o600) -> bytes:
        self.key_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        data = os.urandom(32)
        self.key_path.write_bytes(data)
        self.key_path.chmod(mode)
        return data


class TestHealthyKey(_KeyDirCase):
    def test_0600_key_mints_and_verifies(self):
        self._make_key(0o600)
        token = rowmac.mint(_FIELDS)
        self.assertTrue(rowmac.verify(_FIELDS, token))

    def test_absent_key_is_created_and_usable(self):
        token = rowmac.mint(_FIELDS)
        self.assertTrue(rowmac.verify(_FIELDS, token))
        self.assertTrue(self.key_path.is_file())
        self.assertEqual(
            os.stat(self.key_path).st_mode & 0o777, 0o600,
        )


class TestPermissiveKey(_KeyDirCase):
    def test_group_other_readable_key_refused(self):
        original = self._make_key(0o644)
        with self.assertRaises(RuntimeError):
            rowmac.mint(_FIELDS)
        self.assertFalse(rowmac.verify(_FIELDS, "0" * 64))
        # The suspect key is never replaced (re-keying would mask
        # tampering) and never modified.
        self.assertEqual(self.key_path.read_bytes(), original)
        self.assertEqual(os.stat(self.key_path).st_mode & 0o777, 0o644)

    def test_refusal_warns_loudly_exactly_once(self):
        self._make_key(0o644)
        with self.assertLogs("raptor.core.sage.rowmac", level=logging.WARNING) as cm:
            with self.assertRaises(RuntimeError):
                rowmac.mint(_FIELDS)
            rowmac.verify(_FIELDS, "0" * 64)
            rowmac.verify(_FIELDS, "0" * 64)
        warnings = [
            r for r in cm.records if r.levelno >= logging.WARNING
        ]
        self.assertEqual(len(warnings), 1, cm.output)
        msg = warnings[0].getMessage()
        self.assertIn("chmod 600", msg)
        self.assertIn(str(self.key_path), msg)

    def test_group_readable_only_also_refused(self):
        self._make_key(0o640)
        self.assertFalse(rowmac.verify(_FIELDS, "0" * 64))

    def test_stamp_falls_back_to_unstamped_via_hooks_wrapper(self):
        """hooks._stamp_row treats a mint failure as store-unstamped
        (the safe direction) — the pipeline never breaks."""
        self._make_key(0o644)
        from core.sage.hooks import _stamp_row

        content = "Validation verdict: x ||verdict=confirmed||"
        self.assertEqual(
            _stamp_row("validation_verdict", content, dict(_FIELDS)),
            content,
        )


class TestSymlinkKey(_KeyDirCase):
    def test_symlinked_key_refused_and_not_replaced(self):
        self.key_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        target = Path(self._tmp.name) / "attacker-controlled"
        target.write_bytes(b"k" * 32)
        target.chmod(0o600)
        self.key_path.symlink_to(target)

        with self.assertRaises(RuntimeError):
            rowmac.mint(_FIELDS)
        self.assertFalse(rowmac.verify(_FIELDS, "0" * 64))
        # Still a symlink to the same place: refusal never rewrites.
        self.assertTrue(self.key_path.is_symlink())
        self.assertEqual(os.readlink(self.key_path), str(target))

    def test_symlink_refusal_names_symlink_investigation(self):
        self.key_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        target = Path(self._tmp.name) / "attacker-controlled"
        target.write_bytes(b"k" * 32)
        self.key_path.symlink_to(target)
        with self.assertLogs("raptor.core.sage.rowmac", level=logging.WARNING) as cm:
            rowmac.verify(_FIELDS, "0" * 64)
        self.assertTrue(any("symlink" in o for o in cm.output), cm.output)


class TestWrongOwner(_KeyDirCase):
    def test_foreign_owner_refused(self):
        original = self._make_key(0o600)
        real_fstat = os.fstat

        def _foreign(fd):
            st = real_fstat(fd)
            values = list(st)
            values[4] = st.st_uid + 1  # st_uid slot
            return os.stat_result(values)

        with mock_module_attribute(_mock_owner('core.sage.rowmac'), 'os', 'fstat', side_effect=_foreign):
            with self.assertRaises(RuntimeError):
                rowmac.mint(_FIELDS)
            self.assertFalse(rowmac.verify(_FIELDS, "0" * 64))
        self.assertEqual(self.key_path.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()


class TestShortReadDelivery(_KeyDirCase):
    def test_chunked_read_loads_full_key(self) -> None:
        """os.read may legally return fewer bytes than requested;
        chunked delivery must not land a healthy key in the
        wrong-length refusal (which demotes every row to hint-only)."""
        data = self._make_key(0o600)
        real_read = os.read
        with mock_module_attribute(
            _mock_owner('core.sage.rowmac'), 'os', 'read',
            side_effect=lambda fd, n: real_read(fd, min(n, 5)),
        ):
            self.assertEqual(
                rowmac._read_existing_key(self.key_path), data,
            )

    def test_truncated_key_reads_exact_length(self) -> None:
        # Two-direction guard: the loop reads to EOF, never pads — a
        # torn 10-byte key still fails the caller's length check.
        self.key_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.key_path.write_bytes(os.urandom(10))
        self.key_path.chmod(0o600)
        real_read = os.read
        with mock_module_attribute(
            _mock_owner('core.sage.rowmac'), 'os', 'read',
            side_effect=lambda fd, n: real_read(fd, min(n, 5)),
        ):
            got = rowmac._read_existing_key(self.key_path)
        self.assertIsInstance(got, bytes)
        self.assertEqual(len(got), 10)
        with self.assertRaises(RuntimeError):
            rowmac.mint(_FIELDS)
