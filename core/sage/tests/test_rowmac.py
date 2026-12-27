#!/usr/bin/env python3
"""Robustness tests for core/sage/rowmac.py (row MAC mint/verify/stamp/strip)."""

from core.testing.threads import retiring_threads

from pkgutil import resolve_name as _mock_owner
from core.testing.module_bindings import mock_module_attribute


import os
import secrets
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from core.sage import rowmac
from core.testing.module_state import isolated_module_state

import pytest
from core.testing.module_bindings import patch_module_attribute


@pytest.fixture(autouse=True)
def _isolate_clock_patch_targets(monkeypatch):
    """Keep clock patch decorators and contexts on this consumer's view."""
    import core.security.mac_key as clock_consumer

    patch_module_attribute(
        monkeypatch, clock_consumer, "time", "sleep", clock_consumer.time.sleep,
    )


class TestKeyPathResolution(unittest.TestCase):
    """The key resolves to the XDG data dir, never the repo tree.

    Pure path computation — nothing is created on disk.
    """

    def test_honours_xdg_data_home(self):
        with patch.dict(os.environ, {"XDG_DATA_HOME": "/custom/data"}):
            self.assertEqual(
                rowmac._key_path(),
                Path("/custom/data/raptor/rowmac.key"),
            )

    def test_defaults_to_local_share_outside_repo(self):
        with patch.dict(os.environ, {"HOME": "/home/testuser"}):
            os.environ.pop("XDG_DATA_HOME", None)
            resolved = rowmac._key_path()
        self.assertEqual(
            resolved,
            Path("/home/testuser/.local/share/raptor/rowmac.key"),
        )
        # Sandboxed children can hold repo-root read; the key must
        # never resolve into the checkout.
        repo_root = Path(rowmac.__file__).resolve().parents[2]
        self.assertNotIn(repo_root, resolved.parents)


class RowMacKeyTmpDirCase(unittest.TestCase):
    """Base: point the key path at a per-test temp directory."""

    def setUp(self):
        self.enterContext(isolated_module_state(rowmac, {"_warned_paths": set()}))
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.key_path = Path(self.tmp.name) / "sage-state" / "rowmac.key"
        patcher = patch(
            "core.sage.rowmac._key_path", return_value=self.key_path
        )
        patcher.start()
        self.addCleanup(patcher.stop)

        # Only the reviewed sequential, namespace-preserving key cases opt in.
        import sys
        if sys.platform != "linux":
            return
        eligible = {
            'TestEncodingInjectivity': ('test_delimiter_style_value_does_not_collide', 'test_empty_map_and_empty_field', 'test_field_content_swap_does_not_collide', 'test_key_value_boundary_shift_does_not_collide', 'test_value_containing_separator_does_not_collide'),
            'TestKeyLifecycle': ('test_existing_key_reused_not_rotated', 'test_key_replacement_fails_old_tokens', 'test_lazy_create_permissions'),
            'TestMintVerify': ('test_any_field_change_fails', 'test_empty_or_malformed_token_fails', 'test_insertion_order_irrelevant', 'test_missing_or_extra_field_fails', 'test_roundtrip', 'test_token_case_and_whitespace_tolerated'),
            'TestShortOrEmptyKeyRefused': ('test_empty_key_file_refused', 'test_empty_key_refused_immediately_without_retry_stall', 'test_mint_refuses_on_short_key', 'test_refusal_is_loud', 'test_short_key_file_refused', 'test_short_key_never_used_never_replaced', 'test_verify_demotes_on_short_key'),
            'TestStampStrip': ('test_multiline_content_supported', 'test_stamp_strip_roundtrip', 'test_strip_idempotent'),
        }
        concrete = type(self)
        if (globals().get(concrete.__name__) is not concrete
                or self._testMethodName not in eligible.get(concrete.__name__, ())):
            return
        from contextlib import contextmanager
        from core.security import mac_key
        from core.security import _journal_child_descriptors as descriptors
        from core.security import _private_key_store as store
        from core.startup import _journal_initial_origin as origin

        expected_key_path = self.key_path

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

        @contextmanager
        def owned_metadata_lifetime():
            # Refuse inherited mutexes before acquisition, including empty ones.
            mac_key._normal_denial_process()
            with mac_key._NORMAL_DENIAL_LOCK:
                require_clean_phase()
                assert mac_key._NORMAL_METADATA_SCOPE is None
                assert not mac_key._NORMAL_DENIAL_RECORDS
                assert not descriptors._ACTIVE
                scope = mac_key._original_process_metadata_scope()
                try:
                    yield
                finally:
                    # No cleanup of a launch, uncertain effect or foreign owner.
                    require_clean_phase()
                    assert mac_key._NORMAL_METADATA_SCOPE is scope
                    assert descriptors._ACTIVE == {scope}
                    owned = tuple(mac_key._NORMAL_DENIAL_RECORDS.items())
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
                        assert mac_key._NORMAL_DENIAL_RECORDS[identity] is owner
                        del mac_key._NORMAL_DENIAL_RECORDS[identity]
                    mac_key._NORMAL_METADATA_SCOPE = None
                    # Preserve generation, uncertainty flags and atfork hooks.

        # unittest cleanup is LIFO: retire before patcher.stop and tmp.cleanup.
        # A dirty/failed worker is not made reusable by this fixture.
        self.enterContext(owned_metadata_lifetime())


class TestMintVerify(RowMacKeyTmpDirCase):
    def test_roundtrip(self):
        fields = {"kind": "codeql_build", "cmd": "make all", "langs": "cpp"}
        token = rowmac.mint(fields)
        self.assertRegex(token, r"^[0-9a-f]{64}$")
        self.assertTrue(rowmac.verify(fields, token))

    def test_any_field_change_fails(self):
        fields = {"kind": "afl_flags", "strategy": "explore", "flags": "-p explore"}
        token = rowmac.mint(fields)
        for key in fields:
            altered = dict(fields)
            altered[key] = altered[key] + "x"
            self.assertFalse(rowmac.verify(altered, token))

    def test_missing_or_extra_field_fails(self):
        fields = {"a": "1", "b": "2"}
        token = rowmac.mint(fields)
        self.assertFalse(rowmac.verify({"a": "1"}, token))
        self.assertFalse(rowmac.verify({"a": "1", "b": "2", "c": "3"}, token))

    def test_empty_or_malformed_token_fails(self):
        fields = {"a": "1"}
        self.assertFalse(rowmac.verify(fields, None))
        self.assertFalse(rowmac.verify(fields, ""))
        self.assertFalse(rowmac.verify(fields, "not-hex"))
        self.assertFalse(rowmac.verify(fields, "0" * 64))

    def test_token_case_and_whitespace_tolerated(self):
        fields = {"a": "1"}
        token = rowmac.mint(fields)
        self.assertTrue(rowmac.verify(fields, token.upper()))
        self.assertTrue(rowmac.verify(fields, f"  {token}  "))

    def test_insertion_order_irrelevant(self):
        token_ab = rowmac.mint({"a": "1", "b": "2"})
        token_ba = rowmac.mint({"b": "2", "a": "1"})
        self.assertEqual(token_ab, token_ba)


class TestEncodingInjectivity(RowMacKeyTmpDirCase):
    """Distinct field maps must never share a token."""

    def test_value_containing_separator_does_not_collide(self):
        # A value that spells out another key=value pair must not
        # collide with the map that actually has that pair.
        joined = rowmac.mint({"cmd": "make, langs=cpp", "langs": ""})
        split = rowmac.mint({"cmd": "make", "langs": "cpp"})
        self.assertNotEqual(joined, split)

    def test_delimiter_style_value_does_not_collide(self):
        smuggled = rowmac.mint({"verdict": "clean||src=abc"})
        real = rowmac.mint({"verdict": "clean", "src": "abc"})
        self.assertNotEqual(smuggled, real)

    def test_key_value_boundary_shift_does_not_collide(self):
        self.assertNotEqual(
            rowmac.mint({"ab": "c"}),
            rowmac.mint({"a": "bc"}),
        )

    def test_field_content_swap_does_not_collide(self):
        # Same multiset of strings distributed differently across
        # fields (a reordering of the values, not just of insertion).
        self.assertNotEqual(
            rowmac.mint({"a": "x", "b": "y"}),
            rowmac.mint({"a": "y", "b": "x"}),
        )

    def test_empty_map_and_empty_field(self):
        self.assertNotEqual(
            rowmac.mint({}),
            rowmac.mint({"": ""}),
        )


class TestStampStrip(RowMacKeyTmpDirCase):
    def test_stamp_strip_roundtrip(self):
        fields = {"kind": "finding_verdict", "verdict": "false_positive"}
        content = "Finding verdict: fp=abcd ||verdict=false_positive||"
        stamped = rowmac.stamp(content, fields)
        clean, token = rowmac.strip(stamped)
        self.assertEqual(clean, content)
        self.assertTrue(rowmac.verify(fields, token))

    def test_strip_idempotent(self):
        stamped = rowmac.stamp("row text", {"a": "1"})
        clean1, token1 = rowmac.strip(stamped)
        clean2, token2 = rowmac.strip(clean1)
        self.assertEqual(clean1, clean2)
        self.assertIsNotNone(token1)
        self.assertIsNone(token2)

    def test_tokenless_row_passes_through(self):
        self.assertEqual(rowmac.strip("plain row"), ("plain row", None))
        self.assertEqual(rowmac.strip(""), ("", None))

    def test_mid_content_token_not_consumed(self):
        text = f"quoted [mac:{'a' * 64}] then more prose"
        clean, token = rowmac.strip(text)
        self.assertEqual(clean, text)
        self.assertIsNone(token)

    def test_multiline_content_supported(self):
        fields = {"kind": "study_concept", "concept": "c1", "src": "abc"}
        content = "Concept [c1] in scope: desc\n  Source hash: abc"
        clean, token = rowmac.strip(rowmac.stamp(content, fields))
        self.assertEqual(clean, content)
        self.assertTrue(rowmac.verify(fields, token))


class TestKeyLifecycle(RowMacKeyTmpDirCase):
    def test_lazy_create_permissions(self):
        rowmac.mint({"a": "1"})
        self.assertTrue(self.key_path.is_file())
        self.assertEqual(len(self.key_path.read_bytes()), 32)
        key_mode = stat.S_IMODE(self.key_path.stat().st_mode)
        dir_mode = stat.S_IMODE(self.key_path.parent.stat().st_mode)
        self.assertEqual(key_mode, 0o600)
        self.assertEqual(dir_mode, 0o700)

    @pytest.mark.fresh_process  # Leaves key records only it could retire.
    def test_concurrent_first_create_converges_on_one_key(self):
        n = 8
        barrier = threading.Barrier(n)
        results = []
        lock = threading.Lock()

        def worker():
            try:
                barrier.wait()
            except threading.BrokenBarrierError:
                return
            key = rowmac._load_or_create_key()
            with lock:
                results.append(key)

        threads = [threading.Thread(target=worker) for _ in range(n)]
        with retiring_threads(threads, release=barrier.abort, timeout=5):
            for t in threads:
                t.start()
            for t in threads:
                t.join()

        self.assertEqual(len(results), n)
        self.assertEqual(len(set(results)), 1)
        self.assertEqual(len(results[0]), 32)
        self.assertEqual(self.key_path.read_bytes(), results[0])

    @pytest.mark.fresh_process  # Leaves key records only it could retire.
    def test_key_deletion_demotes_without_error(self):
        fields = {"kind": "sca_outcome", "name": "pkg", "verdict": "malicious_confirmed"}
        token = rowmac.mint(fields)
        self.key_path.unlink()
        # verify recreates a fresh key and simply fails — the demote path.
        self.assertFalse(rowmac.verify(fields, token))
        # New mints work against the fresh key.
        token2 = rowmac.mint(fields)
        self.assertTrue(rowmac.verify(fields, token2))
        self.assertNotEqual(token, token2)

    def test_key_replacement_fails_old_tokens(self):
        fields = {"kind": "audit_hypothesis", "status": "clean"}
        token = rowmac.mint(fields)
        self.key_path.write_bytes(secrets.token_bytes(32))
        self.assertFalse(rowmac.verify(fields, token))

    def test_existing_key_reused_not_rotated(self):
        token1 = rowmac.mint({"a": "1"})
        key_bytes = self.key_path.read_bytes()
        token2 = rowmac.mint({"a": "1"})
        self.assertEqual(token1, token2)
        self.assertEqual(self.key_path.read_bytes(), key_bytes)

    def test_verify_never_raises_when_key_dir_unusable(self):
        # A plain file where the .sage directory should be makes key
        # creation impossible; verify must fail closed, not raise.
        blocked = Path(self.tmp.name) / "blocked"
        blocked.write_text("not a directory")
        with patch(
            "core.sage.rowmac._key_path",
            return_value=blocked / "rowmac.key",
        ):
            self.assertFalse(rowmac.verify({"a": "1"}, "0" * 64))


if __name__ == "__main__":
    unittest.main()


class TestShortOrEmptyKeyRefused(RowMacKeyTmpDirCase):
    """A zero/short key file (ENOSPC or a kill between the O_EXCL
    create and the write) must be refused like _REFUSED — silently
    HMAC'ing with an empty/truncated key makes every token forgeable,
    re-enabling the poisoned-row mechanical effect."""

    def setUp(self):
        super().setUp()
        self.key_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    def _torn_key(self, data: bytes) -> None:
        """A torn key from a PAST crash: written, then aged past the
        freshness window (explicit utime — a fresh wrong-length file
        legitimately reads as a concurrent creator mid-write and
        takes the race-tolerant poll instead)."""
        self.key_path.write_bytes(data)
        self.key_path.chmod(0o600)
        old = os.stat(self.key_path).st_mtime - 60
        os.utime(self.key_path, (old, old))

    def test_empty_key_file_refused(self):
        self._torn_key(b"")
        self.assertIsNone(rowmac._load_or_create_key())

    def test_short_key_file_refused(self):
        self._torn_key(b"short")
        self.assertIsNone(rowmac._load_or_create_key())

    def test_mint_refuses_on_short_key(self):
        self._torn_key(b"\x00" * 8)
        with self.assertRaises(RuntimeError):
            rowmac.mint({"a": "1"})

    def test_verify_demotes_on_short_key(self):
        self._torn_key(b"\x00" * 8)
        self.assertFalse(rowmac.verify({"a": "1"}, "deadbeef" * 8))

    def test_short_key_never_used_never_replaced(self):
        self._torn_key(b"short")
        with self.assertRaises(RuntimeError):
            rowmac.mint({"a": "1"})
        # The suspect key is left in place for investigation.
        self.assertEqual(self.key_path.read_bytes(), b"short")

    def test_refusal_is_loud(self):
        self._torn_key(b"")
        with self.assertLogs("raptor.core.sage.rowmac",
                             level="WARNING") as cm:
            rowmac._load_or_create_key()
        joined = " ".join(cm.output)
        self.assertIn("refusing key", joined)

    def test_empty_key_refused_immediately_without_retry_stall(self):
        """A stale 0-byte key must refuse through the wrong-length
        path, not the creation-race path: pre-fix every mint/verify
        spun the full race-retry budget (~200 ms) and warned about a
        creation-race window, when the content is a torn write whose
        only remedy is removing the file."""
        self._torn_key(b"")
        sleeps = []
        with mock_module_attribute(
            _mock_owner('core.security.mac_key'), 'time', 'sleep', side_effect=sleeps.append,
        ):
            with self.assertLogs("raptor.core.sage.rowmac",
                                 level="WARNING") as cm:
                self.assertIsNone(rowmac._load_or_create_key())
        self.assertEqual(sleeps, [])
        joined = " ".join(cm.output)
        self.assertIn("wrong length (0 bytes", joined)
        # Never replaced: the torn key is left for investigation.
        self.assertEqual(self.key_path.read_bytes(), b"")
