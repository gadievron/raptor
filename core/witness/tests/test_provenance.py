"""Tests for core/witness/provenance.py — unforgeable markers on
witness/feasibility evidence records (W1 witness/verdict provenance).
"""

from __future__ import annotations

import itertools
import os

import pytest

from core.security import mac_key
from core.witness import provenance as prov

from core.testing.module_bindings import patch_module_attribute


import core.security.mac_key as _os_fault_consumer


@pytest.fixture
def _owned_prefix_witness_metadata(_isolated_key, _isolated_witness_mac_key, monkeypatch, tmp_path, request):
    import os
    import sys

    if sys.platform != "linux":
        yield
        return
    from core.security import mac_key
    mac_key._normal_denial_process()  # Before inherited mutexes/context state.
    owner_identity = mac_key._parent_owner_state()
    from core.security import _journal_child_descriptors as descriptors
    from core.security import _private_key_store as store
    from core.security import _journal_native_route as route
    from core.startup import _journal_initial_origin as origin
    from core.coverage import journal_mac
    from core.llm.budget_errors import LLMBudgetExceededError
    from core.security._retirement_exception import exception_state

    eligible = (('TestMintVerify', 'test_round_trip'), ('TestMintVerify', 'test_field_tamper_fails'), ('TestMintVerify', 'test_kind_domain_separation'), ('TestMintVerify', 'test_key_file_is_private'), ('TestStampAndVerifyRecords', 'test_witness_execution_round_trip'), ('TestStampAndVerifyRecords', 'test_witness_execution_run_binding'), ('TestStampAndVerifyRecords', 'test_witness_execution_verdict_flip_fails'), ('TestStampAndVerifyRecords', 'test_witness_execution_finding_swap_fails'), ('TestStampAndVerifyRecords', 'test_feasibility_round_trip'), ('TestStampAndVerifyRecords', 'test_feasibility_content_tamper_fails'), ('TestStampAndVerifyRecords', 'test_feasibility_help_tamper_fails'), ('TestRulingConfirmationStamp', 'test_round_trip'), ('TestRulingConfirmationStamp', 'test_run_binding'), ('TestRulingConfirmationStamp', 'test_status_tamper_fails'), ('TestRulingConfirmationStamp', 'test_reason_tamper_fails'), ('TestRulingConfirmationStamp', 'test_finding_swap_fails'), ('TestRulingConfirmationStamp', 'test_cwe_tamper_fails'), ('TestHarvestEntryStamp', 'test_round_trip'), ('TestHarvestEntryStamp', 'test_run_binding'), ('TestHarvestEntryStamp', 'test_harvest_id_swap_fails'), ('TestHarvestEntryStamp', 'test_record_sha_tamper_fails'), ('TestHarvestEntryStamp', 'test_mutable_audit_fields_stay_unbound'), ('TestSanitiseFindingsEvidence', 'test_stamped_record_survives'), ('TestSanitiseFindingsEvidence', 'test_marker_grafted_onto_other_verdict_stripped'), ('TestSanitiseFindingsEvidence', 'test_stamped_feasibility_survives'), ('TestPlainConfirmedClamp', 'test_receipted_confirmed_ruling_supports_validated_beside_it'), ('TestPlainConfirmedClamp', 'test_receipted_confirmed_survives_all_channels'), ('TestPlainConfirmedClamp', 'test_receipt_from_other_run_does_not_support'), ('TestPlainConfirmedClamp', 'test_receipt_on_non_confirm_ruling_does_not_support'), ('TestPlainConfirmedClamp', 'test_verified_confirming_witness_supports'), ('TestPlainConfirmedClamp', 'test_non_confirming_witness_does_not_support'), ('TestRulingConfirmationStamp', 'test_vuln_type_tamper_fails'), ('TestUnconditionalBooleanClamp', 'test_verified_exploitable_verdict_keeps_boolean'), ('TestUnconditionalBooleanClamp', 'test_verified_likely_verdict_keeps_boolean'), ('TestUnconditionalBooleanClamp', 'test_boolean_beside_verified_non_exploitable_verdict_demoted'), ('TestTruePositiveBooleanClamp', 'test_receipted_confirmed_ruling_supports'), ('TestTruePositiveBooleanClamp', 'test_verified_confirming_witness_supports'), ('TestTruePositiveBooleanClamp', 'test_verified_exploitable_feasibility_supports'), ('TestTruePositiveBooleanClamp', 'test_receipt_from_other_run_does_not_support'), ('TestTierStatusClamp', 'test_tier_claim_beside_mismatched_verified_verdict_clamped'), ('TestTierStatusClamp', 'test_matching_tier_claim_survives_each_family'), ('TestTierStatusClamp', 'test_supported_case_variant_canonicalised'), ('TestTierStatusClamp', 'test_receipted_exploitable_ruling_survives'), ('TestTierStatusClamp', 'test_ruling_receipt_from_other_run_does_not_support'), ('TestTierStatusClamp', 'test_matching_verified_tier_supports_ruling_channel'), ('TestVersionedRunBinding', 'test_new_records_carry_run_nonce_grade'), ('TestVersionedRunBinding', 'test_same_basename_directory_does_not_verify'), ('TestVersionedRunBinding', 'test_marker_strip_does_not_demote_to_basename'), ('TestVersionedRunBinding', 'test_legacy_record_verifies_at_basename_grade'), ('TestVersionedRunBinding', 'test_moved_run_keeps_verifying'), ('TestVersionedRunBinding', 'test_missing_run_dir_falls_back_to_v1_binding'), ('TestVersionedRunBinding', 'test_feasibility_versioned_binding'), ('TestVersionedRunBinding', 'test_malformed_binding_file_never_replaced'), ('TestWitnessManifestMAC', 'test_stamp_verify_round_trip'), ('TestWitnessManifestMAC', 'test_any_content_tamper_fails'), (None, 'test_scoped_smt_cache_stamp_binds_profile'), ('TestKeyCreationRace', 'test_race_loser_retries_through_empty_read'), ('TestKeyCreationRace', 'test_persistent_wrong_length_warns_after_retries'))
    assert (request.node.cls.__name__ if request.node.cls is not None else None, request.node.originalname) in eligible
    if request.node.cls is None:
        assert request.node.originalname == "test_scoped_smt_cache_stamp_binds_profile"
        assert request.node.callspec.id in ("path-profile", "record-profile", "scope")
    environment = tuple(os.environ.get(name) for name in ("HOME", "XDG_DATA_HOME", "RAPTOR_CONFIG"))
    data_home = tmp_path / "xdg"
    expected_key_path = data_home / "raptor" / "witness-mac.key"
    assert data_home.is_absolute() and environment[1] == str(data_home)
    assert prov._key_path() == expected_key_path

    def require_clean_phase():
        mac_key._normal_denial_process()
        assert mac_key._parent_owner_identity_matches(owner_identity)
        assert tuple(os.environ.get(name) for name in ("HOME", "XDG_DATA_HOME", "RAPTOR_CONFIG")) == environment
        assert prov._key_path() == expected_key_path
        assert store._STORE is None and store._FAILURE is False
        assert origin._CURRENT.get() is None
        assert route._PREPARATION.get() is None and route._ROUTE.get() is None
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
        assert journal_mac._JOURNAL_MATERIAL.get() is None
        assert journal_mac._EXISTING_VERIFICATION.get() is None

    mac_key._normal_denial_process()
    assert mac_key._parent_owner_identity_matches(owner_identity)
    with mac_key._NORMAL_DENIAL_LOCK:
        require_clean_phase()
        assert mac_key._NORMAL_METADATA_SCOPE is None
        registry = mac_key._NORMAL_DENIAL_RECORDS
        assert type(registry) is dict and not registry and not descriptors._ACTIVE
    # Allocate no key or metadata eagerly; preserve original producer lock order.
    def retire_owned():
        mac_key._normal_denial_process()
        assert mac_key._parent_owner_identity_matches(owner_identity)
        with mac_key._NORMAL_DENIAL_LOCK:
            require_clean_phase()
            assert mac_key._NORMAL_DENIAL_RECORDS is registry
            scope = mac_key._NORMAL_METADATA_SCOPE
            if scope is None:
                assert not registry and not descriptors._ACTIVE
            else:
                assert type(scope) is descriptors._ProcessMetadataScope
                assert scope.pid == owner_identity[0] and scope.thread == owner_identity[1]
                assert scope.task is owner_identity[2]
                scope.require_cleanup_owner()
                scope.require_active()
                assert descriptors._ACTIVE == {scope}
                owned = tuple(registry.items())
                assert len(owned) <= 1
                if owned:
                    expected = mac_key._retained_fd_identity(
                        os.stat(expected_key_path, follow_symlinks=False))
                    assert owned[0][0] == expected
                tokens = []
                for identity, owner in owned:
                    assert type(owner) is mac_key._NormalKeyDenialRecord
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
                    try:
                        faults.extend(mac_key._retire_key_fd_records(owner.records))
                    except BaseException as error:
                        faults.append(error)
                try:
                    faults.extend(scope.retire())
                except BaseException as error:
                    faults.append(error)
                if faults:
                    selected = next((error for error in faults
                                     if not isinstance(error, Exception)
                                     or isinstance(error, LLMBudgetExceededError)), faults[0])
                    error, trace = exception_state(selected)
                    raise BaseException.with_traceback(error, trace)
                assert scope.closed and scope not in descriptors._ACTIVE
                assert all(token.state == "closed" for token in tokens)
                for identity, owner in owned:
                    assert registry[identity] is owner
                    del registry[identity]
                mac_key._NORMAL_METADATA_SCOPE = None

    primary = cleanup = None
    try:
        yield
    except BaseException as error:
        primary = error
    try:
        retire_owned()
    except BaseException as error:
        cleanup = error
    def protected(error):
        return error is not None and (not isinstance(error, Exception)
                                     or isinstance(error, LLMBudgetExceededError))
    selected = (primary if protected(primary) else cleanup if protected(cleanup)
                else primary if primary is not None else cleanup)
    if selected is not None:
        error, trace = exception_state(selected)
        raise BaseException.with_traceback(error, trace)

@pytest.fixture
def _owned_permission_witness_metadata(_isolated_key, _isolated_witness_mac_key, monkeypatch, tmp_path, request):
    import os
    import sys
    import stat

    if sys.platform != "linux":
        yield
        return
    from core.security import mac_key
    mac_key._normal_denial_process()  # Before inherited mutexes/context state.
    owner_identity = mac_key._parent_owner_state()
    from core.security import _journal_child_descriptors as descriptors
    from core.security import _private_key_store as store
    from core.security import _journal_native_route as route
    from core.startup import _journal_initial_origin as origin
    from core.coverage import journal_mac
    from core.llm.budget_errors import LLMBudgetExceededError
    from core.security._retirement_exception import exception_state

    assert (request.node.cls.__name__, request.node.originalname) == (
        "TestMintVerify", "test_group_readable_key_refused")
    captured_euid = os.geteuid()
    environment = tuple(os.environ.get(name) for name in ("HOME", "XDG_DATA_HOME", "RAPTOR_CONFIG"))
    data_home = tmp_path / "xdg"
    expected_key_path = data_home / "raptor" / "witness-mac.key"
    assert data_home.is_absolute() and environment[1] == str(data_home)
    assert prov._key_path() == expected_key_path

    def require_clean_phase():
        mac_key._normal_denial_process()
        assert mac_key._parent_owner_identity_matches(owner_identity)
        assert tuple(os.environ.get(name) for name in ("HOME", "XDG_DATA_HOME", "RAPTOR_CONFIG")) == environment
        assert prov._key_path() == expected_key_path
        assert os.geteuid() == captured_euid
        assert store._STORE is None and store._FAILURE is False
        assert origin._CURRENT.get() is None
        assert route._PREPARATION.get() is None and route._ROUTE.get() is None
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
        assert journal_mac._JOURNAL_MATERIAL.get() is None
        assert journal_mac._EXISTING_VERIFICATION.get() is None

    mac_key._normal_denial_process()
    assert mac_key._parent_owner_identity_matches(owner_identity)
    with mac_key._NORMAL_DENIAL_LOCK:
        require_clean_phase()
        assert mac_key._NORMAL_METADATA_SCOPE is None
        registry = mac_key._NORMAL_DENIAL_RECORDS
        assert type(registry) is dict and not registry and not descriptors._ACTIVE
    # Allocate no key or metadata eagerly; preserve original producer lock order.
    def retire_owned():
        mac_key._normal_denial_process()
        assert mac_key._parent_owner_identity_matches(owner_identity)
        with mac_key._NORMAL_DENIAL_LOCK:
            require_clean_phase()
            assert mac_key._NORMAL_DENIAL_RECORDS is registry
            scope = mac_key._NORMAL_METADATA_SCOPE
            assert type(scope) is descriptors._ProcessMetadataScope
            assert scope.pid == owner_identity[0] and scope.thread == owner_identity[1]
            assert scope.task is owner_identity[2]
            scope.require_cleanup_owner()
            scope.require_active()
            assert descriptors._ACTIVE == {scope}
            assert len(registry) == 1
            ((identity, owner),) = tuple(registry.items())
            assert type(owner) is mac_key._NormalKeyDenialRecord
            assert owner.identity == identity
            records = owner.records
            scope_records = scope.records
            assert type(records) is list and records
            assert type(scope_records) is list
            tokens = []
            for record in records:
                assert record["attempted"] is False and record["unknown"] is False
                assert record["provisional_error"] is None
                assert record["identity"] is not None
                assert mac_key._retained_fd_identity(os.fstat(record["fd"])) == record["identity"]
                token = record["child_token"]
                assert type(token) is descriptors._Descriptor
                assert token.scope is scope and token.fd == record["fd"]
                assert token.state == "open" and token.adopted is True
                assert token.close_attempted is False
                tokens.append(token)
            assert len({id(token) for token in tokens}) == len(tokens)
            assert len(tokens) == len(scope_records)
            assert {id(token) for token in tokens} == {id(token) for token in scope_records}
            # Expected-endstate mechanical retirement ONLY: no key use and no
            # caught/ignored require_current failure for this intentional0644.
            key_info = os.fstat(owner.key_fd)
            name_info = os.stat(expected_key_path, follow_symlinks=False)
            for info in (key_info, name_info):
                assert mac_key._retained_fd_identity(info) == identity
                assert stat.S_ISREG(info.st_mode)
                assert stat.S_IMODE(info.st_mode) == 0o644
                assert info.st_uid == captured_euid and info.st_nlink == 1
                assert info.st_size == 32
            root_info = os.stat("/", follow_symlinks=False)
            assert mac_key._retained_fd_identity(root_info) == records[0]["identity"]
            assert owner.links
            for parent, name, fd, linked_identity in owner.links:
                assert mac_key._retained_fd_identity(os.fstat(fd)) == linked_identity
                assert mac_key._retained_fd_identity(
                    os.stat(name, dir_fd=parent, follow_symlinks=False)) == linked_identity
            parent, name, fd, linked_identity = owner.links[-1]
            assert parent == owner.parent_fd and name == expected_key_path.name
            assert fd == owner.key_fd and linked_identity == identity
            parent_info = os.fstat(owner.parent_fd)
            assert stat.S_ISDIR(parent_info.st_mode)
            assert parent_info.st_uid == captured_euid
            assert stat.S_IMODE(parent_info.st_mode) & 0o077 == 0
            assert owner.records is records and scope.records is scope_records
            assert mac_key._NORMAL_METADATA_SCOPE is scope
            assert mac_key._NORMAL_DENIAL_RECORDS is registry
            owned = ((identity, owner),)
            faults = []
            for _, owner in owned:
                try:
                    faults.extend(mac_key._retire_key_fd_records(owner.records))
                except BaseException as error:
                    faults.append(error)
            try:
                faults.extend(scope.retire())
            except BaseException as error:
                faults.append(error)
            if faults:
                selected = next((error for error in faults
                                 if not isinstance(error, Exception)
                                 or isinstance(error, LLMBudgetExceededError)), faults[0])
                error, trace = exception_state(selected)
                raise BaseException.with_traceback(error, trace)
            assert scope.closed and scope not in descriptors._ACTIVE
            assert all(token.state == "closed" for token in tokens)
            assert descriptors._UNCERTAIN is False
            assert mac_key._NORMAL_METADATA_SCOPE is scope
            assert owner.records is records and scope.records is scope_records
            assert registry[identity] is owner
            del registry[identity]
            mac_key._NORMAL_METADATA_SCOPE = None
    primary = cleanup = None
    try:
        yield
    except BaseException as error:
        primary = error
    try:
        retire_owned()
    except BaseException as error:
        cleanup = error
    def protected(error):
        return error is not None and (not isinstance(error, Exception)
                                     or isinstance(error, LLMBudgetExceededError))
    selected = (primary if protected(primary) else cleanup if protected(cleanup)
                else primary if primary is not None else cleanup)
    if selected is not None:
        error, trace = exception_state(selected)
        raise BaseException.with_traceback(error, trace)

@pytest.fixture
def _owned_foreign_witness_metadata(_isolated_key, _isolated_witness_mac_key, monkeypatch, tmp_path, request):
    import os
    import sys

    if sys.platform != "linux":
        yield
        return
    from core.security import mac_key
    mac_key._normal_denial_process()  # Before inherited mutexes/context state.
    owner_identity = mac_key._parent_owner_state()
    from core.security import _journal_child_descriptors as descriptors
    from core.security import _private_key_store as store
    from core.security import _journal_native_route as route
    from core.startup import _journal_initial_origin as origin
    from core.coverage import journal_mac
    from core.llm.budget_errors import LLMBudgetExceededError
    from core.security._retirement_exception import exception_state

    assert (request.node.cls.__name__, request.node.originalname) == (
        "TestWitnessManifestMAC", "test_foreign_key_token_fails")
    captured_euid = os.geteuid()
    environment = tuple(os.environ.get(name) for name in ("HOME", "XDG_DATA_HOME", "RAPTOR_CONFIG"))
    data_home = tmp_path / "xdg"
    expected_key_path = data_home / "raptor" / "witness-mac.key"
    assert data_home.is_absolute() and environment[1] == str(data_home)
    assert prov._key_path() == expected_key_path

    def require_clean_phase(*, final=False):
        mac_key._normal_denial_process()
        assert mac_key._parent_owner_identity_matches(owner_identity)
        expected_environment = (environment[0], str(tmp_path / "this-xdg"), environment[2]) if final else environment
        assert tuple(os.environ.get(name) for name in ("HOME", "XDG_DATA_HOME", "RAPTOR_CONFIG")) == expected_environment
        expected_path = tmp_path / "this-xdg" / "raptor" / "witness-mac.key" if final else expected_key_path
        assert prov._key_path() == expected_path
        assert os.geteuid() == captured_euid
        assert store._STORE is None and store._FAILURE is False
        assert origin._CURRENT.get() is None
        assert route._PREPARATION.get() is None and route._ROUTE.get() is None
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
        assert journal_mac._JOURNAL_MATERIAL.get() is None
        assert journal_mac._EXISTING_VERIFICATION.get() is None

    mac_key._normal_denial_process()
    assert mac_key._parent_owner_identity_matches(owner_identity)
    with mac_key._NORMAL_DENIAL_LOCK:
        require_clean_phase()
        assert mac_key._NORMAL_METADATA_SCOPE is None
        registry = mac_key._NORMAL_DENIAL_RECORDS
        assert type(registry) is dict and not registry and not descriptors._ACTIVE
    # Allocate no key or metadata eagerly; preserve original producer lock order.
    def retire_owned():
        mac_key._normal_denial_process()
        assert mac_key._parent_owner_identity_matches(owner_identity)
        with mac_key._NORMAL_DENIAL_LOCK:
            require_clean_phase(final=True)
            assert mac_key._NORMAL_DENIAL_RECORDS is registry
            scope = mac_key._NORMAL_METADATA_SCOPE
            assert type(scope) is descriptors._ProcessMetadataScope
            assert scope.pid == owner_identity[0] and scope.thread == owner_identity[1]
            assert scope.task is owner_identity[2]
            scope.require_cleanup_owner()
            scope.require_active()
            assert descriptors._ACTIVE == {scope}
            paths = (tmp_path / "other-xdg" / "raptor" / "witness-mac.key",
                     tmp_path / "this-xdg" / "raptor" / "witness-mac.key")
            import stat
            expected = {}
            for path in paths:
                info = os.stat(path, follow_symlinks=False)
                assert stat.S_ISREG(info.st_mode) and info.st_uid == captured_euid
                assert info.st_nlink == 1 and info.st_size == 32
                assert stat.S_IMODE(info.st_mode) & 0o077 == 0
                identity = mac_key._retained_fd_identity(info)
                assert identity not in expected
                expected[identity] = path
            assert set(registry) == set(expected)
            owned = tuple(registry.items())
            tokens = []
            for identity, owner in owned:
                assert type(owner) is mac_key._NormalKeyDenialRecord
                assert owner.identity == identity
                owner.require_current()
                parent, name, fd, linked_identity = owner.links[-1]
                assert parent == owner.parent_fd and fd == owner.key_fd
                assert name == expected[identity].name and linked_identity == identity
                assert mac_key._retained_fd_identity(os.stat(expected[identity], follow_symlinks=False)) == identity
                for record in owner.records:
                    assert record["attempted"] is False and record["unknown"] is False
                    assert record["provisional_error"] is None
                    token = record["child_token"]
                    assert token.scope is scope and token.fd == record["fd"]
                    assert token.state == "open" and token.adopted is True
                    assert token.close_attempted is False
                    tokens.append(token)
            assert len(tokens) == len(scope.records)
            assert len({id(token) for token in tokens}) == len(tokens)
            assert {id(token) for token in tokens} == {id(token) for token in scope.records}
            faults = []
            for _, owner in owned:
                try:
                    faults.extend(mac_key._retire_key_fd_records(owner.records))
                except BaseException as error:
                    faults.append(error)
            try:
                faults.extend(scope.retire())
            except BaseException as error:
                faults.append(error)
            if faults:
                selected = next((error for error in faults
                                 if not isinstance(error, Exception)
                                 or isinstance(error, LLMBudgetExceededError)), faults[0])
                error, trace = exception_state(selected)
                raise BaseException.with_traceback(error, trace)
            assert scope.closed and scope not in descriptors._ACTIVE
            assert all(token.state == "closed" for token in tokens)
            for identity, owner in owned:
                assert registry[identity] is owner
                del registry[identity]
            mac_key._NORMAL_METADATA_SCOPE = None
    primary = cleanup = None
    try:
        yield
    except BaseException as error:
        primary = error
    try:
        retire_owned()
    except BaseException as error:
        cleanup = error
    def protected(error):
        return error is not None and (not isinstance(error, Exception)
                                     or isinstance(error, LLMBudgetExceededError))
    selected = (primary if protected(primary) else cleanup if protected(cleanup)
                else primary if primary is not None else cleanup)
    if selected is not None:
        error, trace = exception_state(selected)
        raise BaseException.with_traceback(error, trace)

@pytest.fixture
def _owned_raw_key_metadata(_isolated_key, _isolated_witness_mac_key, monkeypatch, tmp_path, request):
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
    expected_key_path = tmp_path / "witness-mac.key"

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


@pytest.fixture(autouse=True)
def _isolated_key(tmp_path, monkeypatch):
    """Every test gets its own key under a private XDG_DATA_HOME."""
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    yield


def _finding(**kw):
    base = {"id": "F-001", "file": "src/a.c", "function": "parse"}
    base.update(kw)
    return base


class TestMintVerify:
    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_round_trip(self, tmp_path):
        fields = {"kind": "witness-execution", "run": "r1", "verdict": "confirmed"}
        token = prov.mint(fields)
        assert token
        assert prov.verify(fields, token)

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_field_tamper_fails(self, tmp_path):
        fields = {"kind": "witness-execution", "run": "r1", "verdict": "refuted"}
        token = prov.mint(fields)
        assert not prov.verify({**fields, "verdict": "confirmed"}, token)

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_kind_domain_separation(self, tmp_path):
        base = {"run": "r1", "verdict": "confirmed"}
        t1 = prov.mint({**base, "kind": "witness-execution"})
        assert not prov.verify({**base, "kind": "feasibility-analysis"}, t1)

    def test_mint_requires_kind(self):
        with pytest.raises(ValueError):
            prov.mint({"run": "r1"})

    def test_missing_token_fails(self):
        assert not prov.verify({"kind": "x"}, None)
        assert not prov.verify({"kind": "x"}, "")

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_key_file_is_private(self, tmp_path):
        prov.mint({"kind": "witness-execution"})
        key = tmp_path / "xdg" / "raptor" / "witness-mac.key"
        assert key.is_file()
        assert (key.stat().st_mode & 0o077) == 0

    @pytest.mark.usefixtures("_owned_permission_witness_metadata")
    def test_group_readable_key_refused(self, tmp_path):
        prov.mint({"kind": "witness-execution"})
        key = tmp_path / "xdg" / "raptor" / "witness-mac.key"
        os.chmod(key, 0o644)
        prov._warned_paths.clear()
        assert prov.mint({"kind": "witness-execution"}) is None
        assert not prov.key_usable()


class TestStampAndVerifyRecords:
    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_witness_execution_round_trip(self, tmp_path):
        f = _finding()
        record = {"verdict": "confirmed", "match_detail": "ok"}
        f["witness_execution"] = record
        prov.stamp_witness_execution(f, record, tmp_path)
        assert record[prov.PROVENANCE_KEY]
        assert prov.verify_witness_execution(f, tmp_path)

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_witness_execution_run_binding(self, tmp_path):
        f = _finding()
        record = {"verdict": "confirmed"}
        f["witness_execution"] = record
        prov.stamp_witness_execution(f, record, tmp_path / "run-a")
        assert prov.verify_witness_execution(f, tmp_path / "run-a")
        # Replay into another run directory fails.
        assert not prov.verify_witness_execution(f, tmp_path / "run-b")

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_witness_execution_verdict_flip_fails(self, tmp_path):
        f = _finding()
        record = {"verdict": "refuted"}
        f["witness_execution"] = record
        prov.stamp_witness_execution(f, record, tmp_path)
        record["verdict"] = "confirmed"
        assert not prov.verify_witness_execution(f, tmp_path)

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_witness_execution_finding_swap_fails(self, tmp_path):
        f = _finding()
        record = {"verdict": "confirmed"}
        f["witness_execution"] = record
        prov.stamp_witness_execution(f, record, tmp_path)
        # Grafting the stamped record onto a different finding fails.
        other = _finding(function="lookalike")
        other["witness_execution"] = dict(record)
        assert not prov.verify_witness_execution(other, tmp_path)

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_feasibility_round_trip(self, tmp_path):
        f = _finding()
        feas = {"status": "analyzed", "verdict": "exploitable",
                "binary_path": "/bin/app"}
        f["feasibility"] = feas
        prov.stamp_feasibility(f, feas, tmp_path)
        assert prov.verify_feasibility(f, tmp_path)
        feas["verdict"] = "likely_exploitable"
        assert not prov.verify_feasibility(f, tmp_path)

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_feasibility_content_tamper_fails(self, tmp_path):
        # chain_breaks / what_would_help drive the finalize verdict
        # derivation downstream, so the stamp binds them through
        # source_digest: editing the prose under a valid token must
        # fail verification.
        f = _finding()
        feas = {"status": "pending",
                "chain_breaks": ["full RELRO blocks GOT overwrite"],
                "what_would_help": []}
        f["feasibility"] = feas
        prov.stamp_feasibility(f, feas, tmp_path)
        assert prov.verify_feasibility(f, tmp_path)
        feas["chain_breaks"].append("ASLR enabled")
        assert not prov.verify_feasibility(f, tmp_path)

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_feasibility_help_tamper_fails(self, tmp_path):
        f = _finding()
        feas = {"status": "pending", "chain_breaks": [],
                "what_would_help": ["longer buffer"]}
        f["feasibility"] = feas
        prov.stamp_feasibility(f, feas, tmp_path)
        assert prov.verify_feasibility(f, tmp_path)
        feas["what_would_help"][0] = "arbitrary write primitive"
        assert not prov.verify_feasibility(f, tmp_path)

    def test_unstamped_records_never_verify(self, tmp_path):
        f = _finding(witness_execution={"verdict": "confirmed"},
                     feasibility={"status": "analyzed", "verdict": "exploitable"})
        assert not prov.verify_witness_execution(f, tmp_path)
        assert not prov.verify_feasibility(f, tmp_path)


class TestRulingConfirmationStamp:
    """The ruling-confirmation receipt binds the TRUSTED ACT that
    accepted a plain-"confirmed" ruling (Stage D merge / sanity pass /
    witness upgrade) — status, reason, finding coordinates and run."""

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_round_trip(self, tmp_path):
        f = _finding()
        ruling = {"status": "confirmed", "reason": "sanity check passed"}
        f["ruling"] = ruling
        prov.stamp_ruling_confirmation(f, ruling, tmp_path)
        assert ruling[prov.PROVENANCE_KEY]
        assert prov.verify_ruling_confirmation(f, tmp_path)

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_run_binding(self, tmp_path):
        f = _finding()
        ruling = {"status": "confirmed", "reason": "r"}
        f["ruling"] = ruling
        prov.stamp_ruling_confirmation(f, ruling, tmp_path / "run-a")
        assert prov.verify_ruling_confirmation(f, tmp_path / "run-a")
        # Replay into another run directory fails.
        assert not prov.verify_ruling_confirmation(f, tmp_path / "run-b")

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_status_tamper_fails(self, tmp_path):
        f = _finding()
        ruling = {"status": "confirmed", "reason": "r"}
        f["ruling"] = ruling
        prov.stamp_ruling_confirmation(f, ruling, tmp_path)
        ruling["status"] = "exploitable"
        assert not prov.verify_ruling_confirmation(f, tmp_path)

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_reason_tamper_fails(self, tmp_path):
        f = _finding()
        ruling = {"status": "confirmed", "reason": "dead branch proven"}
        f["ruling"] = ruling
        prov.stamp_ruling_confirmation(f, ruling, tmp_path)
        ruling["reason"] = "attacker-chosen justification"
        assert not prov.verify_ruling_confirmation(f, tmp_path)

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_finding_swap_fails(self, tmp_path):
        f = _finding()
        ruling = {"status": "confirmed", "reason": "r"}
        f["ruling"] = ruling
        prov.stamp_ruling_confirmation(f, ruling, tmp_path)
        # Grafting the stamped ruling onto a different finding fails.
        other = _finding(function="lookalike")
        other["ruling"] = dict(ruling)
        assert not prov.verify_ruling_confirmation(other, tmp_path)

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_vuln_type_tamper_fails(self, tmp_path):
        # vuln_type classifies WHAT was confirmed and reaches report
        # prose and SARIF rows — a post-stamp re-label must demote,
        # not ride the surviving Confirmed.
        f = _finding(vuln_type="off-by-one read")
        ruling = {"status": "confirmed", "reason": "r"}
        f["ruling"] = ruling
        prov.stamp_ruling_confirmation(f, ruling, tmp_path)
        assert prov.verify_ruling_confirmation(f, tmp_path)
        f["vuln_type"] = "remote code execution"
        assert not prov.verify_ruling_confirmation(f, tmp_path)

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_cwe_tamper_fails(self, tmp_path):
        # cwe classifies the confirmation the same way vuln_type does
        # and rides the same surviving Confirmed into reports, SARIF
        # and harvest records — a post-stamp swap must demote.
        f = _finding(cwe="CWE-125")
        ruling = {"status": "confirmed", "reason": "r"}
        f["ruling"] = ruling
        prov.stamp_ruling_confirmation(f, ruling, tmp_path)
        assert prov.verify_ruling_confirmation(f, tmp_path)
        f["cwe"] = "CWE-787"
        assert not prov.verify_ruling_confirmation(f, tmp_path)

    def test_unstamped_or_non_dict_never_verifies(self, tmp_path):
        assert not prov.verify_ruling_confirmation(
            _finding(ruling={"status": "confirmed"}), tmp_path)
        assert not prov.verify_ruling_confirmation(
            _finding(ruling="confirmed"), tmp_path)
        assert not prov.verify_ruling_confirmation(_finding(), tmp_path)


class TestHarvestEntryStamp:
    def _entry(self, **kw):
        base = {"action": "harvested", "record_sha256": "a" * 64}
        base.update(kw)
        return base

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_round_trip(self, tmp_path):
        entry = self._entry()
        prov.stamp_harvest_entry(entry, "hid-1", tmp_path)
        assert prov.verify_harvest_entry(entry, "hid-1", tmp_path)

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_run_binding(self, tmp_path):
        entry = self._entry()
        prov.stamp_harvest_entry(entry, "hid-1", tmp_path / "run-a")
        assert not prov.verify_harvest_entry(entry, "hid-1",
                                             tmp_path / "run-b")

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_harvest_id_swap_fails(self, tmp_path):
        entry = self._entry()
        prov.stamp_harvest_entry(entry, "hid-1", tmp_path)
        assert not prov.verify_harvest_entry(entry, "hid-2", tmp_path)

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_record_sha_tamper_fails(self, tmp_path):
        entry = self._entry()
        prov.stamp_harvest_entry(entry, "hid-1", tmp_path)
        entry["record_sha256"] = "b" * 64
        assert not prov.verify_harvest_entry(entry, "hid-1", tmp_path)

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_mutable_audit_fields_stay_unbound(self, tmp_path):
        # last_seen_at / label pointers are audit metadata without
        # verdict authority — updating them must not demote the entry.
        entry = self._entry()
        prov.stamp_harvest_entry(entry, "hid-1", tmp_path)
        entry["last_seen_at"] = "2026-11-22T00:00:00+00:00"
        entry["label"] = "labels/x.json"
        assert prov.verify_harvest_entry(entry, "hid-1", tmp_path)

    def test_unstamped_or_non_dict_never_verifies(self, tmp_path):
        assert not prov.verify_harvest_entry(self._entry(), "hid-1",
                                             tmp_path)
        assert not prov.verify_harvest_entry(None, "hid-1", tmp_path)


class TestSanitiseFindingsEvidence:
    def test_forged_witness_record_stripped_and_ruling_rolled_back(self, tmp_path):
        f = _finding(
            witness_execution={"verdict": "confirmed"},
            ruling={"status": "confirmed", "witness": "dark_verify:confirmed"},
            status="confirmed",
        )
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert stats["witness_stripped"] == 1
        assert "witness_execution" not in f
        assert f["ruling"].get("witness") is None
        assert f["ruling"]["status"] == "confirmed_unverified"
        assert f["status"] == "confirmed_unverified"

    def test_forged_refutation_rolled_back_to_pending(self, tmp_path):
        f = _finding(
            witness_execution={"verdict": "refuted"},
            ruling={"status": "ruled_out", "disqualifier": "witness_refuted",
                    "witness": "dark_verify:refuted"},
            status="ruled_out",
        )
        prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert "witness_execution" not in f
        assert "ruling" not in f
        assert f["status"] == "pending"

    def test_ruling_marker_without_record_stripped(self, tmp_path):
        f = _finding(
            ruling={"status": "confirmed", "witness": "dark_verify:confirmed"},
        )
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert stats["witness_stripped"] == 1
        assert f["ruling"]["status"] == "confirmed_unverified"

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_stamped_record_survives(self, tmp_path):
        f = _finding(status="confirmed")
        record = {"verdict": "confirmed"}
        f["witness_execution"] = record
        f["ruling"] = {"status": "confirmed",
                       "witness": "dark_verify:confirmed"}
        prov.stamp_witness_execution(f, record, tmp_path)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert stats["witness_stripped"] == 0
        assert f["witness_execution"]["verdict"] == "confirmed"
        assert f["ruling"]["status"] == "confirmed"

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_marker_grafted_onto_other_verdict_stripped(self, tmp_path):
        # Verified refuted record + a hand-added confirmed marker.
        f = _finding(status="confirmed")
        record = {"verdict": "refuted"}
        f["witness_execution"] = record
        prov.stamp_witness_execution(f, record, tmp_path)
        f["ruling"] = {"status": "confirmed",
                       "witness": "dark_verify:confirmed"}
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert stats["witness_stripped"] == 1
        assert "witness_execution" not in f

    def test_forged_analyzed_feasibility_demoted(self, tmp_path):
        f = _finding(
            feasibility={"status": "analyzed", "verdict": "exploitable",
                         "chain_breaks": ["waf"]},
            final_status="exploitable",
            is_exploitable=True,
        )
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert stats["feasibility_demoted"] == 1
        assert f["feasibility"]["status"] == "pending"
        assert "verdict" not in f["feasibility"]
        # LLM-tier source content survives for re-derivation.
        assert f["feasibility"]["chain_breaks"] == ["waf"]
        assert f["final_status"] == "confirmed_unverified"
        assert f["is_exploitable"] is False

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_stamped_feasibility_survives(self, tmp_path):
        f = _finding(final_status="exploitable")
        feas = {"status": "analyzed", "verdict": "exploitable",
                "binary_path": "/bin/app"}
        f["feasibility"] = feas
        prov.stamp_feasibility(f, feas, tmp_path)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert stats["feasibility_demoted"] == 0
        assert stats["final_status_demoted"] == 0
        assert f["final_status"] == "exploitable"
        assert f["feasibility"]["verdict"] == "exploitable"

    def test_bare_exploitable_final_status_clamped(self, tmp_path):
        # No feasibility at all — a pre-set verdict-tier final_status
        # is quarantined.
        f = _finding(final_status="likely_exploitable", is_exploitable=True)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert stats["final_status_demoted"] == 1
        assert f["final_status"] == "confirmed_unverified"
        assert f["is_exploitable"] is False

    def test_junk_exploitable_shape_normalised_on_demotion(self, tmp_path):
        # A junk verdict shape is not a claim to demote to False,
        # but this is a sanitisation chokepoint: the junk value is
        # normalised to the explicit abstention (None) so external
        # truthy readers of the sanitised output can't consume it.
        f = _finding(final_status="likely_exploitable", is_exploitable="yes")
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert stats["final_status_demoted"] == 1
        assert f["is_exploitable"] is None

    def test_abstained_exploitable_untouched_on_demotion(self, tmp_path):
        # Explicit None stays None — no fabricated False.
        f = _finding(final_status="likely_exploitable", is_exploitable=None)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert stats["final_status_demoted"] == 1
        assert f["is_exploitable"] is None

    def test_absent_exploitable_stays_absent_on_demotion(self, tmp_path):
        # No is_exploitable key at all: the demotion clamps
        # final_status but never materialises the key — absence and
        # the explicit None are both abstentions, and the chokepoint
        # only rewrites a value that is already present.
        f = _finding(final_status="likely_exploitable")
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert stats["final_status_demoted"] == 1
        assert "is_exploitable" not in f

    def test_non_dict_shapes_tolerated(self, tmp_path):
        assert prov.sanitise_findings_evidence(None, tmp_path) == {
            "witness_stripped": 0, "feasibility_demoted": 0,
            "final_status_demoted": 0, "confirmation_demoted": 0,
            "exploitable_demoted": 0, "true_positive_demoted": 0,
        }
        prov.sanitise_findings_evidence({"findings": "nope"}, tmp_path)
        prov.sanitise_findings_evidence({"findings": [42, None]}, tmp_path)


class TestPlainConfirmedClamp:
    """Plain "confirmed" is the designed LLM-tier verdict (no mechanical
    anchor), so the claim itself is forgeable in findings.json. The clamp
    demotes every unreceipted "confirmed" claim channel (status,
    final_status, ruling.status) to confirmed_unverified unless the
    trusted act that accepted it left a ruling-confirmation receipt, or a
    verified confirming witness execution supports it."""

    def test_unreceipted_status_channel_demoted(self, tmp_path):
        f = _finding(status="confirmed")
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["status"] == "confirmed_unverified"
        assert stats["confirmation_demoted"] == 1

    def test_unreceipted_final_status_channel_demoted(self, tmp_path):
        f = _finding(final_status="confirmed")
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["final_status"] == "confirmed_unverified"
        assert stats["confirmation_demoted"] == 1

    def test_unreceipted_ruling_channel_demoted(self, tmp_path):
        f = _finding(ruling={"status": "confirmed", "reason": "planted"})
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["ruling"]["status"] == "confirmed_unverified"
        assert stats["confirmation_demoted"] == 1

    def test_all_channels_demote_as_one_finding(self, tmp_path):
        f = _finding(status="confirmed", final_status="confirmed",
                     ruling={"status": "confirmed"})
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["status"] == "confirmed_unverified"
        assert f["final_status"] == "confirmed_unverified"
        assert f["ruling"]["status"] == "confirmed_unverified"
        # One demoted finding, not three.
        assert stats["confirmation_demoted"] == 1

    def test_unreceipted_validated_spelling_demoted(self, tmp_path):
        # "validated" is the /agentic plain-confirmation synonym: it
        # renders as Confirmed and harvests as a hard confirmation, so
        # every claiming channel clamps exactly like "confirmed" (the
        # Title-Case variant normalises before the membership test).
        f = _finding(status="Validated", final_status="validated",
                     ruling={"status": "validated", "reason": "planted"})
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["status"] == "confirmed_unverified"
        assert f["final_status"] == "confirmed_unverified"
        assert f["ruling"]["status"] == "confirmed_unverified"
        assert stats["confirmation_demoted"] == 1

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_receipted_confirmed_ruling_supports_validated_beside_it(
            self, tmp_path):
        # The trusted act stamped a confirm-direction ruling; the
        # synonym spelling riding beside it in the status channel is
        # the same confirmation, not a separate claim.
        f = _finding(status="validated")
        ruling = {"status": "confirmed", "reason": "Stage D affirmed"}
        f["ruling"] = ruling
        prov.stamp_ruling_confirmation(f, ruling, tmp_path)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert stats["confirmation_demoted"] == 0
        assert f["status"] == "validated"
        assert f["ruling"]["status"] == "confirmed"

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_receipted_confirmed_survives_all_channels(self, tmp_path):
        f = _finding(status="confirmed", final_status="confirmed")
        ruling = {"status": "confirmed", "reason": "Stage D affirmed"}
        f["ruling"] = ruling
        prov.stamp_ruling_confirmation(f, ruling, tmp_path)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert stats["confirmation_demoted"] == 0
        assert f["status"] == "confirmed"
        assert f["final_status"] == "confirmed"
        assert f["ruling"]["status"] == "confirmed"

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_receipt_from_other_run_does_not_support(self, tmp_path):
        f = _finding(status="confirmed")
        ruling = {"status": "confirmed", "reason": "r"}
        f["ruling"] = ruling
        prov.stamp_ruling_confirmation(f, ruling, tmp_path / "other-run")
        stats = prov.sanitise_findings_evidence(
            {"findings": [f]}, tmp_path / "this-run")
        assert stats["confirmation_demoted"] == 1
        assert f["status"] == "confirmed_unverified"
        assert f["ruling"]["status"] == "confirmed_unverified"

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_receipt_on_non_confirm_ruling_does_not_support(self, tmp_path):
        # A verified receipt proves its OWN stamped status was accepted
        # at a trusted act. If that status is not confirm-direction, the
        # receipt must not vouch for a "confirmed" planted in the
        # top-level channels beside it.
        f = _finding(status="confirmed")
        ruling = {"status": "needs_witness", "reason": "r"}
        f["ruling"] = ruling
        prov.stamp_ruling_confirmation(f, ruling, tmp_path)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert stats["confirmation_demoted"] == 1
        assert f["status"] == "confirmed_unverified"
        # The stamped non-confirm ruling itself is untouched.
        assert f["ruling"]["status"] == "needs_witness"

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_verified_confirming_witness_supports(self, tmp_path):
        f = _finding(status="confirmed")
        record = {"verdict": "confirmed"}
        f["witness_execution"] = record
        prov.stamp_witness_execution(f, record, tmp_path)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert stats["confirmation_demoted"] == 0
        assert f["status"] == "confirmed"

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_non_confirming_witness_does_not_support(self, tmp_path):
        # A verified witness record with a non-confirmed verdict is not
        # support for a plain-"confirmed" claim.
        f = _finding(status="confirmed")
        record = {"verdict": "inconclusive"}
        f["witness_execution"] = record
        prov.stamp_witness_execution(f, record, tmp_path)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert stats["confirmation_demoted"] == 1
        assert f["status"] == "confirmed_unverified"

    def test_non_confirmed_statuses_untouched(self, tmp_path):
        f = _finding(status="pending", final_status="ruled_out",
                     ruling={"status": "ruled_out",
                             "disqualifier": "sanitiser_dead_code"})
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert stats["confirmation_demoted"] == 0
        assert f["status"] == "pending"
        assert f["final_status"] == "ruled_out"
        assert f["ruling"]["status"] == "ruled_out"


class TestUnconditionalBooleanClamp:
    """``is_exploitable`` has display priority over every status string
    (``get_display_status`` returns "Exploitable" for a truthy boolean
    before it ever reads final_status), so the boolean is a verdict
    channel of its own: it must demote without a verified
    exploitable-family feasibility verdict REGARDLESS of what
    final_status says."""

    def test_forged_boolean_beside_non_tier_final_status_demoted(self, tmp_path):
        # final_status "confirmed" is not feasibility-tier, so the
        # final_status clamp has nothing to do — the boolean still
        # cannot stand without a verified exploitable verdict.
        f = _finding(status="confirmed", final_status="confirmed",
                     is_exploitable=True)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["is_exploitable"] is False
        assert stats["exploitable_demoted"] == 1
        # The plain-"confirmed" clamp demotes the unreceipted claim on
        # its own channel — independent of the boolean clamp above.
        assert f["final_status"] == "confirmed_unverified"
        assert f["status"] == "confirmed_unverified"
        assert stats["confirmation_demoted"] == 1

    def test_junk_boolean_beside_non_tier_final_status_normalised(self, tmp_path):
        # "yes" coerces truthy at display time — junk shapes are
        # normalised to the explicit abstention, never left in place.
        f = _finding(status="confirmed", final_status="confirmed",
                     is_exploitable="yes")
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["is_exploitable"] is None
        assert stats["exploitable_demoted"] == 1

    def test_boolean_without_any_status_demoted(self, tmp_path):
        f = _finding(is_exploitable=True)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["is_exploitable"] is False
        assert stats["exploitable_demoted"] == 1

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_verified_exploitable_verdict_keeps_boolean(self, tmp_path):
        f = _finding(final_status="exploitable", is_exploitable=True)
        feas = {"status": "analyzed", "verdict": "exploitable",
                "binary_path": "/bin/app"}
        f["feasibility"] = feas
        prov.stamp_feasibility(f, feas, tmp_path)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["is_exploitable"] is True
        assert stats["exploitable_demoted"] == 0
        assert f["final_status"] == "exploitable"

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_verified_likely_verdict_keeps_boolean(self, tmp_path):
        # "likely" is the raw analyzer spelling of likely_exploitable;
        # both legitimately derive is_exploitable=True in Stage F.
        f = _finding(final_status="likely_exploitable", is_exploitable=True)
        feas = {"status": "analyzed", "verdict": "likely",
                "binary_path": "/bin/app"}
        f["feasibility"] = feas
        prov.stamp_feasibility(f, feas, tmp_path)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["is_exploitable"] is True
        assert stats["exploitable_demoted"] == 0

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_boolean_beside_verified_non_exploitable_verdict_demoted(self, tmp_path):
        # A genuine stamped record whose verdict is NOT in the
        # exploitable family cannot support the boolean either — here
        # the forgery is the boolean grafted beside real evidence.
        f = _finding(final_status="confirmed_blocked", is_exploitable=True)
        feas = {"status": "analyzed", "verdict": "unlikely",
                "binary_path": "/bin/app"}
        f["feasibility"] = feas
        prov.stamp_feasibility(f, feas, tmp_path)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["is_exploitable"] is False
        assert stats["exploitable_demoted"] == 1
        # The verified record itself survives untouched.
        assert f["feasibility"]["verdict"] == "unlikely"
        assert stats["feasibility_demoted"] == 0

    def test_explicit_false_never_touched(self, tmp_path):
        # False is an abstention-compatible negative, not a claim that
        # needs mechanical support — rewriting it would fabricate
        # nothing and demoting it is meaningless.
        f = _finding(status="confirmed", is_exploitable=False)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["is_exploitable"] is False
        assert stats["exploitable_demoted"] == 0

    def test_absent_boolean_never_materialised(self, tmp_path):
        f = _finding(status="confirmed")
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert "is_exploitable" not in f
        assert stats["exploitable_demoted"] == 0


class TestTruePositiveBooleanClamp:
    """``is_true_positive is True`` maps to "confirmed" ahead of every
    status string in get_finding_status, so the bare boolean is its own
    receipt-less confirmation channel. The clamp demotes an unsupported
    True to the explicit abstention (None) — never to False, which
    would mint "false_positive", the suppression direction."""

    def test_forged_boolean_beside_neutral_status_demoted(self, tmp_path):
        f = _finding(status="pending", is_true_positive=True)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["is_true_positive"] is None
        assert f["status"] == "pending"
        assert stats["true_positive_demoted"] == 1

    def test_junk_shape_normalised_to_abstention(self, tmp_path):
        f = _finding(is_true_positive="yes")
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["is_true_positive"] is None
        assert stats["true_positive_demoted"] == 1

    def test_explicit_false_never_touched(self, tmp_path):
        # False is the LLM's rule-out flag — a different authority
        # question, and overwriting it would fabricate the abstention.
        f = _finding(is_true_positive=False)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["is_true_positive"] is False
        assert stats["true_positive_demoted"] == 0

    def test_absent_boolean_never_materialised(self, tmp_path):
        f = _finding(status="pending")
        prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert "is_true_positive" not in f

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_receipted_confirmed_ruling_supports(self, tmp_path):
        f = _finding(is_true_positive=True)
        ruling = {"status": "confirmed", "reason": "Stage D affirmed"}
        f["ruling"] = ruling
        prov.stamp_ruling_confirmation(f, ruling, tmp_path)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["is_true_positive"] is True
        assert stats["true_positive_demoted"] == 0

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_verified_confirming_witness_supports(self, tmp_path):
        f = _finding(is_true_positive=True)
        record = {"verdict": "confirmed"}
        f["witness_execution"] = record
        prov.stamp_witness_execution(f, record, tmp_path)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["is_true_positive"] is True
        assert stats["true_positive_demoted"] == 0

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_verified_exploitable_feasibility_supports(self, tmp_path):
        # A verified exploitable-family verdict is strictly stronger
        # than the triage boolean; demoting beside it would quarantine
        # legitimate Stage-F output.
        f = _finding(is_true_positive=True)
        feas = {"status": "analyzed", "verdict": "exploitable",
                "binary_path": "/bin/app"}
        f["feasibility"] = feas
        prov.stamp_feasibility(f, feas, tmp_path)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["is_true_positive"] is True
        assert stats["true_positive_demoted"] == 0

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_receipt_from_other_run_does_not_support(self, tmp_path):
        f = _finding(is_true_positive=True)
        ruling = {"status": "confirmed", "reason": "r"}
        f["ruling"] = ruling
        prov.stamp_ruling_confirmation(f, ruling, tmp_path / "other-run")
        stats = prov.sanitise_findings_evidence(
            {"findings": [f]}, tmp_path / "this-run")
        assert f["is_true_positive"] is None
        assert stats["true_positive_demoted"] == 1


class TestTierStatusClamp:
    """``final_status`` / ``status`` are open string channels into the
    same verdict tier the boolean clamp guards. The tier clamp must
    (a) normalise spelling variants BEFORE the membership test — the
    display layer's open fallback title-cases anything, so an
    unnormalised "EXPLOITABLE" that slips past renders identically to
    the canonical value — and (b) accept a verified feasibility record
    only for the tier its OWN verdict maps to (the validation-helper
    VERDICT_MAP families): a genuine "unlikely" record beside a forged
    "exploitable" claim is a borrowed receipt, not support."""

    def test_case_variant_final_status_clamped(self, tmp_path):
        f = _finding(final_status="EXPLOITABLE")
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["final_status"] == "confirmed_unverified"
        assert stats["final_status_demoted"] == 1

    def test_title_case_final_status_clamped(self, tmp_path):
        f = _finding(final_status="Likely Exploitable")
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["final_status"] == "confirmed_unverified"
        assert stats["final_status_demoted"] == 1

    def test_case_variant_status_clamped_without_final_status(self, tmp_path):
        # No final_status at all: the top-level status is a display
        # channel of its own (get_display_status falls through to it)
        # and must be clamped independently.
        f = _finding(status="EXPLOITABLE")
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["status"] == "confirmed_unverified"
        assert stats["final_status_demoted"] == 1

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_tier_claim_beside_mismatched_verified_verdict_clamped(self, tmp_path):
        # The stamped record is genuine — but its verdict ("unlikely",
        # mapping to confirmed_blocked) cannot support an "exploitable"
        # claim. Pre-fix any verified analyzed record supported ANY
        # tier claim.
        f = _finding(final_status="exploitable")
        feas = {"status": "analyzed", "verdict": "unlikely",
                "binary_path": "/bin/app"}
        f["feasibility"] = feas
        prov.stamp_feasibility(f, feas, tmp_path)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["final_status"] == "confirmed_unverified"
        assert stats["final_status_demoted"] == 1
        # The verified record itself survives untouched.
        assert f["feasibility"]["verdict"] == "unlikely"
        assert stats["feasibility_demoted"] == 0

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_matching_tier_claim_survives_each_family(self, tmp_path):
        for verdict, tier in (
            ("exploitable", "exploitable"),
            ("likely", "likely_exploitable"),
            ("likely_exploitable", "likely_exploitable"),
            ("difficult", "confirmed_constrained"),
            ("unlikely", "confirmed_blocked"),
        ):
            f = _finding(final_status=tier)
            feas = {"status": "analyzed", "verdict": verdict,
                    "binary_path": "/bin/app"}
            f["feasibility"] = feas
            prov.stamp_feasibility(f, feas, tmp_path)
            stats = prov.sanitise_findings_evidence(
                {"findings": [f]}, tmp_path)
            assert f["final_status"] == tier, verdict
            assert stats["final_status_demoted"] == 0, verdict

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_supported_case_variant_canonicalised(self, tmp_path):
        # Even a SUPPORTED claim has its spelling canonicalised: the
        # sanitised output feeds the display fallback, which must never
        # see a tier value it cannot exact-match.
        f = _finding(final_status="Exploitable", status="EXPLOITABLE")
        feas = {"status": "analyzed", "verdict": "exploitable",
                "binary_path": "/bin/app"}
        f["feasibility"] = feas
        prov.stamp_feasibility(f, feas, tmp_path)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["final_status"] == "exploitable"
        assert f["status"] == "exploitable"
        assert stats["final_status_demoted"] == 0

    def test_unreceipted_ruling_tier_claim_demoted(self, tmp_path):
        # ruling.status is the channel the verdict importers read
        # FIRST — a planted "exploitable" there alone carried full
        # confirmed-grade authority without meeting either string
        # clamp. It must demote like the other two channels.
        f = _finding(ruling={"status": "exploitable", "reason": "planted"})
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["ruling"]["status"] == "confirmed_unverified"
        assert stats["final_status_demoted"] == 1

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_receipted_exploitable_ruling_survives(self, tmp_path):
        # The witness upgrade legitimately stamps an exploitable-tier
        # ruling (Stage D already reached the stronger tier); the
        # receipt binds the status string, so it supports this channel.
        f = _finding()
        ruling = {"status": "exploitable", "reason": "Stage D affirmed"}
        f["ruling"] = ruling
        prov.stamp_ruling_confirmation(f, ruling, tmp_path)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["ruling"]["status"] == "exploitable"
        assert stats["final_status_demoted"] == 0

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_ruling_receipt_from_other_run_does_not_support(self, tmp_path):
        f = _finding()
        ruling = {"status": "exploitable", "reason": "r"}
        f["ruling"] = ruling
        prov.stamp_ruling_confirmation(f, ruling, tmp_path / "other-run")
        stats = prov.sanitise_findings_evidence(
            {"findings": [f]}, tmp_path / "this-run")
        assert f["ruling"]["status"] == "confirmed_unverified"
        assert stats["final_status_demoted"] == 1

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_matching_verified_tier_supports_ruling_channel(self, tmp_path):
        # A verified analyzed feasibility record whose own verdict maps
        # to the claimed tier supports the ruling channel too.
        f = _finding(ruling={"status": "exploitable", "reason": "r"})
        feas = {"status": "analyzed", "verdict": "exploitable",
                "binary_path": "/bin/app"}
        f["feasibility"] = feas
        prov.stamp_feasibility(f, feas, tmp_path)
        stats = prov.sanitise_findings_evidence({"findings": [f]}, tmp_path)
        assert f["ruling"]["status"] == "exploitable"
        assert stats["final_status_demoted"] == 0

    def test_demotion_warning_counts_both_clamps(self, tmp_path, caplog):
        # The operator-facing warning must surface confirmation
        # demotions alongside the tier demotions — a run whose only
        # forgeries were plain-"confirmed" plants previously logged
        # nothing about them.
        import logging

        f1 = _finding(id="F-001", final_status="exploitable")
        f2 = _finding(id="F-002", status="confirmed")
        with caplog.at_level(logging.WARNING, logger=prov.logger.name):
            prov.sanitise_findings_evidence(
                {"findings": [f1, f2]}, tmp_path)
        text = caplog.text
        assert "final_status demoted: 1" in text
        assert "confirmation demoted: 1" in text


class TestVersionedRunBinding:
    """v2 nonced run binding: same-basename directories no longer
    verify interchangeably; legacy records keep verifying at the
    basename grade; moved runs keep verifying."""

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_new_records_carry_run_nonce_grade(self, tmp_path):
        run = tmp_path / "run-a"
        run.mkdir()
        f = _finding()
        record = {"verdict": "confirmed"}
        f["witness_execution"] = record
        prov.stamp_witness_execution(f, record, run)
        assert record[prov.BINDING_GRADE_KEY] == prov.GRADE_RUN_NONCE
        assert (run / ".witness-binding").is_file()
        assert prov.verify_witness_execution_graded(f, run) == (
            prov.GRADE_RUN_NONCE
        )
        assert prov.verify_witness_execution(f, run)

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_same_basename_directory_does_not_verify(self, tmp_path):
        run_a = tmp_path / "site-a" / "run-x"
        run_b = tmp_path / "site-b" / "run-x"
        run_a.mkdir(parents=True)
        run_b.mkdir(parents=True)
        f = _finding()
        record = {"verdict": "confirmed"}
        f["witness_execution"] = record
        prov.stamp_witness_execution(f, record, run_a)
        assert prov.verify_witness_execution(f, run_a)
        # Same basename, different directory: the per-run nonce
        # differs (or is absent), so the record must NOT verify.
        assert not prov.verify_witness_execution(f, run_b)
        assert prov.verify_witness_execution_graded(f, run_b) is None

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_marker_strip_does_not_demote_to_basename(self, tmp_path):
        run = tmp_path / "run-a"
        run.mkdir()
        f = _finding()
        record = {"verdict": "confirmed"}
        f["witness_execution"] = record
        prov.stamp_witness_execution(f, record, run)
        del record[prov.BINDING_GRADE_KEY]
        # A v2 token never verifies against the v1 field set.
        assert not prov.verify_witness_execution(f, run)

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_legacy_record_verifies_at_basename_grade(self, tmp_path):
        run = tmp_path / "run-a"
        run.mkdir()
        f = _finding()
        record = {"verdict": "confirmed"}
        f["witness_execution"] = record
        # Mint the way pre-nonce writers did: v1 fields, no marker.
        record[prov.PROVENANCE_KEY] = prov.mint(
            prov.witness_execution_fields(f, record, run),
        )
        assert prov.verify_witness_execution_graded(f, run) == (
            prov.GRADE_BASENAME
        )
        assert prov.verify_witness_execution(f, run)

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_moved_run_keeps_verifying(self, tmp_path):
        import shutil as _shutil

        run = tmp_path / "old-site" / "run-a"
        run.mkdir(parents=True)
        f = _finding()
        record = {"verdict": "confirmed"}
        f["witness_execution"] = record
        prov.stamp_witness_execution(f, record, run)
        new_parent = tmp_path / "archive"
        new_parent.mkdir()
        moved = new_parent / "run-a"
        _shutil.move(str(run), str(moved))
        assert prov.verify_witness_execution_graded(f, moved) == (
            prov.GRADE_RUN_NONCE
        )

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_missing_run_dir_falls_back_to_v1_binding(self, tmp_path):
        run = tmp_path / "does-not-exist"
        f = _finding()
        record = {"verdict": "confirmed"}
        f["witness_execution"] = record
        prov.stamp_witness_execution(f, record, run)
        assert prov.BINDING_GRADE_KEY not in record
        assert prov.verify_witness_execution_graded(f, run) == (
            prov.GRADE_BASENAME
        )

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_feasibility_versioned_binding(self, tmp_path):
        run = tmp_path / "run-a"
        run.mkdir()
        f = _finding()
        feas = {"status": "analyzed", "verdict": "exploitable",
                "binary_path": "/bin/app"}
        f["feasibility"] = feas
        prov.stamp_feasibility(f, feas, run)
        assert feas[prov.BINDING_GRADE_KEY] == prov.GRADE_RUN_NONCE
        assert prov.verify_feasibility_graded(f, run) == (
            prov.GRADE_RUN_NONCE
        )
        other = tmp_path / "elsewhere" / "run-a"
        other.mkdir(parents=True)
        assert not prov.verify_feasibility(f, other)

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_malformed_binding_file_never_replaced(self, tmp_path):
        run = tmp_path / "run-a"
        run.mkdir()
        binding = run / ".witness-binding"
        binding.write_text("not-a-nonce")
        f = _finding()
        record = {"verdict": "confirmed"}
        f["witness_execution"] = record
        prov.stamp_witness_execution(f, record, run)
        # Refused nonce: v1 fallback, malformed file left untouched.
        assert binding.read_text() == "not-a-nonce"
        assert prov.BINDING_GRADE_KEY not in record
        assert prov.verify_witness_execution_graded(f, run) == (
            prov.GRADE_BASENAME
        )


# ---------------------------------------------------------------------------
# Key loader: short-read tolerance
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("_owned_raw_key_metadata")
def test_chunked_key_read_loads_full_key(tmp_path, monkeypatch) -> None:
    """os.read may legally return fewer bytes than requested; chunked
    delivery must not land a healthy key in the wrong-length refusal
    (which would strip provenance from every witness record)."""
    key_file = tmp_path / "witness-mac.key"
    data = os.urandom(32)
    key_file.write_bytes(data)
    key_file.chmod(0o600)
    real_read = os.read
    patch_module_attribute(monkeypatch, _os_fault_consumer, "os", "read", lambda fd, n: real_read(fd, min(n, 5)))
    assert prov._read_existing_key(key_file) == data


@pytest.mark.usefixtures("_owned_raw_key_metadata")
def test_truncated_key_file_reads_exact_length(tmp_path, monkeypatch) -> None:
    # Two-direction guard: the loop reads to EOF, never pads — a torn
    # 10-byte key still fails the caller's length check (fail-closed).
    key_file = tmp_path / "witness-mac.key"
    key_file.write_bytes(os.urandom(10))
    key_file.chmod(0o600)
    real_read = os.read
    patch_module_attribute(monkeypatch, _os_fault_consumer, "os", "read", lambda fd, n: real_read(fd, min(n, 5)))
    got = prov._read_existing_key(key_file)
    assert isinstance(got, bytes)
    assert len(got) == 10


class TestWitnessManifestMAC:
    """Content-MAC for WitnessStore manifests — the substrate
    collect_outcomes projects into threat-status flips."""

    def _manifest(self):
        return {
            "bytes_hash": "ab" * 32,
            "bytes_len": 4,
            "source": "fuzz",
            "observed_outcome": "exit_signal",
            "outcome_detail": {"finding_id": "THR-0001"},
            "timestamp": "2026-01-01T00:00:00+00:00",
        }

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_stamp_verify_round_trip(self, tmp_path):
        manifest = self._manifest()
        prov.stamp_witness_manifest(manifest)
        assert manifest.get(prov.PROVENANCE_KEY)
        assert prov.verify_witness_manifest(manifest)

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_any_content_tamper_fails(self, tmp_path):
        # Whole-record coverage: rewriting ANY field under a surviving
        # token must fail — including the threat-naming finding_id.
        manifest = self._manifest()
        prov.stamp_witness_manifest(manifest)
        tampered = dict(manifest)
        tampered["outcome_detail"] = {"finding_id": "THR-0002"}
        assert not prov.verify_witness_manifest(tampered)

    def test_unstamped_manifest_is_unverified(self, tmp_path):
        # Two-direction guard: legacy / attacker-staged manifests
        # without a token demote, never error.
        assert not prov.verify_witness_manifest(self._manifest())

    @pytest.mark.usefixtures("_owned_foreign_witness_metadata")
    def test_foreign_key_token_fails(self, tmp_path, monkeypatch):
        # A record minted under ANOTHER install's key (or a guessed
        # token) must not verify here.
        manifest = self._manifest()
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "other-xdg"))
        prov.stamp_witness_manifest(manifest)
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "this-xdg"))
        assert not prov.verify_witness_manifest(manifest)


def _write_owned_witness_race_state(path, content, *, create, expected=None):
    """One actual private synthetic winner inode, never a reader receipt."""
    import stat
    from core.llm.budget_errors import LLMBudgetExceededError
    from core.security._retirement_exception import exception_state
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    parent = os.stat(path.parent, follow_symlinks=False)
    assert stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid()
    assert stat.S_IMODE(parent.st_mode) & 0o077 == 0
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
    if create:
        assert expected is None
        flags |= os.O_CREAT | os.O_EXCL
    else:
        assert expected is not None
    fd = os.open(path, flags, 0o600)
    primary = cleanup = None
    identity = None
    try:
        info = os.fstat(fd)
        identity = mac_key._retained_fd_identity(info)
        assert stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
        assert stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
        assert info.st_size == 0
        if not create:
            assert identity == expected
        assert mac_key._retained_fd_identity(os.stat(path, follow_symlinks=False)) == identity
        offset = 0
        while offset < len(content):
            written = os.write(fd, content[offset:])
            assert written > 0
            offset += written
        after = os.fstat(fd)
        assert mac_key._retained_fd_identity(after) == identity
        assert after.st_size == len(content)
        assert stat.S_IMODE(after.st_mode) == 0o600 and after.st_nlink == 1
        assert after.st_uid == os.geteuid()
        assert mac_key._retained_fd_identity(os.stat(path, follow_symlinks=False)) == identity
    except BaseException as error:
        primary = error
    try:
        os.close(fd)
    except BaseException as error:
        cleanup = error
    def protected(error):
        return error is not None and (not isinstance(error, Exception)
                                     or isinstance(error, LLMBudgetExceededError))
    selected = (primary if protected(primary) else cleanup if protected(cleanup)
                else primary if primary is not None else cleanup)
    if selected is not None:
        error, trace = exception_state(selected)
        raise BaseException.with_traceback(error, trace)
    return identity


class TestKeyCreationRace:
    """The loser of the O_EXCL creation race must tolerate the
    winner's create-to-write window."""

    @pytest.fixture()
    def race_warn_calls(self, monkeypatch):
        calls: list[tuple] = []
        monkeypatch.setattr(
            prov, "_warn_once_suspect_key",
            lambda *args: calls.append(args),
        )
        return calls

    @pytest.fixture()
    def lose_creation_race(self, monkeypatch):
        """Keep bounded polls immediate; callbacks create actual race winners."""
        patch_module_attribute(monkeypatch, mac_key, "time", "sleep", lambda s: None)

    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_race_loser_retries_through_empty_read(
            self, monkeypatch, race_warn_calls, lose_creation_race):
        """Between the winner's O_EXCL create and its write the key
        file exists with 0 bytes. The loser must keep polling through
        that transient shape and stamp with the winner's full key —
        aborting on the first short read persisted the loser's
        evidence records unstamped (demoted to LLM-tier, re-derived)
        and flagged the operator's healthy key as suspect."""
        full_key = b"k" * 32
        reads = itertools.count()
        original_reader = prov._read_existing_key
        supplied_paths = []
        winner = {}

        def actual_race_reader(path):
            index = next(reads)
            if supplied_paths:
                assert path is supplied_paths[0]
            else:
                supplied_paths.append(path)
            assert path == prov._key_path()
            if index == 2:
                assert _write_owned_witness_race_state(
                    path, full_key, create=False, expected=winner["identity"]) == winner["identity"]
            result = original_reader(path)
            if index == 0:
                assert result is None
                winner["identity"] = _write_owned_witness_race_state(path, b"", create=True)
            elif index == 1:
                assert result == b""
            return result  # Exact original result object, including original None.

        monkeypatch.setattr(prov, "_read_existing_key", actual_race_reader)

        assert prov._load_or_create_key() == full_key
        assert race_warn_calls == []
        assert next(reads) >= 3


    @pytest.mark.usefixtures("_owned_prefix_witness_metadata")
    def test_persistent_wrong_length_warns_after_retries(
            self, monkeypatch, race_warn_calls, lose_creation_race):
        """A key file that STAYS short is genuinely suspect: the loop
        runs out of retries, warns once, and refuses (None)."""
        reads = itertools.count()
        original_reader = prov._read_existing_key
        supplied_paths = []

        def actual_short_reader(path):
            index = next(reads)
            if supplied_paths:
                assert path is supplied_paths[0]
            else:
                supplied_paths.append(path)
            assert path == prov._key_path()
            result = original_reader(path)
            if index == 0:
                assert result is None
                _write_owned_witness_race_state(path, b"short", create=True)
            else:
                assert result == b"short"
            return result  # Never substitute fabricated bytes or copy this result.

        monkeypatch.setattr(prov, "_read_existing_key", actual_short_reader)

        assert prov._load_or_create_key() is None
        assert len(race_warn_calls) == 1
        assert "wrong length" in race_warn_calls[0][1]
        assert next(reads) >= 2



class TestBindingNonceRead:
    """The .witness-binding file lives in the directory UNDER
    VERIFICATION — exactly the surface a stager controls — so the
    nonce read must refuse a planted FIFO on the fd instead of
    hanging every graded verifier, and cap what it buffers."""

    def test_fifo_binding_refused_not_hung(self, tmp_path):

        if not hasattr(os, "mkfifo"):
            pytest.skip("platform lacks mkfifo")
        os.mkfifo(tmp_path / ".witness-binding")

        def _on_alarm(signum, frame):
            msg = "nonce read blocked on a planted FIFO"
            raise AssertionError(msg)

        from core.testing.signals import alarm_after

        with alarm_after(30, _on_alarm):
            assert prov._read_run_nonce(tmp_path) is None

    def test_oversize_binding_malformed_not_buffered(self, tmp_path):
        (tmp_path / ".witness-binding").write_text("a" * 1_000_000)
        assert prov._read_run_nonce(tmp_path) is None

    def test_valid_nonce_roundtrip(self, tmp_path):
        nonce = prov._load_or_create_run_nonce(tmp_path)
        assert nonce
        assert prov._read_run_nonce(tmp_path) == nonce


@pytest.mark.parametrize("mutation", ["path-profile", "record-profile", "scope"])
@pytest.mark.usefixtures("_owned_prefix_witness_metadata")
def test_scoped_smt_cache_stamp_binds_profile(tmp_path, mutation):
    path = {"finding_id": "F1", "path_conditions": ["x < 0"], "path_profile": "uint8"}
    record = {"feasible": False, "conditions_hash": prov.smt_conditions_hash(["x < 0"]),
              "oracle_scope": "supplied-predicates", "profile": "uint8"}
    prov.stamp_smt_feasibility(path, record, tmp_path)
    path["smt_feasibility"] = record
    assert prov.verify_smt_feasibility(path, tmp_path)
    if mutation == "path-profile":
        path["path_profile"] = "int8"
    elif mutation == "record-profile":
        path["path_profile"] = record["profile"] = "int8"
    else:
        record.pop("oracle_scope")
    assert not prov.verify_smt_feasibility(path, tmp_path)
