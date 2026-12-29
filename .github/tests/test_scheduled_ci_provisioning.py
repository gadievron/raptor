"""Scheduled runners reuse exact project envs and fingerprint standalone tools."""
from pathlib import Path
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
import venv
from unittest.mock import patch

from types import SimpleNamespace

import pytest

from core.testing.module_registry import fresh_module_tree, mock_module_registry

ROOT = Path(__file__).resolve().parents[2]
PIN = '.github/scripts/semgrep-cli.txt'
NATIVE_ROUTE_CONTROL_MODULE = 'core/security/tests/test_original_native_route_controls.py'
WITNESS_READER_MODULE = 'core/witness/tests/test_provenance_default_reader_lifetime.py'

WITNESS_WRITER_SELECTORS = (
    'core/witness/tests/test_provenance_writer_custody.py::test_original_creator_runs_with_genuine_writer_custody',
    'core/witness/tests/test_provenance_writer_custody.py::test_live_epoch_refuses_before_witness_creator',
    'core/witness/tests/test_provenance_writer_custody.py::test_actual_registration_fault_refuses_before_witness_creator',
    'core/witness/tests/test_provenance_writer_custody.py::test_witness_path_drift_refuses_token_return',
)

AUDIT_VERIFICATION_SELECTORS = (
    'core/audit/tests/test_dark_verify.py::TestExecuteWitness::test_real_execution_confirms',
    'core/audit/tests/test_dark_verify.py::TestExecuteWitness::test_real_execution_refutes',
    'core/audit/tests/test_dark_verify.py::TestExecuteWitness::test_language_auto_detected',
    'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_no_llm_client_is_noop',
    'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_no_dark_outcomes_is_noop',
    'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_matched_exception_does_not_establish_a_defect',
    'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_unreproduced_witness_keeps_dark',
    'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_refuted_witness_never_demotes_tool_backed_finding',
    'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_unreproduced_witness_keeps_llm_claimed_finding',
    'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_clean_outcome_in_expanded_cwe_not_eligible',
    'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_unsupported_language_skipped',
    'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_unparseable_llm_response_stays_dark',
    'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_persists_results_json',
    'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_cwe_dispatch_eligibility',
    'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_cwe190_eligible',
    'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_cwe134_eligible',
    'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_cwe416_eligible',
    'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_cwe457_eligible',
    'core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_non_dark_verify_cwe_skipped',
    'core/audit/tests/test_dark_verify.py::TestExecuteWitnessSourcePathContainment::test_in_root_symlink_not_rejected',
    'core/audit/tests/test_dark_verify.py::TestConfirmReceiptProvenance::test_confirm_preserves_prior_tool_receipt',
)
MODELS_CONFIGURATION_SELECTORS = (
    'core/security/tests/test_normal_models_configuration_input.py::test_registered_key_protects_present_or_absent_models_config[missing]',
    'core/security/tests/test_normal_models_configuration_input.py::test_registered_key_protects_present_or_absent_models_config[present]',
)

METADATA_CAPACITY_SELECTORS = (
    'core/inventory/tests/test_frame_key_preparation.py::test_preparation_creates_original_owned_metadata_after_normal_entry',
    'core/inventory/tests/test_frame_key_preparation.py::test_existing_original_default_reader_keeps_frame_roundtrip',
    'core/inventory/tests/test_frame_key_preparation.py::test_opaque_reader_override_cannot_claim_original_participation',
    'core/inventory/tests/test_frame_key_preparation.py::test_symlink_key_is_refused_without_replacement',
    'core/inventory/tests/test_frame_key_preparation.py::test_permissive_existing_key_is_refused_without_replacement[other-readable]',
    'core/inventory/tests/test_frame_key_preparation.py::test_permissive_existing_key_is_refused_without_replacement[group-readable]',
    'core/inventory/tests/test_frame_key_preparation.py::test_permissive_existing_key_is_refused_without_replacement[group-writable]',
    'core/inventory/tests/test_frame_key_preparation.py::test_preparation_refuses_before_creator_on_one_way_phase_fault[sealed]',
    'core/inventory/tests/test_frame_key_preparation.py::test_preparation_refuses_before_creator_on_one_way_phase_fault[failure]',
    'core/inventory/tests/test_frame_key_preparation.py::test_preparation_refuses_before_creator_on_one_way_phase_fault[pending]',
    'core/inventory/tests/test_frame_key_preparation.py::test_preparation_refuses_before_creator_on_one_way_phase_fault[preparing]',
    'core/inventory/tests/test_frame_key_preparation.py::test_preparation_refuses_before_creator_on_one_way_phase_fault[callback]',
    'core/inventory/tests/test_frame_key_preparation.py::test_preparation_refuses_before_creator_in_actual_active_epoch',
    'core/inventory/tests/test_frame_key_preparation.py::test_preparation_refuses_xdg_drift_after_actual_creator',
    'core/inventory/tests/test_frame_key_preparation.py::test_preparation_rejects_replaced_actual_owner_after_creator',
    'core/inventory/tests/test_frame_key_preparation.py::test_preparation_rechecks_actual_owner_mode_after_creator',
    'core/inventory/tests/test_frame_key_preparation.py::test_original_loader_refuses_new_identity_after_one_way_seal',
    'core/inventory/tests/test_frame_key_preparation.py::test_preparation_preserves_original_creator_terminal[budget]',
    'core/inventory/tests/test_frame_key_preparation.py::test_preparation_preserves_original_creator_terminal[interrupt]',
    'core/llm/tests/test_direct_loader_perm_gate.py::test_direct_loader_refuses_world_readable_keyed',
    'core/llm/tests/test_direct_loader_perm_gate.py::test_direct_loader_group_readable_also_refuses',
    'core/llm/tests/test_direct_loader_perm_gate.py::test_direct_loader_override_env_loads_with_warning',
    'core/llm/tests/test_direct_loader_perm_gate.py::test_direct_loader_override_requires_exact_one',
    'core/llm/tests/test_direct_loader_perm_gate.py::test_direct_loader_keyless_loose_only_warns',
    'core/llm/tests/test_direct_loader_perm_gate.py::test_direct_loader_symlink_to_loose_target_refuses',
    'core/llm/tests/test_direct_loader_perm_gate.py::test_compose_hole_closed_both_loaders_refuse',
    'core/security/tests/test_key_metadata_enrollment.py::test_original_metadata_fd_outlives_material',
    'core/security/tests/test_key_metadata_enrollment.py::test_first_fstat_fault_retires_allocator_positive',
    'core/security/tests/test_key_metadata_enrollment.py::test_consumed_fd_registered_before_read',
    'core/security/tests/test_key_metadata_enrollment.py::test_creator_registered_before_write',
    'core/security/tests/test_key_metadata_enrollment.py::test_installation_cannot_replace_material_scope',
    'core/security/tests/test_key_metadata_enrollment.py::test_retained_actual_fd_checked_before_pread',
    'core/security/tests/test_key_metadata_enrollment.py::test_sealed_unknown_retained_fd_never_read',
    'core/security/tests/test_key_metadata_enrollment.py::test_actual_epoch_refuses_forwarded_key_capability[key]',
    'core/security/tests/test_key_metadata_enrollment.py::test_actual_epoch_refuses_forwarded_key_capability[parent]',
    'core/security/tests/test_key_metadata_enrollment.py::test_actual_epoch_refuses_forwarded_key_capability[duplicate]',
    'core/security/tests/test_key_metadata_enrollment.py::test_retained_consistency_check_inside_original_epoch',
    'core/security/tests/test_key_metadata_enrollment.py::test_original_epoch_distinguishes_unrelated_borrowed_data',
    'core/security/tests/test_key_metadata_enrollment.py::test_original_strict_reader_reuses_known_object_after_sealing',
    'core/security/tests/test_key_metadata_enrollment.py::test_original_strict_malformed_key_does_not_attempt_creation',
    'core/security/tests/test_key_metadata_enrollment.py::test_installer_initialization_fault_remains_sticky[RuntimeError]',
    'core/security/tests/test_key_metadata_enrollment.py::test_installer_initialization_fault_remains_sticky[KeyboardInterrupt]',
    'core/security/tests/test_key_metadata_enrollment.py::test_original_metadata_fixture_refuses_prior_sticky_failure',
    'core/security/tests/test_first_launch_current_config.py::test_unread_existing_current_config_enters_first_actual_epoch_without_payload',
    'core/security/tests/test_first_launch_current_config.py::test_genuinely_absent_unowned_config_needs_no_metadata_allocator',
    'core/security/tests/test_first_launch_current_config.py::test_nonabsence_stat_fault_is_not_optional_absence[permission]',
    'core/security/tests/test_first_launch_current_config.py::test_nonabsence_stat_fault_is_not_optional_absence[non-enoent-file-not-found]',
    'core/security/tests/test_first_launch_current_config.py::test_existing_unsafe_unread_config_refuses_first_epoch[420]',
    'core/security/tests/test_first_launch_current_config.py::test_existing_unsafe_unread_config_refuses_first_epoch[432]',
    'core/security/tests/test_consumed_models_config_custody.py::test_two_actual_consumers_retain_A_after_active_path_switches_to_B',
    'core/security/tests/test_consumed_models_config_custody.py::test_registration_terminal_precedes_payload_and_preserves_identity[budget-detection]',
    'core/security/tests/test_consumed_models_config_custody.py::test_registration_terminal_precedes_payload_and_preserves_identity[budget-auth]',
    'core/security/tests/test_consumed_models_config_custody.py::test_registration_terminal_precedes_payload_and_preserves_identity[journal-detection]',
    'core/security/tests/test_consumed_models_config_custody.py::test_registration_terminal_precedes_payload_and_preserves_identity[journal-auth]',
    'core/security/tests/test_consumed_models_config_custody.py::test_keyless_loose_config_keeps_read_result_but_cannot_claim_registration',
    'core/security/tests/test_consumed_models_config_custody.py::test_generic_jsonc_consumption_does_not_enroll_models_objects',
    'core/security/tests/test_private_key_store.py::test_unread_inventory_pins_actual_objects_without_content_reads',
    'core/security/tests/test_private_key_store.py::test_unsafe_unread_leaf_refuses_without_reading[public]',
    'core/security/tests/test_private_key_store.py::test_unsafe_unread_leaf_refuses_without_reading[hardlink]',
    'core/security/tests/test_private_key_store.py::test_unsafe_unread_leaf_refuses_without_reading[symlink]',
    'core/security/tests/test_private_key_store.py::test_observed_membership_mutation_refuses[add]',
    'core/security/tests/test_private_key_store.py::test_observed_membership_mutation_refuses[remove]',
    'core/security/tests/test_private_key_store.py::test_observed_membership_mutation_refuses[replace]',
    'core/security/tests/test_private_key_store.py::test_streaming_entry_budget_boundary[2]',
    'core/security/tests/test_private_key_store.py::test_streaming_entry_budget_boundary[3]',
    'core/security/tests/test_private_key_store.py::test_directory_budget_charged_before_second_directory_open[1]',
    'core/security/tests/test_private_key_store.py::test_directory_budget_charged_before_second_directory_open[2]',
    'core/security/tests/test_private_key_store.py::test_private_leaf_mode_drift_refuses_without_a_directory_change',
    'core/coverage/tests/test_journal_append.py::TestConcurrentAppend::test_threaded_large_appends_never_interleave',
    'core/coverage/tests/test_journal_append.py::TestConcurrentAppend::test_cross_process_large_appends_never_interleave',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-RuntimeError-0-start]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-RuntimeError-0-join]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-RuntimeError-1-start]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-RuntimeError-1-join]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-RuntimeError-7-start]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-RuntimeError-7-join]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-KeyboardInterrupt-0-start]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-KeyboardInterrupt-0-join]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-KeyboardInterrupt-1-start]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-KeyboardInterrupt-1-join]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-KeyboardInterrupt-7-start]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-KeyboardInterrupt-7-join]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-SystemExit-0-start]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-SystemExit-0-join]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-SystemExit-1-start]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-SystemExit-1-join]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-SystemExit-7-start]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-SystemExit-7-join]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-RuntimeError-0-start]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-RuntimeError-0-join]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-RuntimeError-1-start]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-RuntimeError-1-join]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-RuntimeError-7-start]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-RuntimeError-7-join]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-KeyboardInterrupt-0-start]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-KeyboardInterrupt-0-join]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-KeyboardInterrupt-1-start]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-KeyboardInterrupt-1-join]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-KeyboardInterrupt-7-start]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-KeyboardInterrupt-7-join]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-SystemExit-0-start]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-SystemExit-0-join]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-SystemExit-1-start]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-SystemExit-1-join]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-SystemExit-7-start]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-SystemExit-7-join]',
    'core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_positive_control',
    'core/coverage/tests/test_journal_checkpoint.py::TestForeignAppenderAcrossCheckpoint::test_appender_blocked_across_swap_lands_in_live_journal',
    'core/coverage/tests/test_journal_slim_clean.py::TestSidecarLockProbes::test_concurrent_slim_walks_offsets_and_stubs_hold',
    'core/run/tests/test_resume_state_provenance.py::TestKeyHandling::test_unusable_key_degrades_to_unstamped',
    'core/coverage/tests/test_journal_index_provenance.py::TestVerifyBeforeWrite::test_key_outage_carries_tokens_verbatim',
    'core/llm/tests/test_structured_response_cache.py::test_concurrent_same_key_dedupes_to_one_provider_call',
    'core/llm/tests/test_structured_response_cache.py::test_concurrent_distinct_keys_run_in_parallel',
    'core/analysis/tests/test_binary_oracle_autodetect.py::test_detect_hybrid_returns_both_libs_and_exes',
    'core/analysis/tests/test_binary_oracle_autodetect.py::test_detect_library_filters_to_libs_only',
    'core/analysis/tests/test_binary_oracle_autodetect.py::test_detect_application_filters_to_exes_only',
    'core/analysis/tests/test_binary_oracle_autodetect.py::test_detect_returns_libraries_first',
    'core/analysis/tests/test_binary_oracle_autodetect.py::test_detect_caps_results',
    'core/analysis/tests/test_binary_oracle_autodetect.py::test_detect_skips_dotted_dirs',
    'core/analysis/tests/test_binary_provenance.py::TestCompiledFixture::test_dwarf_build_probes_dwarf_and_build_id',
    'core/analysis/tests/test_binary_provenance.py::TestCompiledFixture::test_stripped_build_probes_stripped_no_dwarf',
    'core/analysis/tests/test_binary_provenance.py::TestCompiledFixture::test_planted_debug_section_does_not_upgrade',
    'core/analysis/tests/test_binary_provenance.py::TestCompiledFixture::test_garbage_glued_into_both_debug_sections_does_not_upgrade',
    'core/analysis/tests/test_binary_oracle_cli.py::TestGitTrackedProvenanceGate::test_untracked_binary_passes_filter',
    'core/analysis/tests/test_binary_oracle_cli.py::TestGitTrackedProvenanceGate::test_tracked_binary_dropped',
    'core/analysis/tests/test_binary_oracle_cli.py::TestGitTrackedProvenanceGate::test_mixed_set_splits_correctly',
    'core/analysis/tests/test_binary_oracle_cli.py::TestGitTrackedProvenanceGate::test_submodule_committed_binary_dropped',
    'core/analysis/tests/test_binary_oracle_cli.py::TestGitTrackedProvenanceGate::test_submodule_prefix_is_path_segment_aware',
    'core/analysis/tests/test_binary_oracle_cli.py::TestAutodetectIntegratesGate::test_autodetect_drops_repo_committed',
    'core/witness/tests/test_store.py::test_concurrent_same_hash_writes_do_not_race',
    'core/coverage/tests/test_reader_fd_discipline.py::TestWriterFifoRefusal::test_append_entry_refuses_fifo_journal',
    'core/witness/tests/test_store.py::test_concurrent_distinct_hash_writes_succeed',
    'core/coverage/tests/test_reader_fd_discipline.py::TestWriterFifoRefusal::test_append_entry_refuses_fifo_with_reader',
    'core/security/tests/test_process_metadata_live_capacity.py::test_repeated_closed_metadata_does_not_exhaust_process_capacity',
    'core/security/tests/test_process_metadata_live_capacity.py::test_token_remains_owned_until_successful_original_close_finishes',
    'core/security/tests/test_process_metadata_live_capacity.py::test_foreign_thread_cannot_reclaim_original_consumer_token',
    'core/security/tests/test_process_metadata_live_capacity.py::test_lexical_material_scope_keeps_existing_record_history',
    'core/security/tests/test_process_metadata_live_capacity.py::test_uncertain_close_is_never_reclaimed_or_reopened[OSError]',
    'core/security/tests/test_process_metadata_live_capacity.py::test_uncertain_close_is_never_reclaimed_or_reopened[KeyboardInterrupt]',
)

ORCHESTRATION_OWNER_SELECTORS = (
    'core/orchestration/tests/test_inventory_key_metadata_owner.py::test_owned_frame_metadata_refuses_incoming_registration_failure',
    'core/orchestration/tests/test_inventory_key_metadata_owner.py::test_owned_frame_metadata_leaves_prior_owner_untouched',
    'core/orchestration/tests/test_inventory_key_metadata_owner.py::test_owned_frame_metadata_retires_own_scope_and_preserves_interrupt',
    'core/orchestration/tests/test_reachability_prepass.py::test_mark_unreachable_concurrent_writer_markers_survive',
)

# Finite mocked CLI witnesses; the source guard discovers installers independently.
CONSUMERS = [
    ('nightly-self-test.yml', 'self-test'),
    ('nightly.yml', 'slow-integration'),
    ('nightly.yml', 'semgrep-regressions'),
]


def _workflow_reader(directory):
    """Load an independent copy of the repository's workflow reader."""
    with fresh_module_tree('ci_workflow_yaml'), patch.object(sys, 'path', [str(directory), *sys.path]):
        import ci_workflow_yaml as reader

    expected = (directory / 'ci_workflow_yaml.py').resolve()
    if reader.__spec__ is None or reader.__spec__.loader is None:
        raise RuntimeError('workflow source loader unavailable')
    if reader.__file__ is None or Path(reader.__file__).resolve() != expected:
        raise ImportError('Workflow reader belongs to a different checkout')
    if reader.__spec__.origin is None or Path(reader.__spec__.origin).resolve() != expected:
        raise ImportError('Workflow reader has a foreign import origin')
    return reader


_workflow_source = _workflow_reader(ROOT / '.github/scripts')


def job_fields(file, name):
    owner = job(file, name)
    return owner, steps(owner)



def _run_bodies(items):
    for index,item in enumerate(items):
        if 'run' not in item:
            continue
        body = item['run']
        assert isinstance(body, str), 'literal run field required'
        yield index, item, '\n'.join(line for line in body.splitlines() if not line.lstrip().startswith('#'))


def _run_owner(items, marker):
    matches = [(index,item,body) for index,item,body in _run_bodies(items) if marker in body]
    assert len(matches) == 1, 'one source command owner required: ' + marker
    return matches[0]


def job(file, name):
    owner = _workflow_source.load_mapping((ROOT / '.github/workflows' / file).read_text())['jobs'][name]
    assert isinstance(owner, dict), 'literal job required'
    for item in owner.get('steps', []):
        if 'run' in item:
            item['run'] = _workflow_source.bulk_selection_source(ROOT, item['run'])
    return owner


def steps(source):
    items = source.get('steps', [])  # Reusable-workflow jobs have no local steps.
    assert isinstance(items, list) and all(isinstance(item, dict) for item in items)
    return items


def named_step(source, name):
    matches = [item for item in steps(source) if item.get('name') == name]
    assert len(matches) == 1, f'expected one {name} step'
    return matches[0]


def pinned_action_step(source, action):
    """Select the unique action owner, independent of its display label."""
    owners = [item for item in steps(source) if isinstance(item.get('uses'), str)
              and (item['uses'] == action or item['uses'].startswith(action + '@'))]
    assert len(owners) == 1, f'missing or ambiguous setup action: {action}'
    owner = owners[0]
    assert re.fullmatch(re.escape(action) + r'@[0-9a-f]{40}', owner['uses']), f'setup action must have one immutable literal reference: {action}'
    return owner


def script(body):
    run = body.get('run')
    assert isinstance(run, str), 'literal run field required'
    return run


def test_semgrep_pin_has_one_exact_version():
    assert re.fullmatch(r'semgrep==[0-9]+\.[0-9]+\.[0-9]+\n', (ROOT / PIN).read_text())


def test_all_semgrep_installers_use_the_pin_and_include_it_in_download_cache_inputs():
    owners = set()
    for path in (ROOT / '.github/workflows').glob('*.y*ml'):
        if not path.is_file() or path.suffix not in {'.yml', '.yaml'}:
            continue
        jobs = _workflow_source.load_mapping(path.read_text()).get('jobs')
        assert isinstance(jobs, dict), f'literal jobs required in {path.name}'
        for name, body in jobs.items():
            assert isinstance(body, dict), f'literal job required: {path.name}/{name}'
            items = steps(body)
            scripts = [item['run'] for item in items if 'run' in item]
            assert all(isinstance(script, str) for script in scripts), 'literal run field required'
            installers = [script for script in scripts if 'uv tool install' in script and 'semgrep' in script]
            if not installers:
                continue
            owners.add((path.name, name))
            assert len(installers) == 1
            assert f'"$(cat {PIN})"' in installers[0]
            assert not re.search(r'semgrep==[0-9]', installers[0])
            if (path.name, name) == ('_tier.yml', 'image'):
                install = installers[0]
                assert 'export UV_TOOL_DIR="$RUNNER_TEMP/semgrep-tools"' in install
                assert 'export UV_TOOL_BIN_DIR="$RUNNER_TEMP/semgrep-bin"' in install
                assert 'echo "$UV_TOOL_BIN_DIR" >> "$GITHUB_PATH"' in install
                continue
            setup = pinned_action_step(body, 'astral-sh/setup-uv')
            inputs = setup.get('with', {}).get('cache-dependency-glob')
            assert isinstance(inputs, str), 'literal cache dependency globs required'
            assert {'uv.lock', 'pyproject.toml', 'uv.toml', PIN} <= set(inputs.splitlines())
    assert owners, "no Semgrep installer jobs discovered"


@pytest.mark.parametrize('file,name', [
    ('nightly-self-test.yml', 'self-test'), ('ubuntu26-canary.yml', 'sandbox-canary'),
    ('weekly_corpus.yml', 'corpus-drivers'), ('preflight.yml', 'preflight'),
])
def test_scheduled_jobs_use_shared_exact_venv_and_save_successful_rebuilds(file, name):
    _, items = job_fields(file, name)
    restores = [(index, item) for index,item in enumerate(items)
                if item.get('uses') == './.github/actions/setup-venv']
    assert len(restores) == 1, 'one shared venv action required'
    restore_index, restore = restores[0]
    inputs = restore.get('with')
    assert isinstance(inputs, dict), 'literal setup inputs required'
    assert inputs.get('save-on-rebuild') == 'true'
    assert 'uv-export-extra-args' not in inputs  # Same base/dev dependency selection.
    assert 'cache-key-prefix' not in inputs  # Base environment, with method in its key.
    if file in {'preflight.yml', 'weekly_corpus.yml'}:
        assert inputs.get('install-method') == 'sync'
    scripts = [item['run'] for item in items if 'run' in item]
    assert all(isinstance(script, str) for script in scripts), 'literal run field required'
    commands = '\n'.join(scripts)
    assert 'uv venv' not in commands
    assert 'uv sync' not in commands
    python = [index for index,item in enumerate(items)
              if isinstance(item.get('uses'), str) and item['uses'].startswith('actions/setup-python@')]
    assert len(python) == 1 and python[0] < restore_index


def test_canary_still_probes_and_asserts_the_real_host_before_cache_restore():
    source, items = job_fields('ubuntu26-canary.yml', 'sandbox-canary')
    assert source.get('runs-on') == 'ubuntu-26.04'
    restores = [index for index,item in enumerate(items) if item.get('uses') == './.github/actions/setup-venv']
    assert len(restores) == 1
    restore = restores[0]
    stock = _run_owner(items, 'SXV_LANE=u26-stock')[0]
    enabled = _run_owner(items, 'SXV_LANE=u26-canary')[0]
    assertion = _run_owner(items, 'ubuntu-26.04 capability drift vs the u24')[0]
    userns = [index for index,item in enumerate(items) if item.get('uses') == './.github/actions/enable-userns']
    assert len(userns) == 1
    assert all(index < restore for index in (stock, userns[0], enabled, assertion))
    _run_owner(items, 'python -m pytest core/sandbox')


def test_selftest_still_runs_the_full_tier_zero_and_refuses_missing_toolchains():
    _, items = job_fields('nightly-self-test.yml', 'self-test')
    run_index, _, run = _run_owner(items, 'python libexec/raptor-self-test')
    assert '--timeout 600' in run
    refuse_index, refuse, refusal = _run_owner(items, 'command -v r2')
    assert refuse.get('if') == '${{ !cancelled() }}'
    assert 'command -v gcc' in refusal
    assert run_index < refuse_index  # Collect tool-independent signal before refusing absent tools.


@pytest.mark.parametrize('file,name', CONSUMERS)
def test_real_semgrep_install_shell_uses_the_setup_python_and_exact_pin(tmp_path, file, name):
    source = job(file, name)
    installer = next(body for body in steps(source) if 'uv tool install' in body.get('run', '') and 'semgrep' in body['run'])
    command = script(installer)
    assert 'source ' not in command, 'standalone tools must not bind to the project venv'
    pin = tmp_path / PIN
    pin.parent.mkdir(parents=True)
    pin.write_bytes((ROOT / PIN).read_bytes())
    tools = tmp_path / 'tools with spaces'
    tools.mkdir()
    (tools / 'python3').symlink_to(sys.executable)
    record = tmp_path / 'uv-argv.json'
    uv = tools / 'uv'
    uv.write_text(f'#!{sys.executable}\nimport json,os,pathlib,sys\npathlib.Path(os.environ["UV_RECORD"]).write_text(json.dumps(sys.argv[1:]))\n')
    uv.chmod(0o755)
    semgrep = tools / 'semgrep'
    semgrep.write_text('#!/bin/sh\nexit 0\n')
    semgrep.chmod(0o755)
    result = subprocess.run(
        ['/bin/bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', command],
        cwd=tmp_path, env=dict(os.environ, PATH=str(tools) + ':/usr/bin:/bin', UV_RECORD=str(record)),
        capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert json.loads(record.read_text()) == [
        'tool', 'install', '--python', str(tools / 'python3'), pin.read_text().strip(),
    ]


def test_tool_pin_changes_have_a_ci_lint_owner():
    with patch.object(sys, 'path', [str(ROOT / '.github/scripts'), *sys.path]):
        from test_scope import TIERS, file_in_dir
    assert any(file_in_dir(Path(PIN), owner) for owner in TIERS['ci_lint']['extra_triggers'])


def test_shuffled_nightly_reuses_grammar_profile_and_keeps_order_coverage():
    source = job('nightly_shuffled.yml', 'shuffled-fast')
    restore = named_step(source, 'Restore or rebuild venv (with grammars)')
    assert restore.get('uses') == './.github/actions/setup-venv'
    inputs = restore['with']
    assert inputs.get('cache-key-prefix') == 'venv-grammars'
    assert inputs.get('install-method') == 'sync'
    assert inputs.get('uv-export-extra-args') == '--extra grammars'
    assert inputs.get('save-on-rebuild') == 'true'
    assert all('uv sync' not in body for _,_,body in _run_bodies(steps(source)))
    assert source['strategy']['matrix']['iteration'] == ['1', '2', '3']
    run = script(named_step(source, 'Shuffled default-tier tests (seed ${{ matrix.iteration }})'))
    assert 'seed="${{ github.run_id }}-${{ matrix.iteration }}"' in run
    assert 'RAPTOR_RANDOMISE_TESTS="$seed"' in run
    assert 'python -m pytest core packages engine' in run
    assert '-n auto --dist loadfile --no-loadscope-reorder' in run
    budget = script(named_step(source, 'Check default-tier skip count against its recorded budget'))
    assert '--lane nightly-default --full' in budget
    # Keep grammar extras aligned; install methods remain separately keyed.
    other = named_step(job('nightly.yml', 'intentional-crashes'), 'Restore or rebuild venv')
    assert other['with'].get('cache-key-prefix') == 'venv-grammars'
    assert other['with'].get('uv-export-extra-args') == '--extra grammars'


def test_corpus_job_keeps_real_drivers_and_toolchain_skip_refusal():
    _, items = job_fields('weekly_corpus.yml', 'corpus-drivers')
    _, _, run = _run_owner(items, 'python -m pytest -m corpus core/analysis/tests/test_binary_oracle_precision.py')
    assert '--junitxml="$RUNNER_TEMP/corpus-results.xml"' in run
    _run_owner(items, 'rustup component add llvm-tools')
    _, _, refuse = _run_owner(items, 'executed = tests - skipped')
    assert 'if errors:' in refuse
    assert 'if executed < 3:' in refuse and 'sys.exit(1)' in refuse


@pytest.mark.parametrize('file,name', [
    ('nightly_shuffled.yml', 'shuffled-fast'), ('weekly_corpus.yml', 'corpus-drivers'),
    ('ubuntu26-canary.yml', 'sandbox-canary'), ('preflight.yml', 'preflight'),
    ('nightly.yml', 'intentional-crashes'), ('mypy-nightly.yml', 'mypy'),
])
def test_warm_venv_callers_do_not_restore_an_unused_uv_download_cache(file, name):
    _, items = job_fields(file, name)
    actions = [item['uses'] for item in items if isinstance(item.get('uses'), str)]
    assert all(action.split('@', 1)[0] != 'astral-sh/setup-uv' for action in actions)
    commands = '\n'.join(body for _,_,body in _run_bodies(items))
    assert 'uv sync' not in commands
    assert 'uv run' not in commands
    assert './.github/actions/setup-venv' in actions


def test_preflight_activates_cached_environment_before_all_hazard_checks():
    source = job('preflight.yml', 'preflight')
    workflow = _workflow_source.load_mapping((ROOT / '.github/workflows/preflight.yml').read_text())
    assert workflow['env'].get('VENV_PATH') == '.venv'
    run = script(named_step(source, 'Run changed tests under simulation'))
    activate = 'source "$VENV_PATH/bin/activate"'
    assert activate in run
    assert run.index(activate) < run.index('hide_modules.py')
    assert 'python .github/scripts/preflight_scope.py' in run
    assert '--base "$BASE_SHA" --repo . --run' in run
    assert 'if [ "$rc" -eq 5 ]; then exit 0; fi' in run
    simulations = [item['sim'] for item in source['strategy']['matrix']['include']]
    assert 'hidden-optional-deps' in simulations and 'hidden-tree-sitter' in simulations
    assert any('duration-guard' in sim and 'tree-hygiene' in sim for sim in simulations)
    assert 'shuffle-a' in simulations and 'shuffle-b' in simulations


@pytest.mark.parametrize('file,name', [
    ('mypy-nightly.yml', 'mypy'), ('nightly.yml', 'cpp-query-regressions'),
    ('tests.yml', 'python-unit-tests-sca'), ('tests.yml', 'python-unit-tests-sandbox'),
    ('tests.yml', 'python-unit-tests-exploit-feasibility'),
])
def test_remaining_consumers_save_exact_fallback_before_checks(file, name):
    _, items = job_fields(file, name)
    restores = [(index, item) for index,item in enumerate(items) if item.get('uses') == './.github/actions/setup-venv']
    assert len(restores) == 1
    index, restore = restores[0]
    inputs = restore['with']
    assert inputs.get('save-on-rebuild') == 'true'
    if (file, name) == ('tests.yml', 'python-unit-tests-sca'):
        assert inputs.get('cache-key-prefix') == 'venv-grammars'
        assert inputs.get('uv-export-extra-args') == '--extra grammars'
    else:
        assert 'cache-key-prefix' not in inputs
        assert 'uv-export-extra-args' not in inputs
    assert 'install-method' not in inputs
    python = [i for i,item in enumerate(items) if isinstance(item.get('uses'), str) and item['uses'].startswith('actions/setup-python@')]
    assert len(python) == 1 and python[0] < index


def test_floor_canary_owns_its_inputs_and_keeps_fresh_install_and_same_test_subset():
    workflow = _workflow_source.load_mapping((ROOT / '.github/workflows/python-floor-canary.yml').read_text())
    assert set(workflow['on']['pull_request']['paths']) == {
        'pyproject.toml', 'uv.lock', 'uv.toml', '.github/workflows/python-floor-canary.yml',
        '.github/scripts/pytest_workers.py', '.github/actions/enable-userns/action.yml',
    }
    body, items = job_fields('python-floor-canary.yml', 'floor-canary')
    userns = [i for i,item in enumerate(items) if item.get('uses') == './.github/actions/enable-userns']
    checkout = [i for i,item in enumerate(items) if isinstance(item.get('uses'), str) and item['uses'].startswith('actions/checkout@')]
    assert len(userns) == len(checkout) == 1
    assert checkout[0] < userns[0] < items.index(named_step(body, 'Import smoke'))
    assert 'RAPTOR_ALLOW_DEGRADED_UNTRUSTED' not in json.dumps(body)
    install = named_step(body, 'Create venv from the lockfile on the floor interpreter')
    assert install.get('shell') == 'bash'
    assert 'uv export --locked --extra grammars --no-hashes | uv pip install -r -' in script(install)
    assert all(item.get('uses') != './.github/actions/setup-venv' for item in items)
    run = script(named_step(body, 'Fast test subset'))
    assert 'python .github/scripts/pytest_workers.py core/inventory core/dataflow' in run
    assert 'python -m pytest core/inventory core/dataflow -q -n "$workers" --dist loadfile' in run
    assert '-n auto' not in run
    assert 'python - <<' in script(named_step(body, 'Import smoke'))
    assert workflow['env'].get('PYTHON_VERSION') == '3.13'


@pytest.mark.parametrize('failure', ['', 'venv', 'export', 'pip'])
def test_floor_install_binds_setup_python_and_propagates_failures(tmp_path, failure):
    body = job('python-floor-canary.yml', 'floor-canary')
    command = script(named_step(body, 'Create venv from the lockfile on the floor interpreter'))
    tools = tmp_path / 'tools with spaces'
    tools.mkdir()
    (tools / 'python3').symlink_to(sys.executable)
    record = tmp_path / 'uv-arguments.jsonl'
    uv = tools / 'uv'
    uv.write_text(f'#!{sys.executable}\n' + textwrap.dedent('''\
        import json, os, pathlib, sys
        args = sys.argv[1:]
        payload = {"argv": args}
        if args[0] == "pip":
            payload["stdin"] = sys.stdin.read()
        with open(os.environ["UV_RECORD"], "a") as output:
            output.write(json.dumps(payload) + "\\n")
        if args[0] == os.environ["FAIL_STAGE"]:
            sys.exit(19)
        if args[0] == "venv":
            activate = pathlib.Path(args[-1]) / "bin/activate"
            activate.parent.mkdir(parents=True)
            activate.write_text(":\\n")
        elif args[0] == "export":
            print("floor-fixture==1.0")
            if "--extra" in args and args[args.index("--extra") + 1] == "grammars":
                print("floor-grammar-fixture==1.0")
    '''))
    uv.chmod(0o755)
    venv = tmp_path / 'environment with spaces'
    result = subprocess.run(
        ['/bin/bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', command],
        cwd=tmp_path,
        env=dict(os.environ, PATH=str(tools) + ':/usr/bin:/bin', VENV_PATH=str(venv),
                 UV_RECORD=str(record), FAIL_STAGE=failure),
        capture_output=True, text=True, timeout=10,
    )
    assert (result.returncode == 0) is (not failure), result.stdout + result.stderr
    calls = [json.loads(line) for line in record.read_text().splitlines()]
    assert calls[0]['argv'] == ['venv', '--python', str(tools / 'python3'), str(venv)]
    if not failure:
        by_command = {call['argv'][0]: call for call in calls}
        assert by_command['export']['argv'] == ['export', '--locked', '--extra', 'grammars', '--no-hashes']
        assert by_command['pip'] == {'argv': ['pip', 'install', '-r', '-'],
                                     'stdin': 'floor-fixture==1.0\nfloor-grammar-fixture==1.0\n'}


def test_mypy_remains_a_full_tree_type_check_after_restore():
    _, items = job_fields('mypy-nightly.yml', 'mypy')
    run, _, command = _run_owner(items, 'python .github/scripts/check_mypy_universe.py')
    assert 'source $VENV_PATH/bin/activate' in command
    restores = [index for index,item in enumerate(items) if item.get('uses') == './.github/actions/setup-venv']
    assert len(restores) == 1 and restores[0] < run


RUNTIME_CONSUMERS = [
    ('sca-pr-gate.yml', 'diff'), ('sca-compromise-check.yml', 'compromise-check'),
    ('typosquat-reaudit.yml', 'reaudit'),
]

CVSS_CONSUMERS = [
    ('sca-stress-sweep.yml', 'sweep', 'venv-runtime-cvss', '--no-dev --extra cvss'),
    ('refresh-sca-project-samples.yml', 'collect', 'venv-runtime-cvss', '--no-dev --extra cvss'),
    ('sca-self-bump.yml', 'self-bump', 'venv-cvss', '--extra cvss'),
]

INTERPRETER_CONSUMERS = RUNTIME_CONSUMERS + [(file, name) for file, name, _, _ in CVSS_CONSUMERS]


@pytest.mark.parametrize('file,name', RUNTIME_CONSUMERS)
def test_sca_consumers_share_only_the_runtime_profile(file, name):
    source, items = job_fields(file, name)
    restore = named_step(source, 'Restore or rebuild runtime venv')
    assert restore.get('uses') == './.github/actions/setup-venv'
    inputs = restore['with']
    assert inputs.get('cache-key-prefix') == 'venv-runtime'
    assert inputs.get('uv-export-extra-args') == '--no-dev'
    assert inputs.get('save-on-rebuild') == 'true'
    assert 'install-method' not in inputs  # Preserve locked export/install.
    assert all(not str(item.get('uses', '')).startswith('astral-sh/setup-uv@') for item in items)
    assert all('uv pip install' not in body for _,_,body in _run_bodies(items))
    workflow = _workflow_source.load_mapping((ROOT / '.github/workflows' / file).read_text())
    assert workflow['env'].get('VENV_PATH') == '.venv'
    expose = named_step(source, 'Expose runtime interpreter to subsequent steps')
    python = [i for i,item in enumerate(items) if isinstance(item.get('uses'), str) and item['uses'].startswith('actions/setup-python@')]
    assert len(python) == 1 and python[0] < items.index(restore) < items.index(expose)
    assert expose.get('shell') == 'bash'
    if file != 'typosquat-reaudit.yml':
        paths = set(workflow['on']['pull_request']['paths'])
        assert {'uv.toml', '.github/scripts/ci_cache_key.py'} <= paths
        if file == 'sca-compromise-check.yml':
            assert {'pyproject.toml', 'uv.lock', '.github/workflows/sca-compromise-check.yml',
                    '.github/actions/setup-venv/action.yml',
                    '.github/actions/enable-userns/action.yml'} <= paths
    else:
        assert 'pull_request' not in workflow['on']


@pytest.mark.parametrize('file,name', INTERPRETER_CONSUMERS)
@pytest.mark.parametrize('absolute', [False, True])
def test_sca_path_handoff_selects_the_restored_interpreter(tmp_path, file, name, absolute):
    source = job(file, name)
    command = script(named_step(source, 'Expose runtime interpreter to subsequent steps'))
    checkout = tmp_path / 'checkout with spaces'
    checkout.mkdir()
    environment = checkout / 'runtime environment'
    venv.EnvBuilder(with_pip=False, symlinks=True).create(environment)
    paths = tmp_path / 'github-path'
    paths.write_text('/earlier/tool/location\n')
    env = dict(os.environ, GITHUB_PATH=str(paths),
               VENV_PATH=str(environment) if absolute else environment.name)
    result = subprocess.run(
        ['/bin/bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', command],
        cwd=checkout, env=env, capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert paths.read_text().splitlines() == ['/earlier/tool/location', str(environment / 'bin')]
    # Model the runner applying GITHUB_PATH before the next step. Execute
    # both names used by the workflows and env-python script shebangs.
    for executable in ('python', 'python3'):
        child = subprocess.run(
            [executable, '-I', '-c', 'import sys; print(sys.prefix)'],
            cwd=checkout, env=dict(env, PATH=str(environment / 'bin') + os.pathsep + env['PATH']),
            capture_output=True, text=True, timeout=10,
        )
        assert child.returncode == 0, child.stdout + child.stderr
        assert Path(child.stdout.strip()) == environment


def test_runtime_cache_does_not_replace_the_compromise_or_reaudit_checks():
    compromise = job('sca-compromise-check.yml', 'compromise-check')
    step = named_step(compromise, 'Run compromise-detection harness')
    run = script(step)
    assert 'packages/sca/scripts/raptor-sca-compromise-check' in run
    assert 'test/data/sca-e2e/compromise-corpus' in run and '--no-offline' in run
    assert step['env'].get('_RAPTOR_TRUSTED') == '1'
    reaudit = job('typosquat-reaudit.yml', 'reaudit')
    run = script(named_step(reaudit, 'Re-audit reviewed-legit (mechanical, no LLM)'))
    assert 'python -m packages.sca.supply_chain.typosquat_audit --reaudit' in run
    named_step(reaudit, 'Open / update issue when entries are flagged')


@pytest.mark.parametrize('file,name,prefix,args', CVSS_CONSUMERS)
def test_cvss_jobs_cache_the_locked_extra_and_keep_dependency_groups(file, name, prefix, args):
    source, items = job_fields(file, name)
    restore = named_step(source, 'Restore or rebuild CVSS venv')
    assert restore.get('uses') == './.github/actions/setup-venv'
    inputs = restore['with']
    assert inputs.get('cache-key-prefix') == prefix
    assert inputs.get('uv-export-extra-args') == args
    assert inputs.get('save-on-rebuild') == 'true'
    assert 'install-method' not in inputs
    assert all(not str(item.get('uses', '')).startswith('astral-sh/setup-uv@') for item in items)
    commands = '\n'.join(body for _,_,body in _run_bodies(items))
    assert 'uv pip install' not in commands
    assert 'cvss==' not in commands
    expose = named_step(source, 'Expose runtime interpreter to subsequent steps')
    python = [i for i,item in enumerate(items) if isinstance(item.get('uses'), str) and item['uses'].startswith('actions/setup-python@')]
    assert len(python) == 1 and python[0] < items.index(restore) < items.index(expose)
    workflow = _workflow_source.load_mapping((ROOT / '.github/workflows' / file).read_text())
    assert workflow['env'].get('VENV_PATH') == '.venv'


def test_shuffled_nightly_uses_the_pr_fast_tripwire_lifecycle():
    source = job('nightly_shuffled.yml', 'shuffled-fast')
    pr = job('tests.yml', 'python-unit-tests-fast')
    start = 'Start LLM hostname tripwire'
    stop = 'Stop LLM hostname tripwire and check connections'
    assert script(named_step(source, start)) == script(named_step(pr, start))
    assert script(named_step(source, stop)) == script(named_step(pr, stop))
    assert named_step(source, stop).get('if') == 'always()'
    test = 'Shuffled default-tier tests (seed ${{ matrix.iteration }})'
    for name in (start, test, stop):
        step = named_step(source, name)
        assert step.get('continue-on-error', 'false') == 'false'
        if name != stop:
            assert 'if' not in step
    items = steps(source)
    assert items.index(named_step(source, start)) < items.index(named_step(source, test)) < items.index(named_step(source, stop))
    assert items.index(named_step(source, stop)) < items.index(named_step(source, 'Check default-tier skip count against its recorded budget'))
    cohort = named_step(source, 'Run pristine entry cohort')
    assert cohort.get('if') == '${{ !cancelled() }}'
    assert cohort.get('continue-on-error', 'false') == 'false'
    assert items.index(named_step(source, test)) < items.index(cohort) < items.index(named_step(source, stop))
    detector = named_step(source, 'Run process-isolated detector controls')
    assert detector.get('if') == '${{ !cancelled() }}'
    assert detector.get('continue-on-error', 'false') == 'false'
    assert items.index(named_step(source, test)) < items.index(detector) < items.index(cohort)


CORE_KEY_SELECTORS = (
    'core/security/tests/test_mac_key.py::TestFreshWrongLengthKey::test_fresh_stable_short_key_warns_after_poll',
    'core/security/tests/test_mac_key.py::TestFreshWrongLengthKey::test_fresh_empty_key_converges_on_winner',
    'core/security/tests/test_mac_key.py::TestCreationRace::test_persistent_wrong_length_warns_after_retries',
    'core/security/tests/test_mac_key.py::TestCreationRace::test_refused_read_mid_race_refuses',
    'core/security/tests/test_mac_key.py::TestCreationRace::test_race_loser_retries_through_empty_read',
    'core/security/tests/test_mac_key.py::TestKeyDirectoryPosture::test_existing_usable_key_reads_before_the_directory_gate',
    'core/security/tests/test_mac_key.py::TestKeyDirectoryPosture::test_symlinked_parent_directory_refuses_creation',
    'core/security/tests/test_mac_key.py::TestKeyDirectoryPosture::test_group_other_read_on_directory_is_tolerated',
)


PRISTINE_ENTRY_MODULES = (
    'core/security/tests/test_original_journal_execution_entry_controls.py',
    'core/security/tests/test_original_policy_wiring.py',
)

DETECTOR_SELECTORS = (
    'core/audit/tests/test_detector_cache.py::TestPerFilePartialInvalidation::test_only_the_changed_file_recomputes',
    'core/audit/tests/test_detector_cache.py::TestJoernPresence::test_joern_run_neither_serves_nor_wipes_the_condition_lane',
)


def _shuffled_guard_shell(tmp_path, command, *, fail_verb='', pytest_status=0,
                          cohort_status=0, cohort_variant='healthy',
                          detector_status=0, detector_variant='healthy'):
    """Execute the workflow shell with owned commands and no host changes."""
    # Execute the actual sourced selection file for the unchanged bulk body.
    raw_job = _workflow_source.load_mapping((ROOT / '.github/workflows/nightly_shuffled.yml').read_text())['jobs']['shuffled-fast']
    raw_run = named_step(raw_job, 'Shuffled default-tier tests (seed ${{ matrix.iteration }})')['run']
    if command == _workflow_source.bulk_selection_source(ROOT, raw_run):
        selection = tmp_path / '.github/scripts/shuffled_fast_deselections.sh'
        selection.parent.mkdir(parents=True)
        selection.write_bytes((ROOT / '.github/scripts/shuffled_fast_deselections.sh').read_bytes())
        command = raw_run
    bin_dir = tmp_path / '.venv/bin'
    bin_dir.mkdir(parents=True)
    trace = tmp_path / 'trace'
    trace.mkdir()
    runner = tmp_path / 'runner temp'
    runner.mkdir()
    (bin_dir / 'activate').write_text(f'export PATH="{bin_dir}:$PATH"\n')
    python = bin_dir / 'python'
    python.write_text(f'#!{sys.executable}\n' + textwrap.dedent('''
        import json, os, sys, time
        from pathlib import Path
        import xml.etree.ElementTree as ET
        args = sys.argv[1:]
        runner = Path(os.environ['RUNNER_TEMP'])
        selectors = json.loads(os.environ['KEY_SELECTORS'])
        modules = json.loads(os.environ['PRISTINE_MODULES'])
        cohort_variant = os.environ['COHORT_VARIANT']
        detectors = json.loads(os.environ['DETECTOR_SELECTORS'])
        detector_variant = os.environ['DETECTOR_VARIANT']
        detector_index = None
        index = None
        if args[:5] == ['-m', 'pytest', 'core', 'packages', 'engine']:
            verb = 'pytest'
        elif args[:3] == ['-m', 'pytest', '-n0'] and len(args) > 3 and args[3] in selectors:
            index = selectors.index(args[3]) + 1
            assert args == [
                '-m', 'pytest', '-n0', selectors[index - 1],
                '-p', 'core.testing.llm_tripwire',
                '--llm-tripwire-dir', str(runner / 'llm-tripwire' / ('core-key-' + str(index))),
                '--llm-tripwire-host-dir', str(runner / 'llm-hosts'),
                '-q', '--durations=25', '--tb=short',
                '--junitxml=' + str(runner / ('core-key-iter-2-' + str(index) + '.xml')),
            ], 'unexpected isolated pytest command'
            verb = 'key-pytest-' + str(index)
        elif (args[:4] == ['-m', 'pytest', '-p', 'core.testing.llm_tripwire']
              and len(args) > 2 and args[-2] in detectors):
            detector_index = detectors.index(args[-2])
            assert args == [
                '-m', 'pytest', '-p', 'core.testing.llm_tripwire',
                '--llm-tripwire-dir', str(runner / 'llm-tripwire'),
                '--llm-tripwire-host-dir', str(runner / 'llm-hosts'),
                '-n', '0', detectors[detector_index],
                '--junitxml=' + str(runner / ('pytest-detector-fresh-' + str(detector_index) + '.xml')),
            ], 'unexpected detector command'
            assert os.environ.get('RAPTOR_MAX_SESSION_SECONDS') == '300'
            verb = 'detector-pytest-' + str(detector_index)
        elif args[:4] == ['-m', 'pytest', '-p', 'core.testing.llm_tripwire']:
            assert args == [
                '-m', 'pytest', '-p', 'core.testing.llm_tripwire',
                '--llm-tripwire-dir', str(runner / 'llm-tripwire/pristine-entry'),
                '--llm-tripwire-host-dir', str(runner / 'llm-hosts'),
                '-n', '0', *modules,
                '--junitxml=' + str(runner / 'pytest-pristine-entry.xml'),
            ], 'unexpected pristine cohort command'
            assert os.environ.get('RAPTOR_MAX_TEST_SECONDS') == '10'
            assert os.environ.get('RAPTOR_MAX_SESSION_SECONDS') == '300'
            verb = 'pristine-pytest'
        elif args == ['-', str(runner), *modules]:
            verb = 'pristine-report'
        elif args == ['-', str(runner), *detectors]:
            verb = 'detector-report'
        elif args == ['-', str(runner), '2', *selectors]:
            verb = 'key-report'
        else:
            relative = 'core/testing/llm_hosts_tripwire.py'
            absolute = str(Path.cwd() / relative)
            commands = {
                'prepare': [relative, 'prepare', '--directory', str(runner / 'llm-hosts')],
                'serve': [absolute, 'serve', '--directory', str(runner / 'llm-hosts'), '--hosts-file', '/etc/hosts'],
                'wait': [relative, 'wait', '--directory', str(runner / 'llm-hosts')],
                'stop': [absolute, 'stop', '--directory', str(runner / 'llm-hosts')],
            }
            matches = [name for name, expected in commands.items() if args == expected]
            assert len(matches) == 1, 'unexpected owned command'
            verb = matches[0]
        trace = Path(os.environ['GUARD_TRACE'])
        entry = {
            'args': args, 'seed': os.environ.get('RAPTOR_RANDOMISE_TESTS'),
            'budget': os.environ.get('RAPTOR_MAX_SESSION_SECONDS'),
        }
        if verb == 'pristine-pytest' or detector_index is not None:
            entry['test_budget'] = os.environ.get('RAPTOR_MAX_TEST_SECONDS')
        (trace / (verb + '.json')).write_text(json.dumps(entry))
        if verb == 'pytest':
            raise SystemExit(int(os.environ['PYTEST_STATUS']))
        if detector_index is not None:
            module, owner, name = detectors[detector_index].split('::')
            report = ET.Element('testsuite', tests='1')
            if not (detector_variant == 'empty' and detector_index == 0):
                case = ET.SubElement(report, 'testcase',
                                     classname=module.removesuffix('.py').replace('/', '.') + '.' + owner,
                                     name=name)
                if detector_index == 0:
                    if detector_variant == 'skipped':
                        ET.SubElement(case, 'skipped')
                    elif detector_variant == 'duplicate':
                        ET.SubElement(report, 'testcase', classname=case.get('classname'), name=name)
                    elif detector_variant == 'foreign':
                        case.set('classname', 'owned.foreign')
            ET.ElementTree(report).write(
                runner / ('pytest-detector-fresh-' + str(detector_index) + '.xml'), encoding='unicode',
            )
            raise SystemExit(int(os.environ['DETECTOR_STATUS']))
        if verb == 'detector-report':
            pid = runner / 'pytest-detector-fresh-pids.txt'
            rows = pid.read_text().splitlines()
            if detector_variant == 'bad-pid':
                pid.write_text('not-a-pid\\n' + rows[1] + '\\n')
            elif detector_variant == 'same-pid':
                pid.write_text(rows[0] + '\\n' + rows[0] + '\\n')
            # Published stdlib validator over owned XML and fake-child PIDs.
            os.execv(sys.executable, [sys.executable, *args])
        if verb == 'pristine-pytest':
            report = ET.Element('testsuite', tests='15')
            if cohort_variant != 'empty':
                counts = (7, 8) if cohort_variant == 'wrong-count' else (6, 9)
                for module, count in zip(modules, counts, strict=True):
                    for number in range(count):
                        ET.SubElement(report, 'testcase',
                                      classname=module.removesuffix('.py').replace('/', '.'),
                                      name='owned-' + str(number))
                cases = list(report.iter('testcase'))
                if cohort_variant == 'skipped':
                    ET.SubElement(cases[0], 'skipped')
                elif cohort_variant == 'duplicate':
                    cases[-1].set('name', 'owned-0')
                elif cohort_variant == 'foreign':
                    cases[-1].set('classname', 'owned.foreign')
            ET.ElementTree(report).write(runner / 'pytest-pristine-entry.xml', encoding='unicode')
            raise SystemExit(int(os.environ['COHORT_STATUS']))
        if verb == 'pristine-report':
            pid = runner / 'pytest-pristine-entry-pid.txt'
            if cohort_variant == 'missing-pid':
                pid.unlink()
            elif cohort_variant == 'reused-pid':
                (runner / 'pytest-key-fresh-pids.txt').write_text(pid.read_text())
            # Execute only the unchanged workflow stdlib validator over owned evidence.
            os.execv(sys.executable, [sys.executable, *args])
        if index is not None:
            module, owner, name = selectors[index - 1].split('::')
            report = ET.Element('testsuite', tests='1')
            ET.SubElement(report, 'testcase', classname=module.removesuffix('.py').replace('/', '.') + '.' + owner, name=name)
            ET.ElementTree(report).write(runner / ('core-key-iter-2-' + str(index) + '.xml'), encoding='unicode')
            raise SystemExit(0)
        if verb == 'key-report':
            # Run the unchanged workflow's stdlib JUnit/PID validator from stdin.
            # Only this exact published selector/report argv reaches the exec.
            os.execv(sys.executable, [sys.executable, *args])
        directory = Path(args[args.index('--directory') + 1])
        if verb == os.environ['FAIL_VERB']:
            if verb == 'serve':
                (directory / 'failed').touch()
            raise SystemExit(1)
        if verb == 'prepare':
            directory.mkdir()
        elif verb == 'serve':
            (directory / 'ready').touch()
        elif verb == 'wait':
            deadline = time.monotonic() + 5
            while not (directory / 'ready').exists():
                if (directory / 'failed').exists():
                    raise SystemExit(1)
                assert time.monotonic() < deadline, 'fake server did not start'
                time.sleep(0.005)
        elif verb != 'stop':
            raise AssertionError('unexpected command: ' + verb)
    '''))
    python.chmod(0o755)
    sudo = bin_dir / 'sudo'
    sudo.write_text('#!/bin/sh\n[ "$1" = "$PWD/.venv/bin/python" ] || exit 73\nexec "$@"\n')
    sudo.chmod(0o755)
    rendered = command.replace('${{ github.run_id }}', '12345').replace('${{ matrix.iteration }}', '2')
    # Reap the owned fake background command even when the workflow shell fails.
    harness = "trap 'status=$?; wait; exit \"$status\"' EXIT\n" + rendered
    result = subprocess.run(
        ['/bin/bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', harness],
        cwd=tmp_path, capture_output=True, text=True, timeout=10,
        env=dict(os.environ, VENV_PATH='.venv', RUNNER_TEMP=str(runner),
                 PATH=str(bin_dir) + os.pathsep + os.environ.get('PATH', ''),
                 GUARD_TRACE=str(trace), FAIL_VERB=fail_verb, PYTEST_STATUS=str(pytest_status),
                 KEY_SELECTORS=json.dumps(CORE_KEY_SELECTORS),
                 PRISTINE_MODULES=json.dumps(PRISTINE_ENTRY_MODULES),
                 COHORT_STATUS=str(cohort_status), COHORT_VARIANT=cohort_variant,
                 DETECTOR_SELECTORS=json.dumps(DETECTOR_SELECTORS),
                 DETECTOR_STATUS=str(detector_status), DETECTOR_VARIANT=detector_variant),
    )
    calls = {path.stem: json.loads(path.read_text()) for path in trace.glob('*.json')}
    return result, calls, runner


@pytest.mark.parametrize('status', [0, 1, 2], ids=['success', 'test-or-guard-failure', 'interrupted'])
def test_shuffled_pytest_shell_keeps_guards_selection_and_exit_status(tmp_path, status):
    source = job('nightly_shuffled.yml', 'shuffled-fast')
    run = script(named_step(source, 'Shuffled default-tier tests (seed ${{ matrix.iteration }})'))
    result, calls, runner = _shuffled_guard_shell(tmp_path, run, pytest_status=status)
    assert result.returncode == status, result.stdout + result.stderr
    assert set(calls) == {'pytest', 'key-report'} | {f'key-pytest-{i}' for i in range(1, 9)}
    assert calls['pytest'] == {
        'args': ['-m', 'pytest', 'core', 'packages', 'engine',
                 '-p', 'core.testing.llm_tripwire',
                 '--llm-tripwire-dir', str(runner / 'llm-tripwire'),
                 '--llm-tripwire-host-dir', str(runner / 'llm-hosts'),
                 '-n', 'auto', '--dist', 'loadfile', '--no-loadscope-reorder',
                 *('--deselect=' + node for node in CORE_KEY_SELECTORS),
                 '--deselect=packages/fuzzing/tests/test_witness_adapter.py::test_round_trip_through_witness_store',
                 *('--deselect=' + node for node in DETECTOR_SELECTORS),
                 *('--deselect=' + module for module in PRISTINE_ENTRY_MODULES),
                 '--deselect=' + WITNESS_READER_MODULE,
                 '--deselect=' + NATIVE_ROUTE_CONTROL_MODULE,
                 *('--deselect=' + node for node in ORCHESTRATION_OWNER_SELECTORS),
                 *('--deselect=' + node for node in MODELS_CONFIGURATION_SELECTORS),
                 *('--deselect=' + node for node in METADATA_CAPACITY_SELECTORS),
                 *('--deselect=' + node for node in AUDIT_VERIFICATION_SELECTORS),
                 *('--deselect=' + node for node in WITNESS_WRITER_SELECTORS),
                 '-q', '--durations=25', '--tb=short',
                 '--junitxml=' + str(runner / 'fast-iter-2.xml')],
        'seed': '12345-2', 'budget': '2400',
    }
    for index, node in enumerate(CORE_KEY_SELECTORS, 1):
        assert calls[f'key-pytest-{index}'] == {
            'args': ['-m', 'pytest', '-n0', node, '-p', 'core.testing.llm_tripwire',
                     '--llm-tripwire-dir', str(runner / 'llm-tripwire' / f'core-key-{index}'),
                     '--llm-tripwire-host-dir', str(runner / 'llm-hosts'),
                     '-q', '--durations=25', '--tb=short',
                     '--junitxml=' + str(runner / f'core-key-iter-2-{index}.xml')],
            'seed': '12345-2', 'budget': '2400',
        }
    assert calls['key-report']['args'] == ['-', str(runner), '2', *CORE_KEY_SELECTORS]


@pytest.mark.parametrize('failure', ['', 'prepare', 'serve', 'wait'],
                         ids=['success', 'prepare-failure', 'serve-failure', 'wait-failure'])
def test_shuffled_tripwire_start_shell_reaches_readiness_or_fails(tmp_path, failure):
    source = job('nightly_shuffled.yml', 'shuffled-fast')
    run = script(named_step(source, 'Start LLM hostname tripwire'))
    result, calls, runner = _shuffled_guard_shell(tmp_path, run, fail_verb=failure)
    assert result.returncode == (1 if failure else 0), result.stdout + result.stderr
    assert set(calls) == ({'prepare'} if failure == 'prepare' else {'prepare', 'serve', 'wait'})
    assert calls['prepare']['args'] == [
        'core/testing/llm_hosts_tripwire.py', 'prepare', '--directory', str(runner / 'llm-hosts'),
    ]
    if failure != 'prepare':
        assert calls['serve']['args'] == [
            str(tmp_path / 'core/testing/llm_hosts_tripwire.py'), 'serve',
            '--directory', str(runner / 'llm-hosts'), '--hosts-file', '/etc/hosts',
        ]
        assert calls['wait']['args'] == [
            'core/testing/llm_hosts_tripwire.py', 'wait', '--directory', str(runner / 'llm-hosts'),
        ]


@pytest.mark.parametrize('failure', ['', 'stop'], ids=['clean', 'connections-detected'])
def test_shuffled_cleanup_shell_preserves_connection_verdict(tmp_path, failure):
    source = job('nightly_shuffled.yml', 'shuffled-fast')
    run = script(named_step(source, 'Stop LLM hostname tripwire and check connections'))
    result, calls, runner = _shuffled_guard_shell(tmp_path, run, fail_verb=failure)
    assert result.returncode == (1 if failure else 0), result.stdout + result.stderr
    assert set(calls) == {'stop'}
    assert calls['stop']['args'] == [
        str(tmp_path / 'core/testing/llm_hosts_tripwire.py'), 'stop',
        '--directory', str(runner / 'llm-hosts'),
    ]


def test_shuffled_nightly_retains_guard_evidence_with_existing_report():
    source = job('nightly_shuffled.yml', 'shuffled-fast')
    upload = named_step(source, 'Upload test results')
    assert upload.get('if') == 'always()'
    assert upload['with'].get('retention-days') == '14'
    assert set(upload['with']['path'].splitlines()) == {
        '${{ runner.temp }}/fast-iter-${{ matrix.iteration }}.xml',
        '${{ runner.temp }}/core-key-iter-${{ matrix.iteration }}-*.xml',
        '${{ runner.temp }}/core-key-iter-${{ matrix.iteration }}.pids.tsv',
        '${{ runner.temp }}/pytest-detector-fresh-*.xml',
        '${{ runner.temp }}/pytest-detector-fresh-pids.txt',
        '${{ runner.temp }}/pytest-pristine-entry.xml',
        '${{ runner.temp }}/pytest-pristine-entry-pid.txt',
        '${{ runner.temp }}/llm-tripwire/**/*.jsonl',
        '${{ runner.temp }}/llm-hosts/*.jsonl',
        '${{ runner.temp }}/llm-hosts/endpoints.json',
        '${{ runner.temp }}/llm-hosts/server.log',
    }
    # Each separately executed partition owns its narrow report upload.
    # Keep the original aggregate report and guard logs unchanged above.
    uploads = [item for item in steps(source)
               if str(item.get('uses', '')).startswith('actions/upload-artifact@')]
    expected_names = {
        'Upload test results',
        'Upload process-isolated witness reader results',
        'Upload process-isolated witness writer custody results',
        'Upload isolated original-route control results',
        'Upload process-isolated audit verification results',
        'Upload process-isolated orchestration metadata ownership results',
        'Upload process-isolated models configuration results',
        'Upload process-isolated metadata capacity results',
        'Upload process-isolated witness store results',
        'Upload process-isolated writer FIFO results',
        'Upload process-isolated resume terminal results',
        'Upload process-isolated journal index outage results',
        'Upload process-isolated journal checkpoint results',
        'Upload process-isolated journal slim results',
        'Upload process-isolated journal append results',
        'Upload process-isolated key metadata fixture results',
        'Upload process-isolated direct loader results',
        'Upload process-isolated frame preparation results',
        'Upload process-isolated binary inspection results',
        'Upload process-isolated structured cache thread results',
    }
    assert len(uploads) == len(expected_names)
    assert {item.get('name') for item in uploads} == expected_names
    partitions = (
        ('Upload process-isolated witness reader results', 'witness-fresh'),
        ('Upload process-isolated witness writer custody results', 'witness-writer-fresh'),
        ('Upload process-isolated audit verification results', 'dark-verify-fresh'),
        ('Upload process-isolated orchestration metadata ownership results', 'orchestration-owner-fresh'),
        ('Upload process-isolated models configuration results', 'models-config-fresh'),
        ('Upload process-isolated metadata capacity results', 'metadata-capacity-fresh'),
        ('Upload process-isolated witness store results', 'witness-store-fresh'),
        ('Upload process-isolated writer FIFO results', 'writer-fifo-fresh'),
        ('Upload process-isolated resume terminal results', 'resume-terminal-fresh'),
        ('Upload process-isolated journal index outage results', 'journal-index-outage-fresh'),
        ('Upload process-isolated journal checkpoint results', 'journal-checkpoint-fresh'),
        ('Upload process-isolated journal slim results', 'journal-slim-fresh'),
        ('Upload process-isolated journal append results', 'journal-append-fresh'),
        ('Upload process-isolated key metadata fixture results', 'key-metadata-fresh'),
        ('Upload process-isolated direct loader results', 'direct-loader-fresh'),
        ('Upload process-isolated frame preparation results', 'frame-preparation-fresh'),
        ('Upload process-isolated binary inspection results', 'binary-autodetect-fresh'),
        ('Upload process-isolated structured cache thread results', 'structured-cache-thread-fresh'),
    )
    isolated = named_step(source, 'Upload isolated original-route control results')
    assert isolated['uses'] == 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9'
    assert isolated['if'] == "${{ always() && steps.native_route_controls.outputs.selected == 'true' }}"
    assert 'continue-on-error' not in isolated
    assert isolated['with']['if-no-files-found'] == 'error'
    assert isolated['with']['retention-days'] == '7'
    assert isolated['with']['name'] == 'pytest-native-route-controls-${{ matrix.iteration }}'
    assert isolated['with']['path'].splitlines() == [
        '${{ runner.temp }}/pytest-native-route-controls.xml',
        '${{ runner.temp }}/pytest-native-route-controls-pid.txt',
    ]
    artifact_names = {upload['with']['name']}
    artifact_names.add(isolated['with']['name'])
    for label, prefix in partitions:
        retained = named_step(source, label)
        assert retained['uses'] == 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9'
        assert retained.get('if') == '${{ always() }}'
        assert 'continue-on-error' not in retained
        assert retained['with']['if-no-files-found'] == 'error'
        assert retained['with']['retention-days'] == '7'
        assert retained['with']['name'] == 'pytest-' + prefix + '-${{ matrix.iteration }}'
        assert retained['with']['name'] not in artifact_names
        artifact_names.add(retained['with']['name'])
        assert retained['with']['path'].splitlines() == [
            '${{ runner.temp }}/pytest-' + prefix + '-*.xml',
            '${{ runner.temp }}/pytest-' + prefix + '-pids.txt',
        ]




@pytest.mark.parametrize('variant,status,expected', [
    ('healthy', 0, 0), ('pytest-failure', 1, 1), ('interrupted', 2, 2),
    ('empty', 0, 1), ('skipped', 0, 1), ('duplicate', 0, 1),
    ('foreign', 0, 1), ('wrong-count', 0, 1),
    ('missing-pid', 0, 1), ('reused-pid', 0, 1),
])
def test_shuffled_pristine_cohort_requires_owned_complete_evidence(tmp_path, variant, status, expected):
    source = job('nightly_shuffled.yml', 'shuffled-fast')
    run = script(named_step(source, 'Run pristine entry cohort'))
    result, calls, runner = _shuffled_guard_shell(
        tmp_path, run, cohort_status=status, cohort_variant=variant,
    )
    assert result.returncode == expected, result.stdout + result.stderr
    assert set(calls) == {'pristine-pytest', 'pristine-report'}
    assert calls['pristine-pytest'] == {
        'args': ['-m', 'pytest', '-p', 'core.testing.llm_tripwire',
                 '--llm-tripwire-dir', str(runner / 'llm-tripwire/pristine-entry'),
                 '--llm-tripwire-host-dir', str(runner / 'llm-hosts'),
                 '-n', '0', *PRISTINE_ENTRY_MODULES,
                 '--junitxml=' + str(runner / 'pytest-pristine-entry.xml')],
        'seed': '12345-2', 'budget': '300', 'test_budget': '10',
    }
    assert calls['pristine-report']['args'] == ['-', str(runner), *PRISTINE_ENTRY_MODULES]
    if variant in {'healthy', 'pytest-failure', 'interrupted'}:
        assert (runner / 'pytest-pristine-entry-pid.txt').read_text().strip().isdecimal()


@pytest.mark.parametrize("variant", [
    "one-installer", "four-installers", "wrong-pin", "missing-cache-input",
    "no-installers", "lookalike-file", "lookalike-directory",
])
def test_semgrep_installer_contract_has_no_population_quota(tmp_path, monkeypatch, variant):
    workflows = tmp_path / ".github/workflows"
    workflows.mkdir(parents=True)
    donor = job("nightly-self-test.yml", "self-test")
    if variant in ("four-installers", "wrong-pin", "missing-cache-input"):
        for name in {name for name, _ in CONSUMERS}:
            (workflows / name).write_bytes((ROOT / ".github/workflows" / name).read_bytes())
        if variant == "wrong-pin":
            for item in steps(donor):
                if 'run' in item:
                    item['run'] = item['run'].replace('"$(cat ' + PIN + ')"', '"semgrep==9.9.9"')
        elif variant == "missing-cache-input":
            setup = pinned_action_step(donor, 'astral-sh/setup-uv')
            setup['with']['cache-dependency-glob'] = '\n'.join(line for line in setup['with']['cache-dependency-glob'].splitlines() if line != PIN)
        path = workflows / "nightly-self-test.yml"
        source = _workflow_source.load_mapping(path.read_text())
        source['jobs']['extra-semgrep'] = donor
        path.write_text(json.dumps(source))
    else:
        source = {'jobs': {'owned-semgrep': donor}}
        if variant == "no-installers":
            source = {'jobs': {'unrelated': {'steps': [{'run': 'echo owned'}]}}}
        (workflows / "owned.yml").write_text(json.dumps(source))
        if variant == "lookalike-file":
            (workflows / "ignored.yoml").write_text("not a workflow")
        elif variant == "lookalike-directory":
            (workflows / "ignored.yaml").mkdir()
    monkeypatch.setitem(globals(), "ROOT", tmp_path)
    if variant in ("wrong-pin", "missing-cache-input", "no-installers"):
        with pytest.raises(AssertionError):
            test_all_semgrep_installers_use_the_pin_and_include_it_in_download_cache_inputs()
    else:
        test_all_semgrep_installers_use_the_pin_and_include_it_in_download_cache_inputs()


@pytest.mark.parametrize('variant,accepted', [
    ('original-title', True), ('renamed-title', True), ('unnamed', True),
    ('quoted-ref', True), ('wrong-action', False), ('tag-ref', False),
    ('ambiguous-action', False), ('missing-input', False), ('missing-action', False),
])
def test_semgrep_cache_guard_uses_action_owner_not_display_label(tmp_path, monkeypatch, variant, accepted):
    reference = 'astral-sh/setup-uv@' + 'a' * 40
    if variant == 'wrong-action':
        reference = 'actions/setup-python@' + 'a' * 40
    elif variant == 'tag-ref':
        reference = 'astral-sh/setup-uv@v10'
    elif variant == 'quoted-ref':
        reference = repr(reference)
    title = 'Prepare tool download cache' if variant == 'renamed-title' else 'Install uv'
    setup = ('      - uses: ' + reference + '\n' if variant == 'unnamed'
             else '      - name: ' + title + '\n        uses: ' + reference + '\n')
    dependencies = ['uv.lock', 'pyproject.toml', 'uv.toml', PIN]
    if variant == 'missing-input':
        dependencies.remove('uv.toml')
    setup += '        with:\n          cache-dependency-glob: |\n' + ''.join('            ' + name + '\n' for name in dependencies)
    if variant == 'missing-action':
        setup = ''
    elif variant == 'ambiguous-action':
        setup += '      - name: Later uv setup\n        uses: astral-sh/setup-uv@v10\n'
    install = ('      - name: Install standalone Semgrep\n        run: |\n'
               '          uv tool install "$(cat ' + PIN + ')"\n')
    workflow = tmp_path / '.github/workflows/owned.yml'
    workflow.parent.mkdir(parents=True)
    workflow.write_text('jobs:\n  owned:\n    steps:\n' + setup + install)
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    if accepted:
        test_all_semgrep_installers_use_the_pin_and_include_it_in_download_cache_inputs()
    else:
        with pytest.raises(AssertionError):
            test_all_semgrep_installers_use_the_pin_and_include_it_in_download_cache_inputs()


@pytest.mark.parametrize('variant,accepted', [
    ('flow-jobs', True), ('renamed-label', True), ('unrelated-flow-workflow', True),
    ('run-env-decoy', False), ('missing-cache-pin', False),
    ('mutable-setup-ref', False), ('duplicate-setup', False), ('inline-version', False),
])
def test_owned_semgrep_census_reads_actual_installer_and_cache_fields(tmp_path, monkeypatch, variant, accepted):
    import json
    setup = {'name': 'Owned setup', 'uses': 'astral-sh/setup-uv@' + 'a' * 40,
             'with': {'cache-dependency-glob': 'uv.lock\npyproject.toml\nuv.toml\n.github/scripts/semgrep-cli.txt'}}
    install = {'name': 'Owned install', 'run': 'uv tool install --python "$(command -v python3)" "$(cat .github/scripts/semgrep-cli.txt)"'}
    items = [setup, install]
    if variant == 'renamed-label':
        setup['name'] = 'Display only'
        install['name'] = 'Display only'
    elif variant == 'run-env-decoy':
        install['env'] = {'EXAMPLE': install.pop('run')}
    elif variant == 'missing-cache-pin':
        setup['with']['cache-dependency-glob'] = 'uv.lock\npyproject.toml\nuv.toml'
    elif variant == 'mutable-setup-ref':
        setup['uses'] = 'astral-sh/setup-uv@main'
    elif variant == 'duplicate-setup':
        items.append(dict(setup))
    elif variant == 'inline-version':
        install['run'] += ' semgrep==1.2.3'
    workflows = tmp_path / '.github/workflows'
    workflows.mkdir(parents=True)
    source = {'jobs': {'owned': {'steps': items}}}
    # Block layout is retained for controls aimed at fields, so their original
    # failure is not masked by the separate flow-jobs witness.
    if variant == 'flow-jobs':
        text = json.dumps(source)
    else:
        text = 'jobs:\n  owned:\n    steps:\n'
        for item in items:
            text += '      - name: ' + item['name'] + '\n'
            for key, value in item.items():
                if key == 'name':
                    continue
                if isinstance(value, dict):
                    text += '        ' + key + ':\n'
                    for field, literal in value.items():
                        text += '          ' + field + ': |\n' + ''.join('            ' + line + '\n' for line in literal.splitlines())
                else:
                    text += '        ' + key + ': ' + value + '\n'
    (workflows / 'owned.yml').write_text(text)
    if variant == 'unrelated-flow-workflow':
        (workflows / 'unrelated.yml').write_text(json.dumps({'jobs': {'other': {'steps': [{'run': 'echo owned'}]}}}))
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    if accepted:
        test_all_semgrep_installers_use_the_pin_and_include_it_in_download_cache_inputs()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            test_all_semgrep_installers_use_the_pin_and_include_it_in_download_cache_inputs()


@pytest.mark.parametrize('variant,accepted', [
    ('flow-jobs', True), ('renamed-label', True), ('save-env-decoy', False),
    ('extra-env-example', True), ('command-env-example', True),
    ('producer-env-decoy', False), ('duplicate-restore', False),
    ('wrong-profile', False), ('reversed-setup', False),
])
def test_owned_scheduled_venv_policy_reads_actual_action_and_inputs(tmp_path, monkeypatch, variant, accepted):
    setup = {'name': 'Owned Python', 'uses': 'actions/setup-python@' + 'a' * 40}
    restore = {'name': 'Restore or rebuild venv', 'uses': './.github/actions/setup-venv',
               'with': {'save-on-rebuild': 'true'}}
    owner = {'steps': [setup, restore]}
    if variant == 'renamed-label':
        restore['name'] = 'Display only'
    elif variant == 'save-env-decoy':
        restore['env'] = {'save-on-rebuild': restore['with'].pop('save-on-rebuild')}
    elif variant == 'extra-env-example':
        restore['env'] = {'uv-export-extra-args': '--example'}
    elif variant == 'command-env-example':
        owner['env'] = {'EXAMPLE': 'uv venv'}
    elif variant == 'producer-env-decoy':
        owner['steps'].pop(0)
        owner['env'] = {'EXAMPLE': setup['uses']}
    elif variant == 'duplicate-restore':
        owner['steps'].append(dict(restore, name='Additional restore'))
    elif variant == 'wrong-profile':
        restore['with']['uv-export-extra-args'] = '--no-dev'
    elif variant == 'reversed-setup':
        owner['steps'].reverse()
    source = {'jobs': {'self-test': owner}}
    if variant == 'flow-jobs':
        text = json.dumps(source)
    else:
        text = 'jobs:\n  self-test:\n'
        if 'env' in owner:
            text += '    env:\n' + ''.join('      ' + key + ': ' + value + '\n' for key,value in owner['env'].items())
        text += '    steps:\n'
        for item in owner['steps']:
            text += '      - name: ' + item['name'] + '\n'
            for key,value in item.items():
                if key == 'name':
                    continue
                if isinstance(value, dict):
                    text += '        ' + key + ':\n'
                    for field,literal in value.items():
                        text += '          ' + field + ': ' + ("'true'" if literal == 'true' else literal) + '\n'
                else:
                    text += '        ' + key + ': ' + value + '\n'
    path = tmp_path / '.github/workflows/nightly-self-test.yml'
    path.parent.mkdir(parents=True)
    path.write_text(text)
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    if accepted:
        test_scheduled_jobs_use_shared_exact_venv_and_save_successful_rebuilds('nightly-self-test.yml', 'self-test')
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            test_scheduled_jobs_use_shared_exact_venv_and_save_successful_rebuilds('nightly-self-test.yml', 'self-test')


@pytest.mark.parametrize('variant,accepted', [
    ('original-block', True), ('flow-jobs', True), ('renamed-labels', True),
    ('canary-run-env-decoy', False), ('canary-action-env-decoy', False),
    ('selftest-condition-env-decoy', False), ('selftest-order', False),
    ('mypy-cache-action-env-decoy', False), ('corpus-refusal-comment', False),
    ('warm-env-example', True),
])
def test_owned_scheduled_job_policies_use_action_and_command_fields(tmp_path, monkeypatch, variant, accepted):
    files = ['ubuntu26-canary.yml', 'nightly-self-test.yml', 'weekly_corpus.yml', 'mypy-nightly.yml']
    originals = {name: (ROOT / '.github/workflows' / name).read_text() for name in files}
    sources = {name: _workflow_source.load_mapping(text) for name,text in originals.items()}
    def run_item(file, name, marker):
        matches = [item for item in sources[file]['jobs'][name]['steps']
                   if isinstance(item.get('run'), str) and marker in item['run']]
        assert len(matches) == 1
        return matches[0]
    def action_item(file, name, action):
        matches = [item for item in sources[file]['jobs'][name]['steps'] if item.get('uses') == action]
        assert len(matches) == 1
        return matches[0]
    if variant == 'renamed-labels':
        for source in sources.values():
            for owner in source['jobs'].values():
                for item in owner.get('steps', []):
                    if 'name' in item:
                        item['name'] = 'Display only'
    elif variant == 'canary-run-env-decoy':
        item = run_item('ubuntu26-canary.yml', 'sandbox-canary', 'SXV_LANE=u26-stock')
        item['env'] = {'EXAMPLE': item.pop('run')}
    elif variant == 'canary-action-env-decoy':
        item = action_item('ubuntu26-canary.yml', 'sandbox-canary', './.github/actions/enable-userns')
        item['env'] = {'EXAMPLE': item.pop('uses')}
    elif variant == 'selftest-condition-env-decoy':
        item = run_item('nightly-self-test.yml', 'self-test', 'command -v r2')
        item.setdefault('env', {})['EXAMPLE'] = item['if']
        item['if'] = 'false'
    elif variant == 'selftest-order':
        items = sources['nightly-self-test.yml']['jobs']['self-test']['steps']
        first = items.index(run_item('nightly-self-test.yml', 'self-test', 'python libexec/raptor-self-test'))
        second = items.index(run_item('nightly-self-test.yml', 'self-test', 'command -v r2'))
        items[first],items[second] = items[second],items[first]
    elif variant == 'mypy-cache-action-env-decoy':
        item = action_item('mypy-nightly.yml', 'mypy', './.github/actions/setup-venv')
        item['env'] = {'EXAMPLE': item.pop('uses')}
    elif variant == 'corpus-refusal-comment':
        item = run_item('weekly_corpus.yml', 'corpus-drivers', 'executed = tests - skipped')
        item['run'] = '\n'.join('# ' + line for line in item['run'].splitlines())
    elif variant == 'warm-env-example':
        sources['mypy-nightly.yml']['jobs']['mypy'].setdefault('env', {})['EXAMPLE'] = 'uv sync; uv run; astral-sh/setup-uv@review-only'
    directory = tmp_path / '.github/workflows'
    directory.mkdir(parents=True)
    for name in files:
        (directory / name).write_text(originals[name] if variant == 'original-block' else json.dumps(sources[name]))
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    def verify_fields():
        test_canary_still_probes_and_asserts_the_real_host_before_cache_restore()
        test_selftest_still_runs_the_full_tier_zero_and_refuses_missing_toolchains()
        test_corpus_job_keeps_real_drivers_and_toolchain_skip_refusal()
        test_mypy_remains_a_full_tree_type_check_after_restore()
        test_warm_venv_callers_do_not_restore_an_unused_uv_download_cache('mypy-nightly.yml', 'mypy')
    if accepted:
        verify_fields()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError, IndexError)):
            verify_fields()


@pytest.mark.parametrize('variant,accepted', [
    ('block', True), ('flow', True), ('quoted-run', True), ('aliases', True),
    ('mutable-action', False), ('duplicate-action', False),
    ('run-env-decoy', False), ('duplicate-command', False),
])
def test_owned_scheduled_readers_decode_fields_without_executing_them(tmp_path, monkeypatch, variant, accepted):
    ref = 'astral-sh/setup-uv@' + 'a' * 40
    program = 'printf owned > NEVER-EXECUTE'
    setup = {'name': 'Tool', 'uses': ref}
    command = {'name': 'Command', 'run': program}
    items = [setup, command]
    if variant == 'mutable-action':
        setup['uses'] = 'astral-sh/setup-uv@main'
    elif variant == 'duplicate-action':
        items.append(dict(setup))
    elif variant == 'run-env-decoy':
        command['env'] = {'EXAMPLE': command.pop('run')}
    elif variant == 'duplicate-command':
        items.append(dict(command))
    if variant == 'flow':
        text = json.dumps({'jobs': {'owned': {'steps': items}}})
    elif variant == 'aliases':
        text = ('action: &action ' + ref + '\nprogram: &program ' + json.dumps(program)
                + '\njobs:\n  owned:\n    steps:\n      - name: Tool\n        uses: *action\n'
                + '      - name: Command\n        run: *program\n')
    else:
        text = 'name: Owned\njobs:\n  owned:\n    steps:\n'
        for item in items:
            text += '      - name: ' + item['name'] + '\n'
            for key, value in item.items():
                if key == 'name':
                    continue
                if isinstance(value, dict):
                    text += '        env: ' + json.dumps(value) + '\n'
                else:
                    literal = json.dumps(value) if variant == 'quoted-run' and key == 'run' else value
                    text += '        ' + key + ': ' + literal + '\n'
    workflow = tmp_path / '.github/workflows/owned.yml'
    workflow.parent.mkdir(parents=True)
    workflow.write_text(text)
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    def read():
        owner = job('owned.yml', 'owned')
        pinned_action_step(owner, 'astral-sh/setup-uv')
        return script(named_step(owner, 'Command')).strip()
    if accepted:
        assert read() == program
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            read()
    assert not (tmp_path / 'NEVER-EXECUTE').exists()


@pytest.mark.parametrize('variant', [
    'missing-reader', 'duplicate-name', 'success-only-upload',
    'missing-pid', 'broad-glob', 'unpinned-upload',
])
def test_shuffled_standalone_witness_uploads_refuse_missing_or_broad_evidence(monkeypatch, variant):
    source = json.loads(json.dumps(job('nightly_shuffled.yml', 'shuffled-fast')))
    reader = named_step(source, 'Upload process-isolated witness reader results')
    writer = named_step(source, 'Upload process-isolated witness writer custody results')
    if variant == 'missing-reader':
        source['steps'].remove(reader)
    elif variant == 'duplicate-name':
        writer['name'] = reader['name']
    elif variant == 'success-only-upload':
        writer['if'] = 'success()'
    elif variant == 'missing-pid':
        writer['with']['path'] = '${{ runner.temp }}/pytest-witness-writer-fresh-*.xml'
    elif variant == 'broad-glob':
        writer['with']['path'] = '${{ runner.temp }}/*.xml'
    else:
        writer['uses'] = 'actions/upload-artifact@main'
    monkeypatch.setitem(globals(), 'job', lambda *_: source)
    with pytest.raises(AssertionError):
        test_shuffled_nightly_retains_guard_evidence_with_existing_report()


_ACTION = Path(__file__).resolve().parents[1] / "actions/setup-venv/action.yml"


def _steps():
    # Flat block-style steps, including unnamed ones. Preserve the display
    # label for existing flow tests and expose every first scalar to _field.
    result = []
    for part in re.split(r"(?m)^    - ", _ACTION.read_text())[1:]:
        lines = part.splitlines()
        label = lines[0].removeprefix("name: ") if lines[0].startswith("name: ") else ""
        result.append([label, "      " + lines[0], *lines[1:]])
    return result



def _field(lines, key, indent=6):
    prefix = " " * indent + key + ":"
    for index, line in enumerate(lines):
        if not line.startswith(prefix):
            continue
        value = line[len(prefix):].strip()
        if value != ">-":
            return value
        folded = []
        for continuation in lines[index + 1:]:
            if not continuation.strip() or continuation.lstrip().startswith("#"):
                continue
            if len(continuation) - len(continuation.lstrip()) <= indent:
                break
            folded.append(continuation.strip())
        return " ".join(folded)
    return ""



@pytest.mark.parametrize('extras,expected_extras', [('--extra grammars', ['--extra', 'grammars']), ('--no-dev', ['--no-dev']),
                                                   ('--no-dev --extra cvss', ['--no-dev', '--extra', 'cvss']),
                                                   ('--extra cvss', ['--extra', 'cvss']),
                                                   ('--extra binary --group sandbox-wrappers', ['--extra', 'binary', '--group', 'sandbox-wrappers'])])
@pytest.mark.parametrize('method', ['export', 'sync'])
@pytest.mark.parametrize('status', [0, 23])
def test_native_rebuild_keeps_method_extras_active_env_and_failure_status(tmp_path, method, status, extras, expected_extras):
    import json
    import os
    import subprocess
    import sys
    import textwrap

    rebuild = next(lines for lines in _steps() if lines[0].startswith('Rebuild venv ('))
    link_mode = _field(rebuild, 'UV_LINK_MODE', indent=8)
    assert link_mode == 'copy'
    start = rebuild.index('      run: |')
    script = textwrap.dedent('\n'.join(rebuild[start + 1:]))
    tools = tmp_path / 'tools with spaces'
    tools.mkdir()
    (tools / 'python3').symlink_to(sys.executable)
    uv = tools / 'uv'
    uv.write_text(f'''#!{sys.executable}
import json, os, pathlib, shlex, sys
args = sys.argv[1:]
with pathlib.Path(os.environ['UV_RECORD']).open('a') as record:
    record.write(json.dumps({{'args': args, 'active': os.environ.get('VIRTUAL_ENV'), 'link_mode': os.environ.get('UV_LINK_MODE')}}) + '\\n')
if args[0] == 'venv':
    target = pathlib.Path(args[-1])
    (target / 'bin').mkdir(parents=True)
    (target / 'bin/activate').write_text('export VIRTUAL_ENV=' + shlex.quote(str(target)) + '\\n')
elif args[0] == 'export':
    print('pytest==9.1.1')
    raise SystemExit(int(os.environ['INSTALL_EXIT']))
elif args[0] == 'sync':
    raise SystemExit(int(os.environ['INSTALL_EXIT']))
else:
    assert args == ['pip', 'install', '-r', '-']
    assert sys.stdin.read().strip() == 'pytest==9.1.1'
''')
    uv.chmod(0o755)
    venv = tmp_path / 'project environment'
    record = tmp_path / 'uv-record.jsonl'
    env = dict(os.environ, PATH=str(tools) + ':/usr/bin:/bin', VENV_PATH=str(venv),
               VENV_CACHE_INSTALL_METHOD=method, UV_EXPORT_EXTRA_ARGS=extras,
               UV_RECORD=str(record), INSTALL_EXIT=str(status), UV_LINK_MODE='hardlink')
    env['UV_LINK_MODE'] = link_mode
    env.pop('VIRTUAL_ENV', None)
    result = subprocess.run(
        ['/bin/bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', script],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == status, result.stdout + result.stderr
    calls = [json.loads(line) for line in record.read_text().splitlines()]
    assert calls[0] == {'args': ['venv', '--clear', '--python', str(tools / 'python3'), str(venv)],
                        'active': None, 'link_mode': 'copy'}
    assert all(call['active'] == str(venv) for call in calls[1:])
    assert all(call['link_mode'] == 'copy' for call in calls)
    if method == 'sync':
        assert [call['args'] for call in calls[1:]] == [
            ['sync', '--locked', '--active', *expected_extras],
        ]
    else:
        assert sorted(call['args'] for call in calls[1:]) == sorted([
            ['export', '--locked', '--no-hashes', *expected_extras],
            ['pip', 'install', '-r', '-'],
        ])



def test_native_permission_repair_handles_a_venv_path_with_spaces(tmp_path):
    import os
    import subprocess
    import sys
    import textwrap

    repair = next(lines for lines in _steps() if lines[0] == 'Restore venv permissions and fix symlinks')
    start = repair.index('      run: |')
    script = textwrap.dedent('\n'.join(repair[start + 1:]))
    venv = tmp_path / 'project environment'
    binary = venv / 'bin'
    binary.mkdir(parents=True)
    tool = binary / 'owned-console'
    tool.write_text('#!/bin/sh\nexit 0\n')
    tool.chmod(0o600)
    (binary / 'python').symlink_to('/owned/missing-interpreter')
    tools = tmp_path / 'tools with spaces'
    tools.mkdir()
    (tools / 'python3').symlink_to(sys.executable)
    result = subprocess.run(
        ['/bin/bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', script],
        cwd=tmp_path, env=dict(os.environ, PATH=str(tools) + ':/usr/bin:/bin', VENV_PATH=str(venv)),
        capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    for name in ['python', 'python3', f'python{sys.version_info.major}.{sys.version_info.minor}']:
        assert (binary / name).resolve() == Path(sys.executable).resolve()
    assert tool.stat().st_mode & 0o111 == 0o111



WORKFLOW = ROOT / ".github/workflows/refit-sca-calibration.yml"


def refit_step_script() -> str:
    text = WORKFLOW.read_text()
    step = text.split("      - name: Refit + apply\n", 1)[1].split(
        "      - name: ", 1)[0]
    return textwrap.dedent(step.split("        run: |\n", 1)[1])



def run_step(tmp_path: Path, tool_exit: int) -> subprocess.CompletedProcess:
    tool = tmp_path / "packages/sca/scripts/refit-calibration"
    tool.parent.mkdir(parents=True, exist_ok=True)
    tool.write_text(f"#!{sys.executable}\nraise SystemExit({tool_exit})\n")
    tool.chmod(0o700)
    return subprocess.run(
        ["/bin/bash", "--noprofile", "--norc", "-eo", "pipefail", "-c",
         refit_step_script()],
        cwd=tmp_path, capture_output=True, text=True,
        env=dict(os.environ), timeout=10,
    )



@pytest.mark.parametrize("code", [0, 1, 2])
def test_documented_outcomes_keep_the_run_green(tmp_path, code):
    result = run_step(tmp_path, code)
    assert result.returncode == 0, result.stderr
    assert f"refit exit: {code}" in result.stdout



@pytest.mark.parametrize("code", [3, 126, 127, 137, 139])
def test_out_of_contract_exit_codes_fail_the_run(tmp_path, code):
    result = run_step(tmp_path, code)
    assert result.returncode != 0



def test_missing_tool_fails_the_run(tmp_path):
    # 127 for real: no stub at all.
    (tmp_path / "packages/sca/scripts").mkdir(parents=True)
    result = subprocess.run(
        ["/bin/bash", "--noprofile", "--norc", "-eo", "pipefail", "-c",
         refit_step_script()],
        cwd=tmp_path, capture_output=True, text=True,
        env=dict(os.environ), timeout=10,
    )
    assert result.returncode != 0



SCRIPTS = ROOT / '.github/scripts'
with patch.object(sys, 'path', [str(SCRIPTS), *sys.path]):
    spec = importlib.util.spec_from_file_location('ruff_scope_under_test', SCRIPTS / 'ruff_scope.py')
    if spec is None or spec.loader is None:
        raise ImportError('Ruff scope helper has no source loader')
    scope = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scope)


@pytest.fixture
def repo(tmp_path):
    (tmp_path / 'pyproject.toml').write_text('''[dependency-groups]
lint = ["ruff==0.15.12"]
[tool.ruff]
target-version = "py312"
''')
    return tmp_path



def write(repo, name, text='value = 1\n'):
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return name



@pytest.mark.parametrize('event', ['pull_request', 'push', 'merge_group'])
def test_cli_uses_current_event_base_and_small_boolean_output(repo, monkeypatch, event):
    monkeypatch.chdir(repo)
    monkeypatch.setenv('EVENT', event)
    monkeypatch.setenv('BASE_SHA', 'b' * 40)
    output = repo / 'output'
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    observed = []

    def changed(root, base):
        observed.append((root, base))
        return [write(repo, 'notes.txt')]

    monkeypatch.setattr(scope, 'changed_paths', changed)
    monkeypatch.setattr(scope, 'tracked_configs', lambda _: ['pyproject.toml'])
    assert scope.main([]) == 0
    assert observed == [(repo, 'b' * 40)]
    assert output.read_text() == 'ruff_run=false\n'



@pytest.mark.parametrize('event', ['schedule', 'workflow_dispatch', 'unexpected'])
def test_deliberate_and_unknown_events_run_full_tree(repo, monkeypatch, event):
    monkeypatch.chdir(repo)
    monkeypatch.setenv('EVENT', event)
    monkeypatch.setenv('GITHUB_OUTPUT', str(repo / 'output'))
    monkeypatch.setattr(scope, 'changed_paths', lambda *_: pytest.fail('full run asked for a diff'))
    monkeypatch.setattr(scope, 'tracked_configs', lambda _: ['pyproject.toml'])
    files = repo / 'files.nul'
    assert scope.main(['--files-out', str(files)]) == 0
    assert files.read_bytes() == b'./.\0'
    assert (repo / 'output').read_text() == 'ruff_run=true\n'



def test_filename_handoff_preserves_whitespace_options_and_argfile_markers(repo, monkeypatch):
    names = ['with spaces.py', 'with\nnewline.py', '-options.py', '@arguments.py']
    for name in names:
        write(repo, name)
    monkeypatch.chdir(repo)
    monkeypatch.setenv('EVENT', 'pull_request')
    monkeypatch.setenv('GITHUB_OUTPUT', str(repo / 'output'))
    monkeypatch.setattr(scope, 'changed_paths', lambda *_: names)
    monkeypatch.setattr(scope, 'tracked_configs', lambda _: ['pyproject.toml'])
    files = repo / 'files.nul'
    assert scope.main(['--files-out', str(files)]) == 0
    assert files.read_bytes().split(b'\0')[:-1] == [('./' + name).encode() for name in sorted(names)]
    assert (repo / 'output').read_text() == 'ruff_run=true\n'



def test_config_inventory_keeps_nul_delimited_paths_and_bounded_git_call(repo, monkeypatch):
    calls = []

    def execute(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(stdout=b'pyproject.toml\0nested dir/pyproject.toml\0')

    monkeypatch.setattr(scope, 'subprocess', SimpleNamespace(run=execute, SubprocessError=subprocess.SubprocessError))
    assert scope.tracked_configs(repo) == ['pyproject.toml', 'nested dir/pyproject.toml']
    assert calls == [(['git', 'ls-files', '-z', '--', '*.toml'],
                      dict(cwd=repo, capture_output=True, check=True, timeout=10))]



def test_git_inventory_failure_remains_unknown(repo, monkeypatch):
    def fail(*args, **kwargs):
        raise OSError('owned git failure')

    monkeypatch.setattr(scope, 'subprocess', SimpleNamespace(run=fail, SubprocessError=subprocess.SubprocessError))
    assert scope.tracked_configs(repo) is None



@pytest.mark.slow
@pytest.mark.skipif(sys.platform != 'linux', reason='the lint workflow uses Ubuntu xargs')
@pytest.mark.parametrize('lint_code', [0, 1])
def test_real_workflow_command_bounds_large_argv_and_preserves_failure(tmp_path, lint_code):
    if shutil.which('xargs') is None:
        pytest.skip('xargs is required by this workflow integration test')
    binary = tmp_path / 'bin'
    binary.mkdir()
    records = tmp_path / 'calls.jsonl'
    spy = binary / 'ruff'
    spy.write_text('#!' + sys.executable + '\n' + """import json, os, sys
with open(os.environ['OWNED_RUFF_RECORDS'], 'a') as output:
    output.write(json.dumps(sys.argv[1:]) + '\\n')
raise SystemExit(int(os.environ['OWNED_RUFF_CODE']))
""")
    spy.chmod(0o700)
    names = ['./with spaces.py', './with\nnewline.py', './-options.py', './@arguments.py']
    names += ['./' + 'long-directory-name/' * 8 + str(index) + '.py' for index in range(4000)]
    payload = b''.join(name.encode() + b'\0' for name in names)
    assert len(payload) > 512 * 1024
    (tmp_path / 'ruff-files.nul').write_bytes(payload)
    workflow = (SCRIPTS.parent / 'workflows/lint.yml').read_text()
    command = next(line.strip() for line in workflow.splitlines() if line.strip().startswith('xargs '))
    env = dict(os.environ, PATH=str(binary) + os.pathsep + os.environ.get('PATH', os.defpath),
               RUNNER_TEMP=str(tmp_path), OWNED_RUFF_RECORDS=str(records), OWNED_RUFF_CODE=str(lint_code))
    result = subprocess.run(['/bin/bash', '-e', '-c', command], env=env, cwd=tmp_path,
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == (0 if lint_code == 0 else 123), result.stderr
    calls = [json.loads(line) for line in records.read_text().splitlines()]
    assert len(calls) > 1
    assert all(call[:3] == ['check', '--output-format=github', '--'] for call in calls)
    assert [name for call in calls for name in call[3:]] == names



_SCRIPT = ROOT / ".github/scripts/preflight_scope.py"


@pytest.fixture(scope="module")
def ps():
    spec = importlib.util.spec_from_file_location("preflight_scope", _SCRIPT)
    if spec is None or spec.loader is None:
        raise ImportError('Preflight helper has no source loader')
    mod = importlib.util.module_from_spec(spec)
    with patch.object(sys, "path", sys.path.copy()):
        spec.loader.exec_module(mod)
    return mod



def _tree(root: 'Path', files: 'list[str]') -> 'Path':
    for rel in files:
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("", encoding="utf-8")
    return root



class TestMain:
    def _run(self, ps, tmp_path, monkeypatch, changed_lines=None,
             changed_arg=True):
        out = tmp_path / "github_output.txt"
        out.write_text("", encoding="utf-8")
        monkeypatch.setenv("GITHUB_OUTPUT", str(out))
        argv = ["--repo", str(tmp_path)]
        if changed_arg:
            cf = tmp_path / "changed_files.txt"
            if changed_lines is not None:
                cf.write_text("\n".join(changed_lines), encoding="utf-8")
            argv += ["--changed-files", str(cf)]
        rc = ps.main(argv)
        assert rc == 0
        return dict(
            line.split("=", 1)
            for line in out.read_text(encoding="utf-8").splitlines()
        )

    def test_emits_run_true_and_sorted_file_list(
        self, ps, tmp_path, monkeypatch
    ):
        _tree(tmp_path, [
            "core/x/tests/test_b.py",
            "core/x/tests/test_a.py",
        ])
        outputs = self._run(
            ps, tmp_path, monkeypatch,
            changed_lines=[
                "core/x/tests/test_b.py",
                "core/x/tests/test_a.py",
            ],
        )
        assert outputs["run"] == "true"
        assert outputs["test_files"] == (
            "core/x/tests/test_a.py core/x/tests/test_b.py"
        )

    def test_no_changed_tests_emits_run_false(
        self, ps, tmp_path, monkeypatch
    ):
        _tree(tmp_path, ["core/x/module.py"])
        outputs = self._run(
            ps, tmp_path, monkeypatch, changed_lines=["core/x/module.py"],
        )
        assert outputs["run"] == "false"
        assert outputs["test_files"] == ""

    def test_missing_list_file_emits_run_false(
        self, ps, tmp_path, monkeypatch
    ):
        outputs = self._run(
            ps, tmp_path, monkeypatch, changed_lines=None,
        )
        assert outputs["run"] == "false"

    def test_no_list_argument_emits_run_false(
        self, ps, tmp_path, monkeypatch
    ):
        outputs = self._run(
            ps, tmp_path, monkeypatch, changed_arg=False,
        )
        assert outputs["run"] == "false"



def test_git_scope_uses_complete_range_and_preserves_filenames(ps, tmp_path, monkeypatch):
    from core.testing.gitrepo import git_run, init_scratch_repo

    repo = init_scratch_repo(tmp_path)
    _tree(repo, ['core/x/tests/test_deleted.py'])
    git_run(repo, 'add', '.')
    git_run(repo, 'commit', '-qm', 'base')
    base = git_run(repo, 'rev-parse', 'HEAD')
    names = ['core/x/tests/test_with spaces.py', 'core/x/tests/test_with\nnewline.py']
    _tree(repo, names)
    (repo / 'core/x/tests/test_deleted.py').unlink()
    git_run(repo, 'add', '.')
    git_run(repo, 'commit', '-qm', 'tests in earlier commit')
    _tree(repo, ['docs/tip.md'])
    git_run(repo, 'add', '.')
    git_run(repo, 'commit', '-qm', 'unrelated tip')
    git_run(repo, 'update-ref', 'refs/remotes/origin/main', 'HEAD')
    output = tmp_path / 'output'
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    calls = []
    monkeypatch.setattr(ps, 'run_tests', lambda files, root: calls.append((files, root)) or 2)
    assert ps.main(['--repo', str(repo), '--base', base, '--run']) == 2
    assert calls == [(sorted(names), repo)]
    assert output.read_text() == 'run=true\n'



@pytest.mark.parametrize('base', ['', 'unknown', '0' * 40])
def test_unknown_git_history_fails_without_running_or_publishing_skip(ps, tmp_path, monkeypatch, capsys, base):
    output = tmp_path / 'output'
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    monkeypatch.setattr(ps, 'run_tests', lambda *_: pytest.fail('unknown history ran tests'))
    assert ps.main(['--base', base, '--repo', str(tmp_path), '--run']) == 2
    assert not output.exists()
    assert 'unknown history' in capsys.readouterr().err



@pytest.mark.parametrize('changed', [[], ['docs/only.md']])
def test_empty_git_selection_never_runs_the_whole_suite(ps, tmp_path, monkeypatch, changed):
    output = tmp_path / 'output'
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    monkeypatch.setattr(ps, 'changed_paths', lambda *_: changed)
    monkeypatch.setattr(ps, 'run_tests', lambda *_: pytest.fail('empty selection invoked pytest'))
    assert ps.main(['--base', 'a' * 40, '--repo', str(tmp_path), '--run']) == 0
    assert output.read_text() == 'run=false\n'



def test_large_selection_stays_in_process_and_out_of_job_outputs(ps, tmp_path, monkeypatch):
    # Well beyond Linux's per-argument/environment-string limit and the API's
    # PR file-list cap, without thousands of incidental fixture filesystem writes.
    names = [f"core/tests/test_{i}_{'x' * 180}.py" for i in range(4000)]
    assert len(' '.join(names).encode()) > 128 * 1024
    monkeypatch.setattr(ps, 'changed_paths', lambda *_: names)
    monkeypatch.setattr(ps, 'changed_test_files', lambda changed, _: changed)
    observed = []
    monkeypatch.setattr(ps, 'run_tests', lambda files, root: observed.append(files) or 0)
    output = tmp_path / 'output'
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    assert ps.main(['--base', 'a' * 40, '--repo', str(tmp_path), '--run']) == 0
    assert observed == [names]
    assert output.read_text() == 'run=true\n'



@pytest.mark.parametrize('failure', [False, True])
def test_pytest_api_restores_borrowed_path_and_cwd(ps, tmp_path, failure):
    from types import ModuleType

    borrowed_path = sys.path
    contents = list(sys.path)
    cwd = Path.cwd()
    fake_pytest = ModuleType('pytest')
    seen = []

    def main(files):
        assert sys.path[0] == str(tmp_path)
        assert Path.cwd() == tmp_path
        seen.append(files)
        if failure:
            raise RuntimeError('owned pytest failure')
        # Empty selection on the run, collectable on the vacuity probe.
        return 0 if files[0] == '--collect-only' else 5

    fake_pytest.main = main
    with mock_module_registry({'pytest': fake_pytest}):
        if failure:
            with pytest.raises(RuntimeError, match='owned pytest failure'):
                ps.run_tests(['test with\nnewline.py'], tmp_path)
        else:
            assert ps.run_tests(['test with\nnewline.py'], tmp_path) == 5
    probe = ['--collect-only', '-q', '-m', '', 'test with\nnewline.py']
    assert seen == ([['test with\nnewline.py']] if failure
                    else [['test with\nnewline.py'], probe])
    assert sys.path is borrowed_path
    assert sys.path == contents
    assert Path.cwd() == cwd



@pytest.mark.parametrize('collectable', [True, False])
def test_empty_selection_is_green_only_while_files_still_collect(
        ps, tmp_path, collectable, capsys):
    """rc=5 (all cases deselected by the default markers) may skip
    green ONLY while the changed files still collect under no marker
    filter; zero cases under no filter is a collection regression or
    dead files and must fail, not skip."""
    from types import ModuleType
    fake_pytest = ModuleType('pytest')
    fake_pytest.main = (
        lambda files: (0 if collectable else 5)
        if files[0] == '--collect-only' else 5)
    with mock_module_registry({'pytest': fake_pytest}):
        status = ps.run_tests(['tests/test_slow_only.py'], tmp_path)
    if collectable:
        assert status == 5
    else:
        assert status == 1
        assert 'zero cases' in capsys.readouterr().err



def test_import_preserves_borrowed_path():
    borrowed_path = sys.path
    contents = list(sys.path)
    spec = importlib.util.spec_from_file_location('owned_preflight_import', _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert sys.path is borrowed_path
    assert sys.path == contents



@pytest.mark.parametrize('failing', [False, True])
def test_real_cli_runs_whitespace_paths_and_propagates_pytest_status(tmp_path, failing):
    import os
    import subprocess
    from core.testing.gitrepo import git_run, init_scratch_repo

    repo = init_scratch_repo(tmp_path)
    _tree(repo, ['README.md'])
    git_run(repo, 'add', '.')
    git_run(repo, 'commit', '-qm', 'base')
    base = git_run(repo, 'rev-parse', 'HEAD')
    names = ['core/x/tests/test_with spaces.py', 'core/x/tests/test_with\nnewline.py']
    for name in names:
        p = repo / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f'def test_selected():\n    assert {not failing!r}\n')
    (repo / 'pytest.ini').write_text('[pytest]\naddopts = -q --import-mode=importlib -p no:cacheprovider\n')
    git_run(repo, 'add', '.')
    git_run(repo, 'commit', '-qm', 'tests')
    home = tmp_path / 'home'
    home.mkdir()
    env = dict(os.environ, HOME=str(home), TMPDIR=str(tmp_path),
               XDG_CONFIG_HOME=str(home / 'config'), XDG_CACHE_HOME=str(home / 'cache'),
               XDG_DATA_HOME=str(home / 'data'), RAPTOR_REGISTRY_HOME=str(tmp_path / 'registry'),
               RAPTOR_OUT_DIR=str(tmp_path / 'out'), PYTHONDONTWRITEBYTECODE='1',
               PYTEST_DISABLE_PLUGIN_AUTOLOAD='1', PYTEST_PLUGINS='core.testing.llm_tripwire',
               PYTHONPATH=str(_SCRIPT.parents[2]), GITHUB_OUTPUT=str(tmp_path / 'output'))
    for name in ('PYTEST_ADDOPTS', 'PYTEST_XDIST_WORKER', 'PYTEST_XDIST_WORKER_COUNT',
                 'PYTEST_XDIST_TESTRUNUID', 'RAPTOR_TEST_LIVE_LLM', 'RAPTOR_RANDOMISE_TESTS',
                 'RAPTOR_EGRESS_LEAK_DIR', 'RAPTOR_MAX_TEST_SECONDS', 'RAPTOR_MAX_SESSION_SECONDS'):
        env.pop(name, None)
    result = subprocess.run(
        [sys.executable, str(_SCRIPT), '--repo', str(repo), '--base', base, '--run'],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=20,
    )
    assert result.returncode == int(failing), result.stdout + result.stderr
    assert ('2 failed' if failing else '2 passed') in result.stdout
    assert (tmp_path / 'output').read_text() == 'run=true\n'



def test_workflow_uses_local_git_ranges_and_retains_all_simulations():
    changes = _preflight_job('changes')
    preflight = _preflight_job('preflight')
    assert changes.get('outputs') == {'run': '${{ steps.scope.outputs.run }}'}
    for job in (changes, preflight):
        checkouts = [step for step in _preflight_steps(job)
                     if isinstance(step.get('uses'), str) and step['uses'].startswith('actions/checkout@')]
        assert len(checkouts) == 1
        assert checkouts[0].get('with', {}).get('fetch-depth') == '2'
    scope = _preflight_step(changes, 'scope')
    run = _preflight_step(preflight, 'simulation')
    for step in (scope, run):
        assert step.get('env', {}).get('BASE_SHA') == '${{ github.event.pull_request.base.sha }}'
        assert '--base "$BASE_SHA" --repo .' in step['run']
    assert '--run' in run['run']
    assert 'TEST_FILES' not in run.get('env', {})
    assert all('gh api --paginate' not in step.get('run', '') for step in _preflight_steps(changes))
    matrix = preflight['strategy']['matrix']['include']
    assert isinstance(matrix, list) and all(isinstance(leg, dict) for leg in matrix)
    assert {leg.get('sim') for leg in matrix} == {
        'hidden-optional-deps', 'hidden-tree-sitter',
        'duration-guard-and-tree-hygiene', 'shuffle-a', 'shuffle-b',
    }
    # Duration and checkout hygiene observe one identical unshuffled run.
    duration = [leg for leg in matrix if leg.get('sim') == 'duration-guard-and-tree-hygiene']
    assert len(duration) == 1
    assert duration[0].get('max_test_seconds') == '10'
    assert duration[0].get('tree_check') == 'true'
    assert 'shuffle_seed' not in duration[0]
    hygiene = _preflight_step(preflight, 'checkout_hygiene')
    condition = hygiene.get('if', '')
    assert '!cancelled()' in condition
    assert "matrix.tree_check == 'true'" in condition
    assert "steps.simulation.outcome == 'success'" in condition
    assert "steps.simulation.outcome == 'failure'" in condition
    assert 'continue-on-error' not in hygiene
    aggregate = _preflight_job('preflight-passed')
    assert aggregate.get('if') == 'always()'
    assert aggregate.get('needs') == ['changes', 'preflight']



def _preflight_job(name):
    reader = _workflow_reader(_SCRIPT.parent)
    source = reader.load_mapping((_SCRIPT.parents[1] / 'workflows/preflight.yml').read_text())
    job = source['jobs'][name]
    assert isinstance(job, dict), 'literal job required'
    return job



def _preflight_steps(job):
    steps = job.get('steps')
    assert isinstance(steps, list) and all(isinstance(step, dict) for step in steps)
    return steps



def _preflight_step(job, identity):
    matches = [step for step in _preflight_steps(job) if step.get('id') == identity]
    assert len(matches) == 1, 'missing or ambiguous owner: ' + identity
    return matches[0]



@pytest.mark.parametrize('state, expected', [('clean', 0), ('dirty', 1), ('not-a-repo', 128)])
def test_original_checkout_hygiene_script_rejects_dirty_or_missing_repo(tmp_path, state, expected):
    import os
    import subprocess

    from core.testing.gitrepo import init_scratch_repo

    script = _preflight_step(_preflight_job('preflight'), 'checkout_hygiene')['run']
    assert isinstance(script, str)
    # Execute the shipped shell, without replacing git or its result.
    repo = tmp_path if state == 'not-a-repo' else init_scratch_repo(tmp_path)
    if state == 'dirty':
        (repo / 'test-created-output.txt').write_text('owned fixture output\n')
    env = dict(os.environ, GIT_CONFIG_GLOBAL='/dev/null', GIT_CONFIG_SYSTEM='/dev/null',
               GIT_CONFIG_NOSYSTEM='1', GIT_OPTIONAL_LOCKS='0',
               GIT_CEILING_DIRECTORIES=str(tmp_path.parent), LC_ALL='C')
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR",
                "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"):
        env.pop(key, None)
    result = subprocess.run(['bash', '-c', script], cwd=repo, env=env,
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == expected, result.stdout + result.stderr
    if state == 'dirty':
        assert 'working tree dirty' in result.stdout
        assert 'test-created-output.txt' in result.stdout
    elif state == 'clean':
        assert 'Working tree clean' in result.stdout
    else:
        assert 'Working tree clean' not in result.stdout



@pytest.mark.parametrize('variant,accepted', [
    ('flow-jobs', True), ('renamed-labels', True), ('reordered-fields', True),
    ('missing-simulation', False), ('wrong-range-env', False),
    ('hygiene-allowed-failure', False), ('missing-shuffle', False),
])
def test_owned_preflight_source_layout_and_policy(tmp_path, monkeypatch, variant, accepted):
    import json
    checkout = {'uses': 'actions/checkout@owned', 'with': {'fetch-depth': '2'}}
    scope = {'id': 'scope', 'env': {'BASE_SHA': '${{ github.event.pull_request.base.sha }}'},
             'run': 'python preflight_scope.py --base "$BASE_SHA" --repo .'}
    simulation = {'id': 'simulation', 'name': 'Run changed tests under simulation',
                  'env': dict(scope['env']), 'run': scope['run'] + ' --run'}
    hygiene = {'id': 'checkout_hygiene', 'name': 'Verify the run left the checkout clean',
               'if': "${{ !cancelled() && matrix.tree_check == 'true' && (steps.simulation.outcome == 'success' || steps.simulation.outcome == 'failure') }}",
               'run': 'echo owned hygiene'}
    jobs = {
        'changes': {'outputs': {'run': '${{ steps.scope.outputs.run }}'}, 'steps': [checkout, scope]},
        'preflight': {'strategy': {'matrix': {'include': [
            {'sim': 'hidden-optional-deps'}, {'sim': 'hidden-tree-sitter'},
            {'sim': 'duration-guard-and-tree-hygiene', 'max_test_seconds': '10', 'tree_check': 'true'},
            {'sim': 'shuffle-a', 'shuffle_seed': '1${{ github.run_id }}'},
            {'sim': 'shuffle-b', 'shuffle_seed': '2${{ github.run_id }}'},
        ]}}, 'steps': [checkout, simulation, hygiene]},
        'preflight-passed': {'if': 'always()', 'needs': ['changes', 'preflight']},
    }
    if variant == 'renamed-labels':
        simulation['name'] = 'Changed-file simulation'; hygiene['name'] = 'Checkout hygiene'
    elif variant == 'reordered-fields':
        jobs['preflight']['steps'] = [dict(reversed(list(step.items()))) for step in jobs['preflight']['steps']]
    elif variant == 'missing-simulation':
        simulation.pop('id')
    elif variant == 'wrong-range-env':
        simulation['env'] = {'BASE_SHA': 'wrong'}
    elif variant == 'hygiene-allowed-failure':
        hygiene['continue-on-error'] = 'true'
    elif variant == 'missing-shuffle':
        jobs['preflight']['strategy']['matrix']['include'].pop()
    workflow = _SCRIPT.parents[1] / 'workflows/preflight.yml'
    original = Path.read_text
    source = json.dumps({'jobs': jobs})
    def read(path, *args, **kwargs):
        return source if path == workflow else original(path, *args, **kwargs)
    monkeypatch.setattr(Path, 'read_text', read)
    if accepted:
        test_workflow_uses_local_git_ranges_and_retains_all_simulations()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            test_workflow_uses_local_git_ranges_and_retains_all_simulations()

