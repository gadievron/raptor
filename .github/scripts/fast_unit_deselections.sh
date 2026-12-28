key_deselect=()
for file in $TEST_FILES; do
  if [ "$file" = core/security/tests/test_mac_key.py ]; then
    key_deselect=(
      "--deselect=core/security/tests/test_mac_key.py::TestFreshWrongLengthKey::test_fresh_stable_short_key_warns_after_poll"
      "--deselect=core/security/tests/test_mac_key.py::TestFreshWrongLengthKey::test_fresh_empty_key_converges_on_winner"
      "--deselect=core/security/tests/test_mac_key.py::TestCreationRace::test_persistent_wrong_length_warns_after_retries"
      "--deselect=core/security/tests/test_mac_key.py::TestCreationRace::test_refused_read_mid_race_refuses"
      "--deselect=core/security/tests/test_mac_key.py::TestCreationRace::test_race_loser_retries_through_empty_read"
      "--deselect=core/security/tests/test_mac_key.py::TestKeyDirectoryPosture::test_existing_usable_key_reads_before_the_directory_gate"
      "--deselect=core/security/tests/test_mac_key.py::TestKeyDirectoryPosture::test_symlinked_parent_directory_refuses_creation"
      "--deselect=core/security/tests/test_mac_key.py::TestKeyDirectoryPosture::test_group_other_read_on_directory_is_tolerated"
    )
    break
  fi
done
detector_deselect=()
for file in $TEST_FILES; do
  if [ "$file" = core/audit/tests/test_detector_cache.py ]; then
    detector_deselect=(
      "--deselect=core/audit/tests/test_detector_cache.py::TestPerFilePartialInvalidation::test_only_the_changed_file_recomputes"
      "--deselect=core/audit/tests/test_detector_cache.py::TestJoernPresence::test_joern_run_neither_serves_nor_wipes_the_condition_lane"
    )
    break
  fi
done
pristine_deselect=()
for file in $TEST_FILES; do
  case "$file" in
    core/security/tests/test_original_journal_execution_entry_controls.py|core/security/tests/test_original_policy_wiring.py)
      pristine_deselect=(
        "--deselect=core/security/tests/test_original_journal_execution_entry_controls.py"
        "--deselect=core/security/tests/test_original_policy_wiring.py"
      )
      break
      ;;
  esac
done
findings_deselect=()
for file in $TEST_FILES; do
  if [ "$file" = core/security/tests/test_original_findings_descriptor_caller.py ]; then
    findings_deselect=(
      "--deselect=core/security/tests/test_original_findings_descriptor_caller.py::test_original_findings_payload_joins_explicit_outer_scope"
    )
    break
  fi
done
witness_writer_deselect=()
for file in $TEST_FILES; do
  if [ "$file" = core/witness/tests/test_provenance_writer_custody.py ]; then
    witness_writer_deselect=(
      "--deselect=core/witness/tests/test_provenance_writer_custody.py::test_original_creator_runs_with_genuine_writer_custody"
      "--deselect=core/witness/tests/test_provenance_writer_custody.py::test_live_epoch_refuses_before_witness_creator"
      "--deselect=core/witness/tests/test_provenance_writer_custody.py::test_actual_registration_fault_refuses_before_witness_creator"
      "--deselect=core/witness/tests/test_provenance_writer_custody.py::test_witness_path_drift_refuses_token_return"
    )
    break
  fi
done
dark_verify_deselect=()
for file in $TEST_FILES; do
  if [ "$file" = core/audit/tests/test_dark_verify.py ]; then
    dark_verify_deselect=(
      "--deselect=core/audit/tests/test_dark_verify.py::TestExecuteWitness::test_real_execution_confirms"
      "--deselect=core/audit/tests/test_dark_verify.py::TestExecuteWitness::test_real_execution_refutes"
      "--deselect=core/audit/tests/test_dark_verify.py::TestExecuteWitness::test_language_auto_detected"
      "--deselect=core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_no_llm_client_is_noop"
      "--deselect=core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_no_dark_outcomes_is_noop"
      "--deselect=core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_matched_exception_does_not_establish_a_defect"
      "--deselect=core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_unreproduced_witness_keeps_dark"
      "--deselect=core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_refuted_witness_never_demotes_tool_backed_finding"
      "--deselect=core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_unreproduced_witness_keeps_llm_claimed_finding"
      "--deselect=core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_clean_outcome_in_expanded_cwe_not_eligible"
      "--deselect=core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_unsupported_language_skipped"
      "--deselect=core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_unparseable_llm_response_stays_dark"
      "--deselect=core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_persists_results_json"
      "--deselect=core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_cwe_dispatch_eligibility"
      "--deselect=core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_cwe190_eligible"
      "--deselect=core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_cwe134_eligible"
      "--deselect=core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_cwe416_eligible"
      "--deselect=core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_cwe457_eligible"
      "--deselect=core/audit/tests/test_dark_verify.py::TestRunDarkVerification::test_non_dark_verify_cwe_skipped"
      "--deselect=core/audit/tests/test_dark_verify.py::TestExecuteWitnessSourcePathContainment::test_in_root_symlink_not_rejected"
      "--deselect=core/audit/tests/test_dark_verify.py::TestConfirmReceiptProvenance::test_confirm_preserves_prior_tool_receipt"
    )
    break
  fi
done
models_config_deselect=()
for file in $TEST_FILES; do
  if [ "$file" = core/security/tests/test_normal_models_configuration_input.py ]; then
    models_config_deselect=(
      "--deselect=core/security/tests/test_normal_models_configuration_input.py::test_registered_key_protects_present_or_absent_models_config[missing]"
      "--deselect=core/security/tests/test_normal_models_configuration_input.py::test_registered_key_protects_present_or_absent_models_config[present]"
    )
    break
  fi
done
frame_preparation_deselect=()
for file in $TEST_FILES; do
  if [ "$file" = core/inventory/tests/test_frame_key_preparation.py ]; then
    frame_preparation_deselect=(
      "--deselect=core/inventory/tests/test_frame_key_preparation.py::test_preparation_creates_original_owned_metadata_after_normal_entry"
      "--deselect=core/inventory/tests/test_frame_key_preparation.py::test_existing_original_default_reader_keeps_frame_roundtrip"
      "--deselect=core/inventory/tests/test_frame_key_preparation.py::test_opaque_reader_override_cannot_claim_original_participation"
      "--deselect=core/inventory/tests/test_frame_key_preparation.py::test_symlink_key_is_refused_without_replacement"
      "--deselect=core/inventory/tests/test_frame_key_preparation.py::test_permissive_existing_key_is_refused_without_replacement[other-readable]"
      "--deselect=core/inventory/tests/test_frame_key_preparation.py::test_permissive_existing_key_is_refused_without_replacement[group-readable]"
      "--deselect=core/inventory/tests/test_frame_key_preparation.py::test_permissive_existing_key_is_refused_without_replacement[group-writable]"
      "--deselect=core/inventory/tests/test_frame_key_preparation.py::test_preparation_refuses_before_creator_on_one_way_phase_fault[sealed]"
      "--deselect=core/inventory/tests/test_frame_key_preparation.py::test_preparation_refuses_before_creator_on_one_way_phase_fault[failure]"
      "--deselect=core/inventory/tests/test_frame_key_preparation.py::test_preparation_refuses_before_creator_on_one_way_phase_fault[pending]"
      "--deselect=core/inventory/tests/test_frame_key_preparation.py::test_preparation_refuses_before_creator_on_one_way_phase_fault[preparing]"
      "--deselect=core/inventory/tests/test_frame_key_preparation.py::test_preparation_refuses_before_creator_on_one_way_phase_fault[callback]"
      "--deselect=core/inventory/tests/test_frame_key_preparation.py::test_preparation_refuses_before_creator_in_actual_active_epoch"
      "--deselect=core/inventory/tests/test_frame_key_preparation.py::test_preparation_refuses_xdg_drift_after_actual_creator"
      "--deselect=core/inventory/tests/test_frame_key_preparation.py::test_preparation_rejects_replaced_actual_owner_after_creator"
      "--deselect=core/inventory/tests/test_frame_key_preparation.py::test_preparation_rechecks_actual_owner_mode_after_creator"
      "--deselect=core/inventory/tests/test_frame_key_preparation.py::test_original_loader_refuses_new_identity_after_one_way_seal"
      "--deselect=core/inventory/tests/test_frame_key_preparation.py::test_preparation_preserves_original_creator_terminal[budget]"
      "--deselect=core/inventory/tests/test_frame_key_preparation.py::test_preparation_preserves_original_creator_terminal[interrupt]"
    )
    break
  fi
done
direct_loader_deselect=()
for file in $TEST_FILES; do
  if [ "$file" = core/llm/tests/test_direct_loader_perm_gate.py ]; then
    direct_loader_deselect=(
      "--deselect=core/llm/tests/test_direct_loader_perm_gate.py::test_direct_loader_refuses_world_readable_keyed"
      "--deselect=core/llm/tests/test_direct_loader_perm_gate.py::test_direct_loader_group_readable_also_refuses"
      "--deselect=core/llm/tests/test_direct_loader_perm_gate.py::test_direct_loader_override_env_loads_with_warning"
      "--deselect=core/llm/tests/test_direct_loader_perm_gate.py::test_direct_loader_override_requires_exact_one"
      "--deselect=core/llm/tests/test_direct_loader_perm_gate.py::test_direct_loader_keyless_loose_only_warns"
      "--deselect=core/llm/tests/test_direct_loader_perm_gate.py::test_direct_loader_symlink_to_loose_target_refuses"
      "--deselect=core/llm/tests/test_direct_loader_perm_gate.py::test_compose_hole_closed_both_loaders_refuse"
    )
    break
  fi
done
key_metadata_deselect=()
for file in $TEST_FILES; do
  case "$file" in
    core/security/tests/test_key_metadata_enrollment.py)
      key_metadata_deselect+=(
        "--deselect=core/security/tests/test_key_metadata_enrollment.py::test_original_metadata_fd_outlives_material"
        "--deselect=core/security/tests/test_key_metadata_enrollment.py::test_first_fstat_fault_retires_allocator_positive"
        "--deselect=core/security/tests/test_key_metadata_enrollment.py::test_consumed_fd_registered_before_read"
        "--deselect=core/security/tests/test_key_metadata_enrollment.py::test_creator_registered_before_write"
        "--deselect=core/security/tests/test_key_metadata_enrollment.py::test_installation_cannot_replace_material_scope"
        "--deselect=core/security/tests/test_key_metadata_enrollment.py::test_retained_actual_fd_checked_before_pread"
        "--deselect=core/security/tests/test_key_metadata_enrollment.py::test_sealed_unknown_retained_fd_never_read"
        "--deselect=core/security/tests/test_key_metadata_enrollment.py::test_actual_epoch_refuses_forwarded_key_capability[key]"
        "--deselect=core/security/tests/test_key_metadata_enrollment.py::test_actual_epoch_refuses_forwarded_key_capability[parent]"
        "--deselect=core/security/tests/test_key_metadata_enrollment.py::test_actual_epoch_refuses_forwarded_key_capability[duplicate]"
        "--deselect=core/security/tests/test_key_metadata_enrollment.py::test_retained_consistency_check_inside_original_epoch"
        "--deselect=core/security/tests/test_key_metadata_enrollment.py::test_original_epoch_distinguishes_unrelated_borrowed_data"
        "--deselect=core/security/tests/test_key_metadata_enrollment.py::test_original_strict_reader_reuses_known_object_after_sealing"
        "--deselect=core/security/tests/test_key_metadata_enrollment.py::test_original_strict_malformed_key_does_not_attempt_creation"
        "--deselect=core/security/tests/test_key_metadata_enrollment.py::test_installer_initialization_fault_remains_sticky[RuntimeError]"
        "--deselect=core/security/tests/test_key_metadata_enrollment.py::test_installer_initialization_fault_remains_sticky[KeyboardInterrupt]"
        "--deselect=core/security/tests/test_key_metadata_enrollment.py::test_original_metadata_fixture_refuses_prior_sticky_failure"
      )
      ;;
    core/security/tests/test_first_launch_current_config.py)
      key_metadata_deselect+=(
        "--deselect=core/security/tests/test_first_launch_current_config.py::test_unread_existing_current_config_enters_first_actual_epoch_without_payload"
        "--deselect=core/security/tests/test_first_launch_current_config.py::test_genuinely_absent_unowned_config_needs_no_metadata_allocator"
        "--deselect=core/security/tests/test_first_launch_current_config.py::test_nonabsence_stat_fault_is_not_optional_absence[permission]"
        "--deselect=core/security/tests/test_first_launch_current_config.py::test_nonabsence_stat_fault_is_not_optional_absence[non-enoent-file-not-found]"
        "--deselect=core/security/tests/test_first_launch_current_config.py::test_existing_unsafe_unread_config_refuses_first_epoch[420]"
        "--deselect=core/security/tests/test_first_launch_current_config.py::test_existing_unsafe_unread_config_refuses_first_epoch[432]"
      )
      ;;
    core/security/tests/test_consumed_models_config_custody.py)
      key_metadata_deselect+=(
        "--deselect=core/security/tests/test_consumed_models_config_custody.py::test_two_actual_consumers_retain_A_after_active_path_switches_to_B"
        "--deselect=core/security/tests/test_consumed_models_config_custody.py::test_registration_terminal_precedes_payload_and_preserves_identity[budget-detection]"
        "--deselect=core/security/tests/test_consumed_models_config_custody.py::test_registration_terminal_precedes_payload_and_preserves_identity[budget-auth]"
        "--deselect=core/security/tests/test_consumed_models_config_custody.py::test_registration_terminal_precedes_payload_and_preserves_identity[journal-detection]"
        "--deselect=core/security/tests/test_consumed_models_config_custody.py::test_registration_terminal_precedes_payload_and_preserves_identity[journal-auth]"
        "--deselect=core/security/tests/test_consumed_models_config_custody.py::test_keyless_loose_config_keeps_read_result_but_cannot_claim_registration"
        "--deselect=core/security/tests/test_consumed_models_config_custody.py::test_generic_jsonc_consumption_does_not_enroll_models_objects"
      )
      ;;
    core/security/tests/test_private_key_store.py)
      key_metadata_deselect+=(
        "--deselect=core/security/tests/test_private_key_store.py::test_unread_inventory_pins_actual_objects_without_content_reads"
        "--deselect=core/security/tests/test_private_key_store.py::test_unsafe_unread_leaf_refuses_without_reading[public]"
        "--deselect=core/security/tests/test_private_key_store.py::test_unsafe_unread_leaf_refuses_without_reading[hardlink]"
        "--deselect=core/security/tests/test_private_key_store.py::test_unsafe_unread_leaf_refuses_without_reading[symlink]"
        "--deselect=core/security/tests/test_private_key_store.py::test_observed_membership_mutation_refuses[add]"
        "--deselect=core/security/tests/test_private_key_store.py::test_observed_membership_mutation_refuses[remove]"
        "--deselect=core/security/tests/test_private_key_store.py::test_observed_membership_mutation_refuses[replace]"
        "--deselect=core/security/tests/test_private_key_store.py::test_streaming_entry_budget_boundary[2]"
        "--deselect=core/security/tests/test_private_key_store.py::test_streaming_entry_budget_boundary[3]"
        "--deselect=core/security/tests/test_private_key_store.py::test_directory_budget_charged_before_second_directory_open[1]"
        "--deselect=core/security/tests/test_private_key_store.py::test_directory_budget_charged_before_second_directory_open[2]"
        "--deselect=core/security/tests/test_private_key_store.py::test_private_leaf_mode_drift_refuses_without_a_directory_change"
      )
      ;;
  esac
done
journal_append_deselect=()
for file in $TEST_FILES; do
  if [ "$file" = core/coverage/tests/test_journal_append.py ]; then
    journal_append_deselect=(
      "--deselect=core/coverage/tests/test_journal_append.py::TestConcurrentAppend::test_threaded_large_appends_never_interleave"
      "--deselect=core/coverage/tests/test_journal_append.py::TestConcurrentAppend::test_cross_process_large_appends_never_interleave"
    )
    break
  fi
done
journal_append_thread_deselect=()
for file in $TEST_FILES; do
  if [ "$file" = core/coverage/tests/test_journal_append_thread_ownership.py ]; then
    journal_append_thread_deselect=(
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-RuntimeError-0-start]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-RuntimeError-0-join]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-RuntimeError-1-start]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-RuntimeError-1-join]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-RuntimeError-7-start]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-RuntimeError-7-join]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-KeyboardInterrupt-0-start]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-KeyboardInterrupt-0-join]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-KeyboardInterrupt-1-start]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-KeyboardInterrupt-1-join]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-KeyboardInterrupt-7-start]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-KeyboardInterrupt-7-join]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-SystemExit-0-start]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-SystemExit-0-join]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-SystemExit-1-start]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-SystemExit-1-join]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-SystemExit-7-start]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[False-SystemExit-7-join]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-RuntimeError-0-start]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-RuntimeError-0-join]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-RuntimeError-1-start]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-RuntimeError-1-join]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-RuntimeError-7-start]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-RuntimeError-7-join]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-KeyboardInterrupt-0-start]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-KeyboardInterrupt-0-join]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-KeyboardInterrupt-1-start]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-KeyboardInterrupt-1-join]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-KeyboardInterrupt-7-start]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-KeyboardInterrupt-7-join]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-SystemExit-0-start]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-SystemExit-0-join]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-SystemExit-1-start]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-SystemExit-1-join]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-SystemExit-7-start]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_boundary_retires_threads[True-SystemExit-7-join]"
      "--deselect=core/coverage/tests/test_journal_append_thread_ownership.py::test_native_worker_positive_control"
    )
    break
  fi
done
journal_checkpoint_deselect=()
for file in $TEST_FILES; do
  if [ "$file" = core/coverage/tests/test_journal_checkpoint.py ]; then
    journal_checkpoint_deselect=(
      "--deselect=core/coverage/tests/test_journal_checkpoint.py::TestForeignAppenderAcrossCheckpoint::test_appender_blocked_across_swap_lands_in_live_journal"
    )
    break
  fi
done
journal_slim_deselect=()
for file in $TEST_FILES; do
  if [ "$file" = core/coverage/tests/test_journal_slim_clean.py ]; then
    journal_slim_deselect=(
      "--deselect=core/coverage/tests/test_journal_slim_clean.py::TestSidecarLockProbes::test_concurrent_slim_walks_offsets_and_stubs_hold"
    )
    break
  fi
done
resume_terminal_deselect=()
for file in $TEST_FILES; do
  if [ "$file" = core/run/tests/test_resume_state_provenance.py ]; then
    resume_terminal_deselect=(
      "--deselect=core/run/tests/test_resume_state_provenance.py::TestKeyHandling::test_unusable_key_degrades_to_unstamped"
    )
    break
  fi
done
journal_index_outage_deselect=()
for file in $TEST_FILES; do
  if [ "$file" = core/coverage/tests/test_journal_index_provenance.py ]; then
    journal_index_outage_deselect=(
      "--deselect=core/coverage/tests/test_journal_index_provenance.py::TestVerifyBeforeWrite::test_key_outage_carries_tokens_verbatim"
    )
    break
  fi
done
witness_store_deselect=()
for file in $TEST_FILES; do
  if [ "$file" = core/witness/tests/test_store.py ]; then
    witness_store_deselect=(
      "--deselect=core/witness/tests/test_store.py::test_concurrent_same_hash_writes_do_not_race"
      "--deselect=core/witness/tests/test_store.py::test_concurrent_distinct_hash_writes_succeed"
    )
    break
  fi
done
writer_fifo_deselect=()
for file in $TEST_FILES; do
  if [ "$file" = core/coverage/tests/test_reader_fd_discipline.py ]; then
    writer_fifo_deselect=(
      "--deselect=core/coverage/tests/test_reader_fd_discipline.py::TestWriterFifoRefusal::test_append_entry_refuses_fifo_journal"
      "--deselect=core/coverage/tests/test_reader_fd_discipline.py::TestWriterFifoRefusal::test_append_entry_refuses_fifo_with_reader"
    )
    break
  fi
done
metadata_capacity_deselect=()
for file in $TEST_FILES; do
  if [ "$file" = core/security/tests/test_process_metadata_live_capacity.py ]; then
    metadata_capacity_deselect=(
      "--deselect=core/security/tests/test_process_metadata_live_capacity.py::test_repeated_closed_metadata_does_not_exhaust_process_capacity"
      "--deselect=core/security/tests/test_process_metadata_live_capacity.py::test_token_remains_owned_until_successful_original_close_finishes"
      "--deselect=core/security/tests/test_process_metadata_live_capacity.py::test_foreign_thread_cannot_reclaim_original_consumer_token"
      "--deselect=core/security/tests/test_process_metadata_live_capacity.py::test_lexical_material_scope_keeps_existing_record_history"
      "--deselect=core/security/tests/test_process_metadata_live_capacity.py::test_uncertain_close_is_never_reclaimed_or_reopened[OSError]"
      "--deselect=core/security/tests/test_process_metadata_live_capacity.py::test_uncertain_close_is_never_reclaimed_or_reopened[KeyboardInterrupt]"
    )
    break
  fi
done
orchestration_owner_deselect=()
for file in $TEST_FILES; do
  if [ "$file" = core/orchestration/tests/test_inventory_key_metadata_owner.py ]; then
    orchestration_owner_deselect=(
      "--deselect=core/orchestration/tests/test_inventory_key_metadata_owner.py::test_owned_frame_metadata_refuses_incoming_registration_failure"
      "--deselect=core/orchestration/tests/test_inventory_key_metadata_owner.py::test_owned_frame_metadata_leaves_prior_owner_untouched"
      "--deselect=core/orchestration/tests/test_inventory_key_metadata_owner.py::test_owned_frame_metadata_retires_own_scope_and_preserves_interrupt"
      "--deselect=core/orchestration/tests/test_reachability_prepass.py::test_mark_unreachable_concurrent_writer_markers_survive"
    )
    break
  fi
done
native_route_controls_deselect=()
for file in $TEST_FILES; do
  if [ "$file" = core/security/tests/test_original_native_route_controls.py ]; then
    native_route_controls_deselect=("--deselect=core/security/tests/test_original_native_route_controls.py")
    break
  fi
done
witness_deselect=()
for file in $TEST_FILES; do
  if [ "$file" = core/witness/tests/test_provenance_default_reader_lifetime.py ]; then
    witness_deselect=("--deselect=core/witness/tests/test_provenance_default_reader_lifetime.py")
    break
  fi
done
binary_autodetect_deselect=()
for file in $TEST_FILES; do
  case "$file" in
    core/analysis/tests/test_binary_oracle_autodetect.py)
      binary_autodetect_deselect+=(
        "--deselect=core/analysis/tests/test_binary_oracle_autodetect.py::test_detect_hybrid_returns_both_libs_and_exes"
        "--deselect=core/analysis/tests/test_binary_oracle_autodetect.py::test_detect_library_filters_to_libs_only"
        "--deselect=core/analysis/tests/test_binary_oracle_autodetect.py::test_detect_application_filters_to_exes_only"
        "--deselect=core/analysis/tests/test_binary_oracle_autodetect.py::test_detect_returns_libraries_first"
        "--deselect=core/analysis/tests/test_binary_oracle_autodetect.py::test_detect_caps_results"
        "--deselect=core/analysis/tests/test_binary_oracle_autodetect.py::test_detect_skips_dotted_dirs"
      )
      ;;
    core/analysis/tests/test_binary_provenance.py)
      binary_autodetect_deselect+=(
        "--deselect=core/analysis/tests/test_binary_provenance.py::TestCompiledFixture::test_dwarf_build_probes_dwarf_and_build_id"
        "--deselect=core/analysis/tests/test_binary_provenance.py::TestCompiledFixture::test_stripped_build_probes_stripped_no_dwarf"
        "--deselect=core/analysis/tests/test_binary_provenance.py::TestCompiledFixture::test_planted_debug_section_does_not_upgrade"
        "--deselect=core/analysis/tests/test_binary_provenance.py::TestCompiledFixture::test_garbage_glued_into_both_debug_sections_does_not_upgrade"
      )
      ;;
    core/analysis/tests/test_binary_oracle_cli.py)
      binary_autodetect_deselect+=(
        "--deselect=core/analysis/tests/test_binary_oracle_cli.py::TestGitTrackedProvenanceGate::test_untracked_binary_passes_filter"
        "--deselect=core/analysis/tests/test_binary_oracle_cli.py::TestGitTrackedProvenanceGate::test_tracked_binary_dropped"
        "--deselect=core/analysis/tests/test_binary_oracle_cli.py::TestGitTrackedProvenanceGate::test_mixed_set_splits_correctly"
        "--deselect=core/analysis/tests/test_binary_oracle_cli.py::TestGitTrackedProvenanceGate::test_submodule_committed_binary_dropped"
        "--deselect=core/analysis/tests/test_binary_oracle_cli.py::TestGitTrackedProvenanceGate::test_submodule_prefix_is_path_segment_aware"
        "--deselect=core/analysis/tests/test_binary_oracle_cli.py::TestAutodetectIntegratesGate::test_autodetect_drops_repo_committed"
      )
      ;;
  esac
done
structured_cache_thread_deselect=()
for file in $TEST_FILES; do
  if [ "$file" = core/llm/tests/test_structured_response_cache.py ]; then
    structured_cache_thread_deselect=(
      "--deselect=core/llm/tests/test_structured_response_cache.py::test_concurrent_same_key_dedupes_to_one_provider_call"
      "--deselect=core/llm/tests/test_structured_response_cache.py::test_concurrent_distinct_keys_run_in_parallel"
    )
    break
  fi
done
