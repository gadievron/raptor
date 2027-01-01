#!/usr/bin/env python3
"""Dead-public-export ratchet over ``core/``.

A module-level function whose name carries no leading underscore
advertises itself as load-bearing API, yet hundreds of such names in
``core/`` are referenced from nowhere outside their own defining
module. At that scale the public/private signal is dead: a maintainer
cannot tell which exports callers depend on and which are internals
that merely forgot their underscore. The debt is not fixed by a bulk
rename (churn, review noise, conflict risk across in-flight work) —
it is fixed by a RATCHET: the count of dead public exports may never
grow, underscore-ing happens opportunistically during other work, and
the budget below is lowered as cleanups land.

Census (matches the audit that sized the debt, so the measurement
stays comparable): every PUBLIC module-level ``def``/``async def`` in
non-test ``core/`` modules whose name is longer than 12 characters
(shorter names collide with generic vocabulary — ``main``, ``run``,
``parse`` — and drown the signal) and which is defined exactly once
at module level across the censused set (same-named per-channel
interfaces are intentional and stay out). A candidate is DEAD when no
OTHER runtime file mentions its name: the reference universe is the
shared runtime Python-source universe (``runtime_universe`` — core,
packages, plugins, engine, libexec, repo-root entry modules, tests
excluded) plus every remaining ``libexec/`` launcher scanned as text
(the launchers are extensionless and not all python-shebang'd).
Matching is word-boundary equivalent: files are split into maximal
``\\w+`` identifier tokens, so ``name(`` and ``name,`` count while a
longer identifier merely containing the name does not. A re-export in
a package ``__init__.py`` or a mention in another module's
``__all__`` therefore counts as a reference — both live in files
other than the defining module.

This lexical census does not establish unusedness for external callers
or dynamic registration.

The gate compares the dead count against ``DEAD_EXPORT_BUDGET``.
``KNOWN_DEAD`` is a diagnostic snapshot only — it never gates; it
exists so a failure can name the NEWLY dead exports instead of
dumping the whole backlog.

Usage:
    python3 .github/scripts/check_dead_public_exports.py
    python3 .github/scripts/check_dead_public_exports.py --list
    python3 .github/scripts/check_dead_public_exports.py --root <tree> --budget <n>

Exit codes: 0 gate passes, 1 gate failure or census error, 2 usage
error.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import sys
import tokenize
from collections.abc import Iterable, Mapping
from importlib.util import resolve_name
from pathlib import Path

import runtime_universe

_DEFAULT_ROOT: Path = Path(__file__).resolve().parents[2]

# Census threshold: only names LONGER than 12 characters are counted
# (the audit's threshold; see the module docstring for why).
_MIN_NAME_LENGTH: int = 13

# The ratchet. Dead public exports in core/ may number at most this
# many. Two-direction rationale:
#   why not lower: the existing debt is deliberately NOT being
#     bulk-renamed — this gate only stops GROWTH, and underscore-ing
#     happens opportunistically inside other work, so the budget must
#     admit today's backlog;
#   why not higher: any increase means a NEW public module-level
#     function was added (or an existing one orphaned) with no caller
#     outside its own module — exactly the signal-rot this gate
#     exists to stop; new internals take a leading underscore instead.
# Maintenance: when a cleanup lands and the script reports headroom,
# LOWER this constant to the printed current count. NEVER raise it —
# raising requires justifying, in review, why a new dead public
# export should exist at all (the honest spellings are an underscore
# prefix or a real caller).
DEAD_EXPORT_BUDGET: int = 700

# Diagnostic snapshot of the dead-export backlog at the time the
# budget was last touched. NOT a gate input: it only lets a failure
# print the newly-dead names instead of the full backlog. Staleness
# is harmless in both directions (a cleaned-up name lingering here is
# never reported; a renamed survivor shows up as "newly dead", which
# is accurate). Refresh by pasting the output of ``--list`` whenever
# the budget is lowered.
KNOWN_DEAD: frozenset[str] = frozenset({
    "accounting_context_kwargs",
    "acknowledge_park",
    "active_project_sandbox_floor",
    "active_project_target",
    "actual_phase_split",
    "address_taken_occurrences",
    "adjust_triage_for_cpg_confidence",
    "aggregate_strategy_stats",
    "all_sanitizer_callables",
    "allowed_registry_hosts",
    "analyze_complexity",
    "analyze_php_source",
    "ancestor_bindings",
    "append_calibration",
    "append_records",
    "apply_degradation",
    "apply_feedback",
    "archive_target_identity",
    "arm_parent_death",
    "artifact_shape",
    "asm_findings_to_mechanical",
    "assemble_barrier_query",
    "assert_pipeline_invariants",
    "assess_exposure_context",
    "audit_dir_path",
    "audit_protected_paths",
    "backlog_pointer",
    "bare_console_config_offences",
    "bare_function_name",
    "binary_context_anchor",
    "bind_alloc_access",
    "bind_loop_access",
    "bucket_age_days",
    "build_adjacency_from_gaps",
    "build_alarm_record",
    "build_baseline_records",
    "build_builtin_models",
    "build_cache_key",
    "build_canary_prompt",
    "build_clone_index",
    "build_cpp_callgraph",
    "build_edge_obligations",
    "build_edge_prompt",
    "build_engagement_document",
    "build_enriched_sarif",
    "build_extraction_bundle",
    "build_finding_detail",
    "build_finding_record",
    "build_flow_query",
    "build_from_annotations",
    "build_gap_record",
    "build_guard_dominance_query",
    "build_invariant_prompt",
    "build_label_records",
    "build_macro_table",
    "build_mutant_label",
    "build_provenance",
    "build_provenance_ref",
    "build_queue_record",
    "build_refutation_prompt",
    "build_request",
    "build_run_record",
    "build_run_report",
    "build_rust_macro_table",
    "build_signal_index",
    "build_spec_prompt",
    "build_summary_from_query_outputs",
    "build_taint_pairs",
    "build_task_factory",
    "build_token_map",
    "build_verdict",
    "builtin_profiles_dir",
    "calibration_entry",
    "call_lines_of",
    "call_llm_for_rule_refinement",
    "callees_from_source",
    "canonical_file_language",
    "canonical_pe_identity_from_guid_string",
    "cap_confidence_for_unobserved",
    "capture_declaration",
    "channel_labels_dir",
    "check_all_fields",
    "check_buffer_size_mismatch",
    "check_cleanup_consistency",
    "check_compatible",
    "check_compiler_security",
    "check_completeness",
    "check_composition_violations",
    "check_coverage_with_cfg",
    "check_cross_function",
    "check_detection",
    "check_dwarf_types",
    "check_evidence_staleness",
    "check_flow_trace_feasibility",
    "check_format_string",
    "check_guard_sufficiency",
    "check_indirect_flow",
    "check_inlined_ops",
    "check_invariant_multi_site",
    "check_lock_imbalance",
    "check_missing_clear",
    "check_off_by_one",
    "check_operator_consistency",
    "check_ordering_violations",
    "check_pivot_gate",
    "check_repo_codeql_trust",
    "check_sign_confusion",
    "check_site_preservation",
    "check_tool_updates",
    "check_unchecked_return",
    "check_zero_length_loop_entry",
    "checked_claim",
    "checked_write_path",
    "clamp_path_proximity",
    "classify_conditions_batch",
    "classify_file_class",
    "classify_flip",
    "classify_fn_source",
    "classify_function_role",
    "classify_inspect_failure",
    "classify_outcome",
    "classify_primitive",
    "classify_source",
    "classify_taint_batch",
    "classify_toolchain_name",
    "clear_parse_cache",
    "clear_probe_cache",
    "clipped_output",
    "close_inherited_fds",
    "cmd_chain_closure",
    "cmd_recommend",
    "cocci_rule_for_cwe",
    "cocci_rules_dir",
    "cocci_rules_for_cwe",
    "code_snapshot",
    "codeql_extraction_notes",
    "codeql_feasibility",
    "codeql_query_dir",
    "collect_descendants",
    "collect_label_files",
    "collect_observed_functions",
    "collect_owned_flat_root",
    "collect_read_site",
    "collect_write_site",
    "compact_store_file",
    "compare_sink_guards",
    "compare_versions",
    "comparison_inputs",
    "complete_lifecycle",
    "compose_pinned_image",
    "compute_cyclomatic_complexity",
    "compute_edge_gaps",
    "compute_reasoning_divergence",
    "compute_strategy_weights",
    "conditional_unsigned_copy_size",
    "config_for_mode",
    "confirm_finding_flow",
    "constraints_for_guard",
    "contexts_for_family",
    "conversion_changes_value",
    "convert_agentic_to_validate",
    "convert_audit_to_validate",
    "corpus_env_summary",
    "correlate_sandbox_triage",
    "corroborate_finding",
    "cpg_reachability_weight",
    "cross_tab_rows",
    "curated_rule_role",
    "current_subject",
    "dampen_pileup_pre_export",
    "decode_ask_response",
    "decompress_single",
    "default_confidence",
    "default_executors",
    "default_floors",
    "dependency_materials_current",
    "derive_conduit_summaries",
    "derive_flavour",
    "derive_focus_areas",
    "derive_source_summaries",
    "derive_stage_budget",
    "derive_tf_helpers",
    "derive_wrapper_summaries",
    "derived_max_joern_cpg_timeout_s",
    "describe_selection",
    "detect_DOTNET_ROOT",
    "detect_GOROOT",
    "detect_JAVA_HOME",
    "detect_RUSTUP_HOME",
    "detect_field_parity_deviations",
    "detect_framework",
    "detect_language_from_shebang",
    "detect_library_target",
    "detect_uninit_leak_cpg",
    "detect_uninit_leak_regex",
    "detector_modules",
    "detector_set_fingerprint",
    "device_sources",
    "diagnose_gate_engagement",
    "diff_sarif_data",
    "directly_requestable_library",
    "discover_cocci_rules",
    "discover_codeql_rules",
    "discover_seed_paths",
    "discover_semgrep_rules",
    "drop_capabilities",
    "edge_callee_id",
    "emit_channel_labels",
    "enforce_context_map_budget",
    "enrich_all_traces",
    "enrich_attack_surface_with_taint",
    "enrich_trace_with_assumption_filter",
    "enrich_trace_with_joern",
    "enrich_trace_with_siblings",
    "ensure_audit_dirfd",
    "ensure_inprocess_dispatcher_env",
    "ensure_runbook",
    "enter_frontend",
    "entries_from_checklist",
    "entries_from_context_map",
    "entry_fields_offloaded",
    "environment_snapshot",
    "errored_count",
    "estimate_artifact_usd",
    "estimate_call_graph_bytes",
    "eval_predicate",
    "evaluate_probe_response",
    "executed_before",
    "expand_function",
    "expanded_location_key",
    "expected_rule_hits_check",
    "export_findings_directory",
    "extract_bounds_constraints",
    "extract_bug_class",
    "extract_concepts",
    "extract_conditions_from_annotation",
    "extract_conditions_from_flow_trace",
    "extract_conditions_from_hypothesis",
    "extract_constant_value",
    "extract_contract",
    "extract_field_accesses",
    "extract_fix_functions",
    "extract_flow_binding",
    "extract_from_content",
    "extract_go_summaries",
    "extract_guards_for_files",
    "extract_hypothesis_identifiers",
    "extract_imports_from_checklist",
    "extract_java_summaries",
    "extract_js_summaries",
    "extract_model_from_envelope",
    "extract_php_summaries",
    "extract_postconditions",
    "extract_resolved_model",
    "extract_rootfs_tar",
    "extract_rust_summaries",
    "extract_seed_candidates",
    "extract_session_id",
    "extract_sink_arg_identifiers",
    "extract_sink_guards_python",
    "extract_sink_sets",
    "extract_source_sink",
    "extract_transform_sequences",
    "extract_weaknesses",
    "feasibility_fields",
    "feasibility_source_digest",
    "file_breakdown",
    "find_alias_escapes",
    "find_audit_chains",
    "find_binary_artifacts",
    "find_binary_run_dirs",
    "find_by_failure_mode",
    "find_capability_checks",
    "find_delegation",
    "find_dispatch_members",
    "find_function_in_checklist",
    "find_heap_mismatch_witness",
    "find_inflection",
    "find_mutation_sites",
    "find_peer_functions",
    "find_project_log_dirs",
    "find_sanitizer_re_review_targets",
    "find_sink_calls",
    "find_sink_callsites",
    "find_unguarded_paths",
    "finding_block",
    "finding_is_confirmed",
    "finding_is_token_premised",
    "finding_matches",
    "fit_to_budget",
    "fix_pattern_variant_gaps",
    "fix_sweep_targets",
    "floors_registry",
    "flow_template_for_cwe",
    "format_asymmetry_finding",
    "format_asymmetry_report",
    "format_batch_prompt",
    "format_block_sibling_findings_for_prompt",
    "format_bridge_summary",
    "format_callee_defenses",
    "format_callsite_deviations_for_prompt",
    "format_capabilities_table",
    "format_compare",
    "format_depth_limit_report",
    "format_evidence_chain",
    "format_file_breakdown",
    "format_findings_summary",
    "format_for_prompt",
    "format_framework_context",
    "format_limits_summary",
    "format_llm_sibling_banner",
    "format_progress_trend",
    "format_read_tracking",
    "format_sandbox_summary",
    "format_stability",
    "format_transform_sequences_for_prompt",
    "format_transitive_taint",
    "fortified_import_names",
    "fresh_identity",
    "from_emission_report",
    "function_parameter_names",
    "function_spans_regex",
    "generalise_line",
    "generate_corpus_for_pair",
    "generate_fixtures",
    "generate_manifest_b",
    "generate_manifests",
    "generate_per_cwe_manifests",
    "generate_probe_source",
    "generate_python_harness",
    "generate_sample_config",
    "generate_taint_query",
    "get_cli_disable",
    "get_cpg_profile",
    "get_degradation_breaker",
    "get_output_limit",
    "get_project_propagators",
    "get_resource_limits",
    "get_rule_role",
    "get_sandbox_profile",
    "graduated_cocci_dir",
    "graduated_semgrep_dir",
    "graph_risk_context_for_target",
    "group_by_decision_class",
    "group_by_finding",
    "group_by_reachability",
    "group_labels_by_channel",
    "guard_snapshot_supported",
    "guard_tested_sinks",
    "guard_view_failure_count",
    "guards_for_site",
    "harvest_diff_dir",
    "harvest_entry_fields",
    "harvest_git_repo",
    "has_safety_self_contradiction",
    "hit_joins_label",
    "holder_liveness",
    "host_integer_abi",
    "hypothesis_to_semgrep_rule",
    "identify_error_branches",
    "identify_peer_groups",
    "import_audit_evidence",
    "import_closure",
    "import_record",
    "import_results",
    "include_path_is_safe",
    "infer_language_from_paths",
    "infer_security_context",
    "infer_spec_with_llm_sync",
    "inspect_header",
    "install_sigterm_grace",
    "installation_output",
    "installation_protection_notice",
    "interim_report_path",
    "interstitial_span",
    "invariant_violations_for_hypothesis",
    "invariants_contradicting_finding",
    "iris_refutation_fields",
    "is_actionable",
    "is_conduit_candidate",
    "is_confirm_only_rule",
    "is_confirmed_tier",
    "is_decomp_safe_rule",
    "is_deterministically_reproducible",
    "is_entry_unreachable",
    "is_predicate_only_smt_rule",
    "is_protocol_state_hypothesis",
    "is_security_fix",
    "is_sigterm_requested",
    "is_subagent_shell",
    "is_vacuous_smt_verb",
    "iter_findings",
    "iter_free_text_fields",
    "iter_trajectory_json",
    "java_guard_scope_unverified",
    "jeffreys_prior",
    "label_set_hash",
    "last_activity_age_s",
    "launch_feasibility",
    "layer_decompression_budget",
    "layer_entry_count_budget",
    "learned_check_functions",
    "learned_collection_pairs",
    "learned_resource_limits",
    "learned_state_fields",
    "learned_verify_release_pairs",
    "legacy_read_path",
    "lexical_fallback_status",
    "library_cache_dir",
    "lifecycle_findings_to_constraints",
    "list_channels",
    "load_assignments",
    "load_build_ledger",
    "load_channel_labels",
    "load_component_priors",
    "load_document",
    "load_exploit_outcomes",
    "load_findings",
    "load_forecast",
    "load_from_orchestrated_report",
    "load_index_aggregates",
    "load_model_brokers",
    "load_package_callgraph",
    "load_pairs_from_cve_diff_runs",
    "load_pending_questions",
    "load_phase_aborts",
    "load_pinned_sources",
    "load_presweep_flows_cache",
    "load_project_assumptions",
    "load_run_spec",
    "load_span_index",
    "load_tool_coverage",
    "load_validator",
    "looks_like_connectivity_error",
    "lookup_header_function",
    "make_anon_call_var",
    "make_array_resolver",
    "make_llm_extractor",
    "max_shard_bytes",
    "measure_fixture",
    "measured_artifact_spend",
    "mechanism_matches",
    "mentioned_sanitizers",
    "merge_engine_outcomes",
    "merge_inventories",
    "merge_matches",
    "merge_results",
    "merge_signals",
    "merge_spec_response_data",
    "merge_state_fields",
    "merge_with_priority",
    "mine_security_fixes",
    "minimal_devices",
    "model_reliability",
    "model_uses_metered_api",
    "models_fitting",
    "mount_attributes",
    "namespace_init",
    "native_namespace",
    "negate_comparison",
    "negative_control_fixture",
    "normalise_expected",
    "normalise_language",
    "normalize_quote",
    "normalize_ran_channels",
    "normalize_registry_token",
    "normalize_scope_name",
    "normalize_source",
    "note_http_version",
    "observe_abi_probe_object",
    "observe_llm_sibling_runs",
    "one_shot_call",
    "oracle_from_fn",
    "other_sessions",
    "override_claim",
    "pack_write_lock",
    "park_artifact",
    "parse_apk_installed",
    "parse_batch_response",
    "parse_dependency_output",
    "parse_determine_expression",
    "parse_dpkg_status",
    "parse_error_lines",
    "parse_fix_hunks",
    "parse_guard_lines",
    "parse_image_config",
    "parse_inspect_payload",
    "parse_log_entry",
    "parse_major_minor",
    "parse_os_release",
    "parse_pinned_sources",
    "parse_probe_claim",
    "parse_properties_strict",
    "parse_refutation",
    "parse_return_lines",
    "parse_rpm_sqlite",
    "parse_sections",
    "parse_show_diff",
    "parse_stage_role",
    "parse_stream_json_lines",
    "parse_suffix_list",
    "parse_taint_lines",
    "parse_version",
    "path_in_target",
    "php_interstitial_is_handler",
    "php_sql_additions_failure_count",
    "physical_path",
    "pl_kernel_items",
    "prepare_protection",
    "prepare_session_registry",
    "prior_from_validation_labels",
    "probative_channels",
    "probe_beyond_ceiling",
    "probe_manifest_once",
    "promote_misses",
    "prompt_history",
    "propagate_confidence",
    "proposer_from_fn",
    "protected_mount_aliases",
    "protocol_counts",
    "provenance_check",
    "provider_for_family",
    "quality_retry_prompt",
    "query_sink_arg_index",
    "quiet_third_party_loggers",
    "raise_oom_score_adj",
    "rank_findings_by_signal",
    "read_container_ip",
    "read_git_link_with_stat",
    "read_parity_records",
    "read_tracking_status",
    "read_tuning_max_llm_workers",
    "reap_dead_pid_dirs",
    "receipt_preconditions",
    "record_content_sha256",
    "record_session",
    "record_validate_feedback_outcome",
    "recover_macro_defined_functions",
    "reduce_claims",
    "reference_inputs_digest",
    "refresh_constraint_statuses",
    "refresh_sources_plan",
    "regex_surface_census",
    "regional_prefix_of",
    "register_renderer",
    "registry_authority",
    "regression_gaps",
    "reject_loop_backing",
    "reject_mount_aliases",
    "release_response",
    "remove_owner_marker",
    "render_allowlist",
    "render_candidate_yaml",
    "render_finding_markdown",
    "render_flow_rule",
    "render_grouped_findings_markdown",
    "render_parity_report",
    "repair_tool_result_pairing",
    "repin_current_mount",
    "request_shutdown",
    "require_human_for_agent_dispatch",
    "require_local_filesystem",
    "require_platform",
    "require_sandbox_profile",
    "reserve_anon_names",
    "reset_active_transcript",
    "reset_checkpoint_registry",
    "reset_default_circuit_breaker",
    "reset_parser_cache",
    "reset_probe_cache",
    "reset_scan_memo",
    "reset_warn_once",
    "resolve_build_execution_detail",
    "resolve_context",
    "resolve_greatest_leq",
    "resolve_memory_type",
    "resolve_reachability",
    "resolve_repo_trust_detail",
    "resolve_target_kind",
    "resolve_trees",
    "retrieval_terms",
    "review_work_active",
    "rows_from_candidate_validators",
    "rule_targets_label",
    "ruling_confirmation_fields",
    "run_binding_nonced",
    "run_cocci_engine",
    "run_codeql_engine",
    "run_composition",
    "run_deterministically_reproducible",
    "run_guard_predicate_check",
    "run_heap_copy_check",
    "run_integer_truncation_check",
    "run_joern_sweep",
    "run_label_kind",
    "run_lock_path",
    "run_perlasm_pass",
    "run_proto_length_check",
    "run_semgrep_engine",
    "run_struct_field_check",
    "runtime_console_offences",
    "sanitise_name",
    "sanitise_path",
    "sanitise_string_literal",
    "sanitizer_cuts_source_to_sink",
    "save_feedback_state",
    "save_presweep_flows_cache",
    "save_state_fields",
    "save_token_map",
    "scalar_access_proofs",
    "scan_for_homoglyphs",
    "scan_java_source",
    "scan_null_concat",
    "scan_shell_word",
    "scan_source_file",
    "scan_sync_escape",
    "scope_smt_feasibility",
    "scoring_spans",
    "seatbelt_parent_proxy_url",
    "seeds_from_crash_contexts",
    "seeds_from_cvefix_corpus",
    "seeds_from_journal",
    "semgrep_config_dirs",
    "semgrep_rule_for_cwe",
    "set_cli_readable_paths",
    "set_cli_tool_paths",
    "set_console_log_level",
    "set_degradation_breaker",
    "should_infer_with_llm",
    "sink_buffer_sizes",
    "sink_classes_for_rule",
    "sink_size_signedness",
    "slice_model_diagnostic",
    "smt_child_env",
    "smt_feasibility_fields",
    "snapshot_stats",
    "source_confirms_correction",
    "sources_md_path",
    "split_bad_good_spans",
    "split_setting_key",
    "split_www_authenticate_challenges",
    "stability_groups",
    "stage_role_decision_class",
    "stamp_lock_holder",
    "stamp_manual_override",
    "start_orphan_watchdog",
    "store_binding",
    "strategy_for_cwe",
    "strip_jsonc_comments",
    "strip_sql_noise",
    "strip_tools_text",
    "strongest_evidence_tier",
    "subagent_shell_cap_s",
    "summarise_egress",
    "summarize_attempts",
    "summarize_module",
    "summary_from_dict",
    "synthesize_from_results",
    "synthesize_one",
    "synthesize_over_corpus",
    "tamper_events",
    "tamper_marker_path",
    "target_rules_key",
    "tcp_keepalive_socket_options",
    "title_request",
    "tool_scope_for_cwe",
    "translate_candidates",
    "translate_chains_to_goals",
    "trigger_bytes",
    "truncation_loses_bits",
    "try_coccinelle_resolve",
    "try_codeql_resolve",
    "unacknowledged_parks",
    "uninstall_sigterm_grace",
    "unsandboxed_optout_active",
    "user_namespace",
    "validate_user_state",
    "validate_zip_contents",
    "verb_pair_vocabulary",
    "verify_checked_claim",
    "verify_coverage_row",
    "verify_deep_report",
    "verify_feasibility_graded",
    "verify_report",
    "verify_ruling_confirmation",
    "verify_validation_outcome_row",
    "verify_witness_execution_graded",
    "victim_expr_valid",
    "volatile_target_reason",
    "weak_informative_prior",
    "weight_functions",
    "witness_execution_fields",
    "write_edge_obligations",
    "write_fix_pointer_artifact",
    "write_interim_report",
    "write_not_attempted",
    "write_observation_records",
    "write_source_syntax_observation",
    "writes_fixed_stack_buffer",
    "written_never_read",
})


def _is_test_named(name: str) -> bool:
    """Test-file names excluded everywhere (tests/ DIRS are already
    excluded by the shared runtime universe)."""
    return name.startswith("test_") or name == "conftest.py"


def _core_exports(core: Path, runtime_files: Iterable[Path]) -> list[Path]:
    """Filter an invocation's runtime inventory to the original export set."""
    return [
        path
        for path in runtime_files
        if path.suffix == ".py"
        and not _is_test_named(path.name)
        and path.is_relative_to(core)
    ]


def export_census_files(root: Path) -> list[Path]:
    """The export-census universe: non-test ``core/`` python modules.

    Derived from the shared runtime universe (which already drops
    test dirs, fixtures, ``conftest.py``, dot-dirs, ``core/testing/``
    and subsystem ``scripts/`` dirs), narrowed to ``core/`` and to
    real ``.py`` modules.
    """
    core = (root / "core").resolve()
    return _core_exports(core, runtime_universe.runtime_file_universe(root))


def _reference_files(root: Path, runtime_files: Iterable[Path]) -> list[Path]:
    """Extend an invocation's reference view with the original libexec fallback."""
    files = [
        path
        for path in runtime_files
        if not _is_test_named(path.name)
    ]
    libexec = (root / "libexec").resolve()
    if libexec.is_dir():
        known = set(files)
        files.extend(
            path
            for path in sorted(libexec.rglob("*"))
            if path.is_file()
            and path not in known
            and not _is_test_named(path.name)
            and not runtime_universe._is_excluded(
                ("libexec", *path.relative_to(libexec).parts),
                runtime_universe.EXCLUDED_PARTS | {runtime_universe.DEV_SCRIPTS_PART},
            )
        )
    return files


def reference_universe(root: Path) -> list[Path]:
    """Every runtime file whose text can keep an export alive.

    The shared runtime universe (all five runtime roots plus the
    repo-root entry modules), plus the ``libexec/`` launchers the
    universe's python-shebang probe skips — a shell shim that spells
    a function name in a ``python3 -c`` block is still a caller.
    """
    return _reference_files(root, runtime_universe.runtime_file_universe(root))


def census_candidates(files: Iterable[Path]) -> dict[str, Path]:
    """Public long-named module-level defs defined exactly once.

    Returns ``{name: defining file}``. Strictly module-level: only
    direct children of the module body count, async included. A name
    defined at module level more than once across the censused set
    (or twice in one module) is dropped — same-named per-channel
    interfaces are intentional, not dead.

    A file that does not parse fails the census loudly (raises
    SyntaxError) — an unparseable runtime module must never silently
    shrink the universe into a pass.
    """
    definitions: dict[str, list[Path]] = {}
    for path in files:
        tree = ast.parse(path.read_bytes(), filename=str(path))
        for node in tree.body:
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            name = node.name
            if name.startswith("_") or len(name) < _MIN_NAME_LENGTH:
                continue
            definitions.setdefault(name, []).append(path)
    return {
        name: paths[0]
        for name, paths in definitions.items()
        if len(paths) == 1
    }


def referenced_names(
    candidates: Mapping[str, Path], files: Iterable[Path],
) -> set[str]:
    """Candidate names mentioned by any file OTHER than their definer.

    Word-boundary semantics via tokenisation: each file is split into
    maximal ``\\w+`` runs (identifier tokens), and a candidate is
    referenced iff its exact token appears. For identifier-shaped
    names this is equivalent to a ``\\b<name>\\b`` regex per name,
    but costs one linear pass per file instead of one scan per
    name-file pair. Only tokens long enough to be candidates are
    materialised.
    """
    token_re = re.compile(rf"\w{{{_MIN_NAME_LENGTH},}}")
    names = frozenset(candidates)
    referenced: set[str] = set()
    for path in files:
        if runtime_universe.is_runtime_python_file(path):
            try:
                with tokenize.open(path) as source:
                    text = source.read()
            except (SyntaxError, UnicodeError, LookupError):
                # Preserve the old reference-text policy for invalid encodings.
                text = path.read_text(encoding="utf-8", errors="replace")
        else:
            text = path.read_text(encoding="utf-8", errors="replace")
        for name in names.intersection(token_re.findall(text)):
            if name not in referenced and path != candidates[name]:
                referenced.add(name)
        if len(referenced) == len(names):
            break
    return referenced


def dead_public_exports(root: Path) -> tuple[set[str], int]:
    """(dead candidate names, total candidate count) under ``root``."""
    core = (root / "core").resolve()
    runtime_files = runtime_universe.runtime_file_universe(root)
    candidates = census_candidates(_core_exports(core, runtime_files))
    referenced = referenced_names(candidates, _reference_files(root, runtime_files))
    return set(candidates) - referenced, len(candidates)


def _exception_evidence_path(root: Path, value: object) -> Path:
    """Resolve a manifest's repository-relative evidence path without escape."""
    if not isinstance(value, str) or not value or Path(value).is_absolute():
        raise ValueError("exception evidence paths must be repository-relative")
    path = (root / value).resolve()
    if ".." in Path(value).parts or not path.is_relative_to(root.resolve()):
        raise ValueError("exception evidence path escapes the repository")
    return path


def _read_exception_evidence(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as err:
        raise ValueError(f"cannot read public API evidence: {path}: {err}") from err


def _export_table_membership(
    tree: ast.Module, name: str, private_headings: set[int],
) -> dict[int, bool]:
    """Map table comment lines to whether they can document this member."""
    membership: dict[int, bool] = {}
    previous_end = 0
    for node in tree.body:
        start = previous_end + 1
        previous_end = node.end_lineno or node.lineno
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        else:
            continue
        if not any(isinstance(t, ast.Name) and t.id == "__all__" for t in targets):
            continue
        # A table can qualify a public label, but never supplies one by itself.
        value = node.value
        items = value.elts if isinstance(value, (ast.List, ast.Tuple)) else []
        item_lines = {item.end_lineno or item.lineno for item in items}
        named_lines = {
            item.end_lineno or item.lineno for item in items
            if isinstance(item, ast.Constant) and item.value == name
        }
        # Walk back from the member to the headings that introduce it.
        # Inline labels on sibling rows belong to those rows alone.
        member_follows = False
        for line in range(previous_end, start - 1, -1):
            if line in private_headings:
                member_follows = False
            if line in item_lines:
                membership[line] = line in named_lines
                member_follows = member_follows or membership[line]
            else:
                membership[line] = member_follows or (line == previous_end and bool(named_lines))
    return membership


def _module_label_names(tree: ast.Module) -> set[str]:
    """Collect module names that can restrict a label, never grant one."""
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names.update(alias.asname or alias.name.partition(".")[0]
                         for alias in node.names if alias.name != "*")
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                names.update(part.id for part in ast.walk(target)
                             if isinstance(part, ast.Name) and isinstance(part.ctx, ast.Store))
                if (isinstance(target, ast.Name) and target.id == "__all__"
                        and isinstance(node.value, (ast.List, ast.Tuple))):
                    names.update(item.value for item in node.value.elts
                                 if isinstance(item, ast.Constant) and isinstance(item.value, str))
    return names


def _has_identifier_boundaries(reference: re.Match[str]) -> bool:
    """Reject partial Python names even when a regex sees a word boundary."""
    text = reference.string
    # Combining marks and some connectors can continue a Python identifier
    # without matching \w. A valid starter lets isidentifier test continuation.
    for index in (reference.start() - 1, reference.end()):
        if 0 <= index < len(text) and ("a" + text[index]).isidentifier():
            return False
    return True


def _mentions_api_name(text: str, name: str) -> bool:
    pattern = rf"(?<!\w){re.escape(name)}(?!\w)"
    return any(_has_identifier_boundaries(m) for m in re.finditer(pattern, text))


def _api_definition(
    tree: ast.Module, name: str,
) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    return next((node for node in tree.body
                 if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                 and node.name == name), None)


def _has_competing_binding(
    tree: ast.Module, document: Path, name: str, import_name: str,
) -> bool:
    """Check direct bindings in a separate Python document without importing it."""
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name == name:
                return True
        elif isinstance(node, ast.Import):
            if any((item.asname or item.name.partition(".")[0]) == name for item in node.names):
                return True
        elif isinstance(node, ast.ImportFrom):
            for item in node.names:
                if (item.asname or item.name) != name:
                    continue
                # Resolve a relative re-export in the documenting package.
                source = "." * node.level + (node.module or "")
                try:
                    origin = resolve_name(source, ".".join(document.parent.parts))
                except ImportError:
                    return True
                if f"{origin}.{item.name}" != import_name:
                    return True
    return False


def _python_public_api_declaration_text(
    tree: ast.Module, text: str, name: str,
) -> str:
    """Keep declarations in documentation scopes for this exact symbol."""
    target = _api_definition(tree, name)
    declarations = [ast.get_docstring(tree, clean=False) or ""]
    if target is not None:
        declarations.append(ast.get_docstring(target, clean=False) or "")
    module_comments: dict[int, str] = {}
    ranges: list[tuple[int, int, ast.AST]] = []
    starts: dict[int, ast.AST] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            first = min([node.lineno, *(item.lineno for item in node.decorator_list)])
            ranges.append((first, node.end_lineno or node.lineno, node))
            body_node = node.body[0]
            body_line = body_node.lineno
            if (isinstance(body_node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
                    and body_node.decorator_list):
                body_line = min(body_line, body_node.decorator_list[0].lineno)
            if body_line > node.lineno:
                starts[body_line] = node
    frames: list[tuple[int, ast.AST | None]] = []
    lines = iter(text.splitlines(keepends=True))
    for token in tokenize.generate_tokens(lambda: next(lines, "")):
        if token.type == tokenize.INDENT:
            frames.append((len(token.string.expandtabs(8)), starts.get(token.start[0])))
        elif token.type == tokenize.DEDENT:
            frames.pop()
        elif token.type == tokenize.COMMENT:
            containing = [entry for entry in ranges
                          if entry[0] <= token.start[0] <= entry[1]]
            enclosing: ast.AST | None
            if containing:
                enclosing = min(containing, key=lambda entry: entry[1] - entry[0])[2]
            else:
                indent = len(token.line[:token.start[1]].expandtabs(8))
                enclosing = next((frame for depth, frame in reversed(frames)
                                  if depth <= indent and frame is not None), None)
            if enclosing is not None:
                if enclosing is target:
                    declarations.append(token.string)
                continue
            module_comments[token.start[0]] = token.string
    private_headings = {
        line for line, comment in module_comments.items()
        if re.fullmatch(
            r"#\s*(?:private|internal)(?:\s+(?:api|interface|surface|helpers?|functions?))?"
            r"\s*(?::.*)?",
            comment, re.I,
        )
    }
    export_table = _export_table_membership(tree, name, private_headings)
    section: list[str] = []
    for line, comment in module_comments.items():
        precedes_target = target is not None and line < target.lineno
        if precedes_target and line in private_headings:
            section.clear()
        elif line in export_table:
            if export_table[line]:
                declarations.append(comment)
        elif precedes_target:
            section.append(comment)
        elif _mentions_api_name(comment, name):
            # A later comment can still document this function by name.
            declarations.append(comment)
    # A label listing specific definitions is not a heading for the whole
    # module. Descriptive headings and bare public sections still apply.
    defined = _module_label_names(tree)

    def member_lines(doc: str) -> Iterable[str]:
        # A docstring can include prose and several independent labels.
        # Only a trailing comma continues the same list on the next line.
        lines = iter(doc.splitlines())
        for line in lines:
            label = re.fullmatch(
                rf"(?:#\s*)?{_PUBLIC_API_LABEL}\s*:\s*(.+)", line.strip(), re.I,
            )
            if label is None:
                yield line
                continue
            members = label[1]
            while members.endswith(",") and (more := next(lines, "").strip()):
                members += " " + more
                line += "\n" + more
            # Markup may enclose the whole call or only its name, as in `f()` and `f`().
            listed = {
                item.strip().strip("`*").removesuffix("()").rstrip("`*")
                for item in members.removesuffix(".").split(",") if item.strip()
            }
            if name in listed or not listed.issubset(defined):
                yield line

    return "\n".join(line for part in (*declarations, *section) for line in member_lines(part))


_PUBLIC_API_LABEL = r"\bpublic\s+(?:api|interface|surface)\b"
# Markdown can emphasize individual words in a warning. Keep the space
# between words mandatory so emphasis cannot join unrelated fragments.
_API_WORD_GAP = r"[*]*\s+[*]*"
_PUBLIC_API_NEGATION = (
    r"\b(?:(?:not|no|never)"
    rf"(?:{_API_WORD_GAP}(?:a|an|the|part|of|intended|as|supported))*"
    r"""[\s"'`*]*|non[-\s]*["'`*]*)"""
)


def _declares_public_api(text: str) -> bool:
    """Recognize public markers without treating direct negation as approval."""
    for marker in re.finditer(_PUBLIC_API_LABEL, text, re.I):
        prefix = text[:marker.start()]
        if re.search(_PUBLIC_API_NEGATION + r"$", prefix, re.I):
            continue
        return True
    return False


_PRIVATE_API_LABEL = (
    rf"(?:{_PUBLIC_API_NEGATION}{_PUBLIC_API_LABEL}"
    r"|\b(?:private|internal)(?:\s+(?:api|interface|surface))?\b)"
)


def _after_documented_call(suffix: str) -> str:
    """Find the prose after the outer call, ignoring parentheses in strings."""
    call = suffix.lstrip()
    if not call.startswith("("):
        return suffix
    lines = call.splitlines(keepends=True)
    stream = iter(lines)
    depth = 0
    try:
        for token in tokenize.generate_tokens(lambda: next(stream, "")):
            if token.type != tokenize.OP:
                continue
            if token.string == "(":
                depth += 1
            elif token.string == ")":
                depth -= 1
                if depth == 0:
                    row, column = token.end
                    return lines[row - 1][column:] + "".join(lines[row:])
    except (tokenize.TokenError, IndentationError):
        # Reviewed excerpts may end before a call is complete.
        pass
    return suffix


def _reference_can_document_api(reference: re.Match[str]) -> bool:
    """A private declaration or instruction against use applies to this mention."""
    if not _has_identifier_boundaries(reference):
        return False
    text = reference.string
    prefix = text[:reference.start()]
    if re.search(
        rf"\b(?:(?:do{_API_WORD_GAP}not|don't|never){_API_WORD_GAP}(?:call|use|import)"
        rf"""|not{_API_WORD_GAP}supported[*]*\s*:)[\s"'`*]*$""", prefix, re.I,
    ):
        return False
    # Match both "Private API: f()" and "f() is not a public API".
    # A separate example can still document a supported use.
    if re.search(_PRIVATE_API_LABEL + r"""["'`*]*\s*:\s*["'`*]*$""", prefix, re.I):
        return False
    return re.match(
        r"""["'`*]*\s+is\s+(?:an?\s+)?["'`*]*""" + _PRIVATE_API_LABEL,
        _after_documented_call(text[reference.end():]), re.I,
    ) is None


def _visible_markdown(text: str) -> str:
    """Exclude hidden comments without removing examples of literal comment syntax."""
    if "<!--" not in text:
        return text
    # Read delimiters in order. A comment can contain apparent headings or
    # fences, and a code example can contain an apparent comment.
    markup = re.compile(r"(?m)^ {0,3}(?P<fence>`{3,}|~{3,})|\\[\\`<]|(?P<ticks>`+)|<!--")
    visible: list[str] = []
    start = cursor = 0
    while match := markup.search(text, cursor):
        cursor = match.end()
        if fence := match["fence"]:
            closing = re.compile(rf"(?m)^ {{0,3}}{fence}{fence[0]}*[ \t]*\r?$")
            end = closing.search(text, cursor)
            if end is None:
                break
            cursor = end.end()
        elif ticks := match["ticks"]:
            # An inline code span ends at a matching run in the same paragraph.
            end = re.compile(rf"(?<!`){ticks}(?!`)|\n[ \t]*\r?\n").search(text, cursor)
            if end and end[0] == ticks:
                cursor = end.end()
        elif match[0] == "<!--":
            visible.append(text[start:match.start()])
            close = text.find("-->", cursor)
            cursor = len(text) if close < 0 else close + 3
            visible.append("\n" * text.count("\n", match.start(), cursor))
            start = cursor
    return "".join(visible) + text[start:]


def _markdown_api_evidence(
    text: str, name: str, import_name: str,
) -> tuple[bool, list[str]]:
    """Return membership in a public section and text eligible for usage examples."""
    member = re.compile(rf"(?<![\w.])(?:{re.escape(name)}|{re.escape(import_name)})(?!\w)")
    # True grants a public section, False explicitly excludes usage, and
    # ordinary headings allow examples without declaring every member.
    sections: list[tuple[int, bool | None]] = [(0, None)]
    declared = False
    examples: list[str] = []
    example_start: int | None = 0

    def documents_member(block: str) -> bool:
        for clause in re.split(r"(?<=[.!?;])\s+", block):
            if not any(_reference_can_document_api(m) for m in member.finditer(clause)):
                continue
            if re.search(_PUBLIC_API_LABEL, clause, re.I):
                if _declares_public_api(clause):
                    return True
            elif sections[-1][1]:
                return True
        return False

    def table_cells(row: str) -> list[str]:
        return [cell.strip() for cell in re.split(r"(?<!\\)\|", row.strip().strip("|"))]

    # A heading inside a fenced example cannot change the enclosing scope.
    # Preserve contiguous excerpts so a warning still governs its example.
    fence = ""
    in_table = False
    scope_columns: list[int] = []
    paragraph: list[str] = []
    lines = text.splitlines(keepends=True)
    for index, line in enumerate(text.splitlines()):
        if fence:
            if re.fullmatch(rf" {{0,3}}{fence}{fence[0]}*\s*", line):
                fence = ""
            continue
        opening = re.match(r" {0,3}(`{3,}|~{3,})", line)
        heading = re.fullmatch(r" {0,3}(#{1,6})(?:[ \t]+(.*))?", line)
        heading_start = index
        if heading:
            level, title = len(heading[1]), heading[2] or ""
        elif paragraph and re.fullmatch(r" {0,3}(?:=+|-+)\s*", line):
            level, title = (1 if line.lstrip().startswith("=") else 2), " ".join(paragraph)
            heading_start -= len(paragraph)
            paragraph.clear()
        else:
            level, title = 0, ""
        # A table can omit its outer pipes. Once the delimiter row is
        # present, each row supplies its own declaration.
        if "|" not in line:
            in_table = False
        elif not in_table and all(
            re.fullmatch(r":?-+:?", cell) for cell in table_cells(line)
        ):
            in_table = True
            headers = table_cells(paragraph[-1]) if paragraph else []
            scope_columns = [
                i for i, header in enumerate(headers)
                if header.strip("*`_").casefold() in {"scope", "visibility"}
            ]
        new_item = re.match(r"\s*(?:\||(?:[-*+]|\d+[.)])\s)", line)
        if opening or level or in_table or new_item or not line.strip():
            declared = declared or documents_member(" ".join(paragraph))
            paragraph.clear()
        if opening:
            fence = opening[1]
        elif level:
            title = title.strip(" #*:")
            while sections[-1][0] >= level:
                sections.pop()
            scope = sections[-1][1]
            if re.fullmatch(_PUBLIC_API_LABEL, title, re.I):
                scope = True
            elif re.match(r"(?:private|internal)\b", title, re.I):
                scope = False
            elif re.search(_PUBLIC_API_LABEL, title, re.I):
                # A named heading declares only its title. A negated
                # heading also excludes examples in its section.
                scope = None if _declares_public_api(title) else False
            sections.append((level, scope))
            if scope is False and example_start is not None:
                examples.append("".join(lines[example_start:heading_start]))
                example_start = None
            elif scope is not False and example_start is None:
                example_start = heading_start
            declared = declared or documents_member(title)
        elif in_table:
            # Only a scope column can exclude an entire row. A reference
            # to an internal implementation in another cell is ordinary prose.
            cells = table_cells(line)
            if any(i < len(cells) and re.fullmatch(
                _PRIVATE_API_LABEL, cells[i].strip("*`_"), re.I,
            ) for i in scope_columns):
                if example_start is not None:
                    examples.append("".join(lines[example_start:index]))
                    example_start = index + 1
            else:
                declared = declared or documents_member(line)
        elif line.strip():
            paragraph.append(line.strip())
    if example_start is not None:
        examples.append("".join(lines[example_start:]))
    return declared or documents_member(" ".join(paragraph)), examples


def _has_supported_api_usage(text: str, name: str | None, import_name: str) -> bool:
    """Keep usage examples distinct from direct instructions not to use an API."""
    pattern = rf"(?<![\w.]){re.escape(import_name)}(?!\w)"
    if name is not None:
        pattern = rf"(?<![\w.]){re.escape(name)}(?=\s*\()|{pattern}"
    return any(_reference_can_document_api(m) for m in re.finditer(pattern, text))


def _unique_manifest_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate public API manifest key")
    return fields


def _documented_public_api_exceptions(
    root: Path, manifest: Path,
) -> dict[str, Path]:
    """Validate explicitly supplied approvals; never infer them from exports.

    The manifest records reviewed user approval and exact documentation
    evidence. Hashes bind that evidence to this tree; quotes are explanatory
    excerpts and may join separate documented usage lines. This validates
    the recorded approval, rather than automatically approving new APIs.
    """
    data = json.loads(
        _read_exception_evidence(manifest).decode("utf-8"),
        object_pairs_hook=_unique_manifest_fields,
    )
    if not isinstance(data, dict):
        raise ValueError("public API exceptions must be an approval object")
    authority = data.get("authority")
    if not isinstance(authority, list) or not any(
        isinstance(item, dict)
        and isinstance(item.get("kind"), str)
        and item["kind"] in {"exact_user_approval", "standing_user_approval"}
        and any(isinstance(item.get(key), str) and item[key].strip()
                for key in ("answer", "exact_text"))
        for item in authority
    ):
        raise ValueError("public API exceptions require recorded user approval")
    entries = data.get("approved")
    if not isinstance(entries, list):
        raise ValueError("public API exceptions require an approved entry list")
    # Older standalone registers supply a digest on each approval.
    pins = data.get("documentation_sha256_by_path")
    if "documentation_sha256_by_path" in data and not isinstance(pins, dict):
        raise ValueError("public API documentation hashes must be a path map")
    used_paths: set[str] = set()
    approved: dict[str, Path] = {}
    identities: set[tuple[Path, str]] = set()
    parsed: dict[Path, ast.Module] = {}
    documents: dict[Path, tuple[bytes, str]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("each public API exception needs exact evidence")
        qualified = entry.get("qualified_name")
        if not isinstance(qualified, str) or qualified.count(":") != 1:
            raise ValueError("public API exception requires module.py:symbol")
        relative, name = qualified.split(":")
        if (not relative.startswith("core/") or not relative.endswith(".py")
                or not name.isidentifier() or name.startswith("_")):
            raise ValueError(f"invalid public API identity: {qualified}")
        module = _exception_evidence_path(root, relative)
        # Match the resolved module and name used to apply the approval.
        identity = (module, name)
        if qualified in approved or identity in identities:
            raise ValueError(f"duplicate public API exception: {qualified}")
        tree = parsed.get(module)
        if tree is None:
            tree = ast.parse(_read_exception_evidence(module), filename=str(module))
            parsed[module] = tree
        if _api_definition(tree, name) is None:
            raise ValueError(f"public API definition is absent: {qualified}")
        basis = entry.get("approval_basis")
        quote = entry.get("evidence_quote")
        if (not isinstance(basis, str) or "user" not in basis.lower()
                or not isinstance(quote, str) or not quote.strip()):
            raise ValueError(f"public API approval evidence is absent: {qualified}")
        usage = entry.get("usage_quote", "")
        if "usage_quote" in entry and (not isinstance(usage, str) or not usage.strip()):
            raise ValueError(f"public API evidence quote is absent: {qualified}")
        evidence = quote + ("\n" + usage if usage else "")
        public_section = _declares_public_api(evidence)
        module_name = relative[:-3].replace("/", ".")
        if module_name.endswith(".__init__"):
            module_name = module_name[:-9]
        import_name = module_name + "." + name
        supported_usage = _has_supported_api_usage(evidence, name, import_name)
        if (("__all__" in evidence and not public_section)
                or not (public_section or supported_usage)):
            raise ValueError(f"documentation is not a public API declaration: {qualified}")
        path = entry.get("documentation_path", "")
        document = _exception_evidence_path(root, path)
        if pins is None:
            digest = entry.get("documentation_sha256")
        else:
            if "documentation_sha256" in entry:
                raise ValueError(f"mixed public API documentation hashes: {qualified}")
            used_paths.add(path)
            digest = pins.get(path)
        if document not in documents:
            raw = _read_exception_evidence(document)
            documents[document] = raw, hashlib.sha256(raw).hexdigest()
        raw, actual = documents[document]
        if (not isinstance(digest, str)
                or not re.fullmatch(r"[0-9a-f]{64}", digest)
                or digest != actual):
            raise ValueError(f"public API documentation hash is stale: {qualified}")
        encoding = "utf-8"
        if document.suffix == ".py":
            lines = iter(raw.splitlines(keepends=True))
            encoding, _ = tokenize.detect_encoding(lambda: next(lines, b""))
        text = raw.decode(encoding)
        markdown = document.suffix.lower() in {".md", ".markdown"}
        if markdown:
            text = _visible_markdown(text)
        # A reviewed quote may join documented usage lines with semicolons;
        # every excerpt must still occur in the pinned document. Formatting
        # line wraps do not change the evidence.
        normalized = " ".join(text.split())
        documented_quotes = [quote]
        if usage:
            documented_quotes.append(usage)
        for documented_quote in documented_quotes:
            normalized_quote = " ".join(documented_quote.split())
            excerpts = [" ".join(part.split()) for part in documented_quote.split(";")]
            if (normalized_quote not in normalized
                    and not all(part and part in normalized for part in excerpts)):
                raise ValueError(f"public API evidence quote is absent: {qualified}")
        if not _mentions_api_name(text, name):
            raise ValueError(f"documentation does not name the exact API: {qualified}")
        documentation_tree = ast.parse(raw) if document.suffix == ".py" else None
        bare_name: str | None = name
        if markdown:
            declared, examples = _markdown_api_evidence(text, name, import_name)
            actual_public_section = public_section and declared
        else:
            declaration_text = text
            if documentation_tree is not None:
                # A different binding in the documenting module owns the bare name.
                # Only a qualified reference can identify the requested export.
                if document != module and _has_competing_binding(
                    documentation_tree, document.relative_to(root.resolve()), name, import_name,
                ):
                    bare_name = None
                declaration_text = _python_public_api_declaration_text(
                    documentation_tree, text, bare_name or import_name,
                )
            actual_public_section = public_section and _declares_public_api(declaration_text)
            if actual_public_section and bare_name is None:
                actual_public_section = _has_supported_api_usage(
                    declaration_text, None, import_name,
                )
            # A Python definition is not a documented usage example.
            # Only the module documentation can establish supported usage.
            examples = [ast.get_docstring(documentation_tree) or ""
                        if documentation_tree is not None else text]
        actual_usage = supported_usage and any(
            _has_supported_api_usage(example, bare_name, import_name) for example in examples
        )
        if not (actual_public_section or actual_usage):
            raise ValueError(f"public API declaration is absent from documentation: {qualified}")
        identities.add(identity)
        approved[qualified] = module
    if pins is not None and pins.keys() - used_paths:
        raise ValueError("unused public API documentation hash")
    return approved


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=_DEFAULT_ROOT)
    parser.add_argument(
        "--budget", type=int, default=None,
        help="override DEAD_EXPORT_BUDGET (tests and local what-ifs; "
             "CI runs the embedded constant)",
    )
    parser.add_argument(
        "--list", action="store_true",
        help="print every dead export (sorted) — the opportunistic "
             "cleanup worklist, and the KNOWN_DEAD refresh source",
    )
    parser.add_argument(
        "--public-api-exceptions", type=Path, default=None,
        help="explicit reviewed approval register with exact symbol and "
             "current documentation evidence; no exceptions by default",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    if not root.is_dir():
        print(f"[dead-exports] usage error: --root {root} is not a directory")
        return 2
    budget = DEAD_EXPORT_BUDGET if args.budget is None else args.budget

    try:
        core = (root / "core").resolve()
        runtime_files = runtime_universe.runtime_file_universe(root)
        files = _core_exports(core, runtime_files)
        if not files:
            print(f"[dead-exports] error: no censusable core/ modules "
                  f"under {root} — wrong tree?")
            return 1
        candidates = census_candidates(files)
        if not candidates:
            # Anti-vacuity: a tree with censusable modules but ZERO
            # candidates means the def collection went vacuous — a
            # pass earned by measuring nothing is not a pass.
            print(f"[dead-exports] error: zero public module-level "
                  f"candidates across {len(files)} core/ modules under "
                  f"{root} — census went vacuous")
            return 1
        referenced = referenced_names(candidates, _reference_files(root, runtime_files))
    except SyntaxError as err:
        print(f"[dead-exports] error: unparseable module: {err}")
        return 1

    dead = sorted(set(candidates) - referenced)
    if args.list:
        for name in dead:
            print(name)

    if args.public_api_exceptions is not None:
        try:
            approved = _documented_public_api_exceptions(
                root, args.public_api_exceptions,
            )
        except (ValueError, OSError, SyntaxError) as err:
            print(f"[dead-exports] error: invalid public API exceptions: {err}")
            return 1
        exempted = {
            qualified.split(":")[1]
            for qualified, module in approved.items()
            if qualified.split(":")[1] in dead
            and candidates[qualified.split(":")[1]].resolve() == module
        }
        print(f"[dead-exports] {len(dead)} raw dead public export(s); "
              f"{len(exempted)} documented approval(s); "
              f"{len(dead) - len(exempted)} unapproved export(s).")
        for qualified, module in sorted(approved.items()):
            if (qualified.split(":")[1] in exempted
                    and candidates[qualified.split(":")[1]].resolve() == module):
                print(f"[dead-exports] approved documented API: {qualified}")
        dead = sorted(set(dead) - exempted)

    if len(dead) > budget:
        newly = sorted(set(dead) - KNOWN_DEAD)
        print(f"[dead-exports] {len(dead)} dead public export(s) in "
              f"core/ exceed the budget of {budget} "
              f"(+{len(dead) - budget}).")
        if newly:
            print("[dead-exports] newly dead (not in the diagnostic "
                  "snapshot):")
            for name in newly:
                print(f"  {name}")
        else:
            print("[dead-exports] every dead name is already in the "
                  "diagnostic snapshot — all dead exports:")
            for name in dead:
                print(f"  {name}")
        print(
            "[dead-exports] these names lack references in the censused runtime "
            "files. Review external API and dynamic registration contracts "
            "before removing or privatizing an export; use a leading underscore "
            "only for confirmed internals. The budget in "
            ".github/scripts/check_dead_public_exports.py only ever "
            "moves DOWN.",
        )
        return 1

    headroom = budget - len(dead)
    note = (f" — headroom {headroom}: lower DEAD_EXPORT_BUDGET to "
            f"{len(dead)}" if headroom else "")
    print(f"[dead-exports] {len(dead)} dead public export(s) across "
          f"{len(candidates)} censused core/ candidates, within the "
          f"budget of {budget}{note}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
