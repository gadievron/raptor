"""Schedule the main nightly selection after pytest applies all collection hooks."""

from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import xml.etree.ElementTree as ET

import pytest

PARTITIONS = ("main", "main-2", "main-3", "main-4", "main-5", "main-6")
# Sum setup, call and teardown seconds from run 18206391332. Round the
# long tail below ten seconds to a common cost, including new files.
SECONDS = {
    ".github/scripts/tests/test_check_env_docs.py": 22,
    ".github/scripts/tests/test_check_launch_contracts.py": 75,
    ".github/scripts/tests/test_check_scripts_isolation.py": 25,
    ".github/scripts/tests/test_check_transcript_seam.py": 15,
    ".github/tests/test_approval_surface_registry.py": 18,
    ".github/tests/test_check_report_writer_closure.py": 21,
    ".github/tests/test_check_run_dir_reads.py": 12,
    ".github/tests/test_crlf_line_model_census.py": 19,
    ".github/tests/test_redos_idiom_census.py": 149,
    ".github/tests/test_test_scope.py": 46,
    ".github/tests/test_wire_profile_census.py": 21,
    "core/analysis/tests/test_joern_lines.py": 19,
    "core/audit/tests/test_callee_unreviewed_participants.py": 120,
    "core/audit/tests/test_compiler_sweep.py": 15,
    "core/audit/tests/test_compiler_walk_memory_ownership.py": 11,
    "core/audit/tests/test_differential_cold_copy_cache.py": 21,
    "core/audit/tests/test_e2e.py": 11,
    "core/audit/tests/test_interrupted_audit_continues.py": 196,
    "core/audit/tests/test_joern_exit_release.py": 121,
    "core/audit/tests/test_knowledge_runtime_delivery_integration.py": 75,
    "core/audit/tests/test_no_review_succeeded.py": 119,
    "core/audit/tests/test_original_G_warm_hybrid_generations.py": 80,
    "core/audit/tests/test_precondition_reporting_original_G.py": 153,
    "core/audit/tests/test_prefilter.py": 16,
    "core/audit/tests/test_resume_after_an_update.py": 224,
    "core/audit/tests/test_sanwit_extract_linear.py": 13,
    "core/audit/tests/test_source_view.py": 62,
    "core/audit/tests/test_status_vocabulary_census.py": 20,
    "core/audit/tests/test_stop_while_recording_a_review.py": 464,
    "core/binary/tests/test_pe_hostile.py": 10,
    "core/binary/tests/test_pe_tables_hostile.py": 12,
    "core/coverage/tests/test_journal_containment.py": 18,
    "core/coverage/tests/test_merge_cap_scale.py": 78,
    "core/coverage/tests/test_reader_budget_trace_ownership.py": 12,
    "core/git/tests/test_run_git.py": 20,
    "core/json/tests/test_save_json_bypass_census.py": 19,
    "core/llm/dispatcher/tests/test_stream_stall_watchdog.py": 27,
    "core/llm/tests/test_route_gate_run_dir_census.py": 22,
    "core/run/tests/test_verdict_tri_state.py": 17,
    "core/schema_constants/tests/test_severity_rank.py": 17,
    "core/security/tests/test_sanitise_clip_census.py": 19,
    "core/startup/tests/test_cli_smoke.py": 14,
    "core/startup/tests/test_project_path.py": 82,
    "core/taint/tests/test_engine_hostile.py": 31,
    "core/taint/tests/test_paths_hostile.py": 22,
    "core/taint/tests/test_summaries_hostile.py": 36,
    "core/testing/tests/test_annotation_fifo_release_ownership.py": 11,
    "core/testing/tests/test_build_script_fifo_worker_ownership.py": 12,
    "core/testing/tests/test_capture_fixture_setup_observer_ownership.py": 20,
    "core/testing/tests/test_cli_launch_inventory.py": 73,
    "core/testing/tests/test_compact_writer_worker_ownership.py": 17,
    "core/testing/tests/test_composite_registry_ownership.py": 70,
    "core/testing/tests/test_descriptor_observer_setup_ownership.py": 20,
    "core/testing/tests/test_egress_fixture_lifetime.py": 61,
    "core/testing/tests/test_fifo_operation_observer_setup_ownership.py": 30,
    "core/testing/tests/test_filesystem_worker_ownership.py": 17,
    "core/testing/tests/test_foreign_import_worker_ownership.py": 16,
    "core/testing/tests/test_infile_registry_ownership.py": 90,
    "core/testing/tests/test_llm_worker_ownership.py": 10,
    "core/testing/tests/test_multi_holder_observer_setup_ownership.py": 29,
    "core/testing/tests/test_pipe_binding_acquisition_setup_ownership.py": 27,
    "core/testing/tests/test_pipe_setup_observer_metadata_ownership.py": 32,
    "core/testing/tests/test_security_mock_scope.py": 66,
    "core/testing/tests/test_source_cache_worker_ownership.py": 16,
    "core/testing/tests/test_thread_worker_ownership.py": 52,
    "core/testing/tests/test_throttle_signal_worker_ownership.py": 23,
    "core/testing/tests/test_worker_setup_publication_ownership.py": 16,
    "packages/binary_analysis/tests/test_macho_hostile.py": 12,
    "packages/joern/tests/test_netns_forwarder_boot.py": 10,
    "packages/openant/tests/test_cli_exit_paths.py": 10,
    "packages/openant/tests/test_phase1b_integration.py": 11,
    "packages/sca/calibration/tests/test_refit_joint.py": 10,
    "packages/sca/tests/test_findings_read_budgets.py": 12,
    "packages/sca/tests/test_perf_baseline.py": 27,
}


def schedule(files):
    """Place long files first. Break ties independently of pytest's shuffle."""
    shards = {name: [] for name in PARTITIONS}
    loads = dict.fromkeys(shards, 0)
    for path in sorted(files, key=lambda p: (-SECONDS.get(p, 3), p)):
        owner = min(loads, key=loads.get)
        shards[owner].append(path)
        loads[owner] += SECONDS.get(path, 3) + 5  # interpreter and collection
    return shards


def _digest(nodes):
    return hashlib.sha256(json.dumps(sorted(nodes)).encode()).hexdigest()


def pytest_addoption(parser):
    parser.addoption("--nightly-file-digest")


def _run_file(path, digest, directory, options, environment):
    directory.mkdir()
    report = directory / "result.xml"
    env = dict(environment, RAPTOR_PYTEST_GUARD_REPORT=str(directory / "guards.json"))
    # Stay in the watchdog's process group, including on controller failure.
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "nightly_slow_shards",
         "-p", "core.testing.pytest_progress", "--nightly-file-digest", digest,
         "-o", f"cache_dir={directory / 'cache'}", *options, path,
         "-q", "--durations=25", f"--junitxml={report}"],
        env=env, check=False,
    )
    suites = ET.parse(report).findall("testsuite")
    if not any(suite.find("testcase") is not None for suite in suites):
        raise ValueError(f"No test cases in {report}")
    return result.returncode, suites


_REPORTS = pytest.StashKey[list[ET.Element]]()


@pytest.hookimpl(tryfirst=True)
def pytest_runtestloop(session):
    config = session.config
    digest = config.getoption("nightly_file_digest")
    if digest:
        if _digest(item.nodeid for item in session.items) != digest:
            raise pytest.UsageError("isolated nightly selection differs from full collection")
        return None  # normal pytest execution inside a file
    if session.testsfailed or not session.items:
        return None  # let pytest report collection failures

    groups = defaultdict(list)
    for item in session.items:
        groups[item.nodeid.partition("::")[0]].append(item.nodeid)
    digests = {path: _digest(nodes) for path, nodes in groups.items()}
    plan = schedule(groups)
    partition = os.environ["SLOW_PARTITION"]
    files = plan[partition]
    if not files:
        raise pytest.UsageError("empty nightly partition")
    root = Path(os.environ["RUNNER_TEMP"])
    (root / "slow-plan.json").write_text(json.dumps([plan, digests], sort_keys=True))
    work = root / "slow-files"
    work.mkdir()
    options = ["-m", config.option.markexpr]
    options.extend(arg for arg in config.invocation_params.args
                   if arg.startswith(("--ignore=", "--deselect=")))
    progress = config.pluginmanager.get_plugin("bounded-node-progress")
    reports = []
    complete = True
    environment = os.environ.copy()

    def run(index, path):
        progress.record("start", path)
        return _run_file(path, digests[path], work / str(index), options, environment)

    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = {pool.submit(run, i, path): path for i, path in enumerate(files)}
        for future in as_completed(pending):
            path = pending[future]
            try:
                code, suites = future.result()
                reports.extend(suites)
            except (OSError, ValueError, ET.ParseError) as error:
                complete = False
                print(f"{path}: {error}", file=sys.stderr)
                code = 1
            if code:
                session.testsfailed += 1
                progress.record("report", path, when="call", outcome="failed")
                print(f"Failed nightly file: {path}", file=sys.stderr)
                if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
                    with open(summary, "a", encoding="utf-8") as stream:
                        print(f"- Failed nightly file `{path}`", file=stream)
            progress.record("finish", path)
    if complete:
        config.stash[_REPORTS] = reports
    return True


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_sessionfinish(session, exitstatus):
    result = yield
    config = session.config
    if _REPORTS in config.stash:
        reports = config.stash[_REPORTS]
        # Include skipped modules from broad collection exactly once.
        if os.environ["SLOW_PARTITION"] == PARTITIONS[0]:
            reports.extend(ET.parse(config.option.xmlpath).findall("testsuite"))
        merged = ET.Element("testsuites")
        merged.extend(reports)
        ET.ElementTree(merged).write(Path(os.environ["RUNNER_TEMP"]) / "slow.xml",
                                     encoding="utf-8", xml_declaration=True)
    return result
