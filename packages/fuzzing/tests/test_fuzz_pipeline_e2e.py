"""E2E orchestration tests for the /fuzz pipeline.

Tests RAPTOR's fuzzing orchestrator contracts — the wiring between
plan(), execute(), corpus preparation, telemetry, and output directory
layout — with the actual AFL/libFuzzer subprocess calls mocked out.
The tests verify that RAPTOR does its job, not that AFL works.
"""

import json
import os
import shutil
import tempfile
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from core.binary.inspect import InspectResult
from packages.fuzzing.capability import CapabilityReport
from packages.fuzzing.orchestrator import CampaignPlan, FuzzingOrchestrator
from packages.fuzzing.telemetry import FuzzingTelemetry


def _linux_caps():
    return CapabilityReport(
        platform="Linux", arch="x86_64", is_macos=False, is_linux=True,
        afl_fuzz="/usr/bin/afl-fuzz", afl_shmem_ok=True,
        clang="/usr/bin/clang", has_libfuzzer=True,
        has_address_sanitizer=True, has_undefined_sanitizer=True,
    )


def _make_elf(d: Path, name: str = "target") -> Path:
    p = d / name
    p.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 1024)
    p.chmod(0o755)
    return p


def _stub_afl_result(out_dir, *, crashes=0):
    """Build the result dict _run_afl would return."""
    afl_out = Path(out_dir) / "afl"
    afl_out.mkdir(parents=True, exist_ok=True)
    main = afl_out / "main"
    main.mkdir(exist_ok=True)
    (main / "fuzzer_stats").write_text("execs_done : 10000\npaths_found : 42\n")

    crashes_dir = None
    if crashes > 0:
        crashes_dir = main / "crashes"
        crashes_dir.mkdir(exist_ok=True)
        for i in range(crashes):
            (crashes_dir / f"id:{i:06d},sig:11").write_bytes(
                f"crash-{i}".encode())

    return {
        "fuzzer": "afl",
        "campaign_failed": False,
        "crashes": crashes,
        "crashes_dir": str(crashes_dir) if crashes_dir else None,
        "crash_inputs_left_out": [],
        "stats": {"execs_done": "10000", "paths_found": "42"},
        "input_mode": "stdin",
        "telemetry": str(Path(out_dir) / "fuzz-summary.json"),
        "events": str(Path(out_dir) / "fuzz-events.jsonl"),
    }


@pytest.fixture
def run_dir(tmp_path):
    d = tmp_path / "fuzz-run"
    d.mkdir()
    return d


@pytest.fixture
def elf_binary(tmp_path):
    return _make_elf(tmp_path)


@pytest.fixture
def orchestrator():
    with patch("packages.fuzzing.orchestrator.probe_capabilities",
               return_value=_linux_caps()):
        return FuzzingOrchestrator()


@pytest.fixture
def runnable_plan(orchestrator, elf_binary):
    with patch.object(FuzzingOrchestrator, "_is_libfuzzer_instrumented",
                      return_value=False), \
         patch("packages.fuzzing.orchestrator._inspect_binary",
               return_value=InspectResult(returncode=0)):
        plan = orchestrator.plan(elf_binary)
    assert plan.can_run
    assert plan.fuzzer == "afl"
    return plan


class TestExecuteOutputDirectoryContract:

    def test_plan_and_capability_json_written(
            self, orchestrator, runnable_plan, run_dir):
        result = _stub_afl_result(run_dir, crashes=0)
        with patch.object(orchestrator, "_run_afl", return_value=result):
            orchestrator.execute(
                runnable_plan, out_dir=run_dir, duration_seconds=10,
                binary_understand=False, record_witnesses=False)

        assert (run_dir / "fuzzing_plan.json").exists()
        assert (run_dir / "capability_report.json").exists()

        plan_data = json.loads((run_dir / "fuzzing_plan.json").read_text())
        assert plan_data["fuzzer"] == "afl"
        assert "target" in plan_data
        assert "kind" in plan_data["target"]

    def test_capability_report_has_platform(
            self, orchestrator, runnable_plan, run_dir):
        result = _stub_afl_result(run_dir, crashes=0)
        with patch.object(orchestrator, "_run_afl", return_value=result):
            orchestrator.execute(
                runnable_plan, out_dir=run_dir, duration_seconds=10,
                binary_understand=False, record_witnesses=False)

        caps = json.loads((run_dir / "capability_report.json").read_text())
        assert caps["platform"] == "Linux"

    def test_corpus_metadata_written(
            self, orchestrator, runnable_plan, run_dir):
        result = _stub_afl_result(run_dir, crashes=0)
        with patch.object(orchestrator, "_run_afl", return_value=result):
            orchestrator.execute(
                runnable_plan, out_dir=run_dir, duration_seconds=10,
                binary_understand=False, record_witnesses=False)

        seed_json = run_dir / "seed-corpus.json"
        gen_json = run_dir / "generated-corpus.json"
        assert seed_json.exists() or gen_json.exists(), \
            "orchestrator must write corpus metadata"
        meta = seed_json if seed_json.exists() else gen_json
        data = json.loads(meta.read_text())
        assert "source" in data
        assert "seeds" in data
        assert isinstance(data["seeds"], int)

    def test_fuzzing_result_json_written(
            self, orchestrator, runnable_plan, run_dir):
        result = _stub_afl_result(run_dir, crashes=2)
        with patch.object(orchestrator, "_run_afl", return_value=result):
            ret = orchestrator.execute(
                runnable_plan, out_dir=run_dir, duration_seconds=10,
                binary_understand=False, record_witnesses=False)

        assert (run_dir / "fuzzing-result.json").exists()
        result_data = json.loads(
            (run_dir / "fuzzing-result.json").read_text())
        assert result_data["fuzzer"] == "afl"
        assert result_data["crashes"] == 2


class TestExecuteResultDictContract:

    def test_afl_result_has_required_keys(
            self, orchestrator, runnable_plan, run_dir):
        result = _stub_afl_result(run_dir, crashes=3)
        with patch.object(orchestrator, "_run_afl", return_value=result):
            ret = orchestrator.execute(
                runnable_plan, out_dir=run_dir, duration_seconds=10,
                binary_understand=False, record_witnesses=False)

        assert ret["fuzzer"] == "afl"
        assert ret["crashes"] == 3
        assert ret["crashes_dir"] is not None
        assert "stats" in ret
        assert "telemetry" in ret
        assert "events" in ret
        assert "input_mode" in ret

    def test_zero_crash_result_has_none_crashes_dir(
            self, orchestrator, runnable_plan, run_dir):
        result = _stub_afl_result(run_dir, crashes=0)
        with patch.object(orchestrator, "_run_afl", return_value=result):
            ret = orchestrator.execute(
                runnable_plan, out_dir=run_dir, duration_seconds=10,
                binary_understand=False, record_witnesses=False)

        assert ret["crashes"] == 0
        assert ret["crashes_dir"] is None


class TestPlanNotRunnableGuard:

    def test_execute_raises_when_plan_cannot_run(self, orchestrator, run_dir):
        plan = CampaignPlan(
            target=MagicMock(path=Path("/dummy"), kind="pe-sys"),
            capabilities=_linux_caps())
        plan.blockers.append("Cannot fuzz kernel drivers")
        assert not plan.can_run
        with pytest.raises(RuntimeError, match="Cannot run plan"):
            orchestrator.execute(plan, out_dir=run_dir, duration_seconds=10)


class TestCorpusPreparation:

    def test_operator_corpus_bypasses_generation(
            self, orchestrator, runnable_plan, run_dir, tmp_path):
        corpus = tmp_path / "my-corpus"
        corpus.mkdir()
        (corpus / "seed1").write_bytes(b"hello")

        result = _stub_afl_result(run_dir, crashes=0)
        with patch.object(orchestrator, "_run_afl", return_value=result):
            orchestrator.execute(
                runnable_plan, out_dir=run_dir, duration_seconds=10,
                corpus_dir=corpus,
                binary_understand=False, record_witnesses=False)

        assert not (run_dir / "seed-corpus.json").exists()
        assert not (run_dir / "generated-corpus.json").exists()

    def test_builtin_corpus_fallback_has_manifest(
            self, orchestrator, runnable_plan, run_dir):
        with patch("packages.autonomous.CorpusGenerator",
                   side_effect=ImportError("no autonomous")):
            result = _stub_afl_result(run_dir, crashes=0)
            with patch.object(orchestrator, "_run_afl", return_value=result):
                orchestrator.execute(
                    runnable_plan, out_dir=run_dir, duration_seconds=10,
                    binary_understand=False, record_witnesses=False)

        seed_dir = run_dir / "seed-corpus"
        assert seed_dir.is_dir()
        manifest = seed_dir / "manifest.json"
        assert manifest.exists()
        data = json.loads(manifest.read_text())
        assert data["seed_count"] > 0


class TestCampaignPlanSummary:

    def test_plan_summary_mentions_fuzzer(self, runnable_plan):
        text = runnable_plan.summary()
        assert "afl" in text.lower()

    def test_plan_with_blockers_not_runnable(self):
        plan = CampaignPlan(
            target=MagicMock(path=Path("/dummy"), kind="source-c"),
            capabilities=_linux_caps())
        plan.blockers.append("needs libFuzzer harness")
        assert not plan.can_run
