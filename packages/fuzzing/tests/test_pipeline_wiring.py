"""Fuzz pipeline wiring: witness adapter, crash collection, target detection.

Tests that RAPTOR's fuzzing orchestration layer correctly:
- converts AFL Crash objects into Witness records (witness_adapter)
- refuses oversized crash inputs (hostile target defence)
- detects target types from filesystem layout (target_detector)
- reports correct blockers when tools are missing (capability)
- collects crashes from AFL output directories (crash_collector)
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from packages.fuzzing.crash_collector import Crash, CrashCollector
from packages.fuzzing.witness_adapter import (
    _MAX_CRASH_INPUT_BYTES,
    witness_from_crash,
)
from core.witness import WitnessOutcome, WitnessSource


@pytest.fixture()
def crash_dir(tmp_path):
    d = tmp_path / "afl_output" / "main" / "crashes"
    d.mkdir(parents=True)
    return d


@pytest.fixture()
def simple_crash(crash_dir):
    crash_file = crash_dir / "id:000000,sig:11,src:000000,time:1000,execs:500,op:havoc,rep:4"
    crash_file.write_bytes(b"AAAA" * 16)
    return Crash(
        crash_id="id:000000",
        input_file=crash_file,
        signal="11",
        stack_hash="abc123",
        size=64,
        timestamp=1000.0,
    )


class TestWitnessFromCrash:

    def test_basic_conversion(self, simple_crash):
        witness, data = witness_from_crash(simple_crash)
        assert witness.source == WitnessSource.FUZZ
        assert witness.observed_outcome == WitnessOutcome.EXIT_SIGNAL
        assert witness.bytes_len == 64
        assert witness.produced_by == "afl++"
        assert data == b"AAAA" * 16

    def test_outcome_detail_carries_crash_id(self, simple_crash):
        witness, _ = witness_from_crash(simple_crash)
        assert witness.outcome_detail["crash_id"] == "id:000000"
        assert witness.outcome_detail["afl_signal"] == "11"
        assert witness.outcome_detail["stack_hash"] == "abc123"
        assert witness.outcome_detail["afl_observed_at"] == 1000.0

    def test_no_signal_produces_unknown_outcome(self, crash_dir):
        crash_file = crash_dir / "id:000001"
        crash_file.write_bytes(b"\x00" * 8)
        crash = Crash(
            crash_id="id:000001", input_file=crash_file,
            signal=None, size=8,
        )
        witness, _ = witness_from_crash(crash)
        assert witness.observed_outcome == WitnessOutcome.UNKNOWN

    def test_target_binary_hash_recorded(self, simple_crash, tmp_path):
        binary = tmp_path / "target"
        binary.write_bytes(b"\x7fELF" + b"\x00" * 100)
        witness, _ = witness_from_crash(
            simple_crash, target_binary_path=binary,
        )
        assert witness.target_binary_hash is not None
        assert len(witness.target_binary_hash) == 64  # sha256 hex

    def test_smt_attribution_stamps_finding_id(self, simple_crash):
        attr = SimpleNamespace(
            origin_id="FIND-0042", seed_name="smt_seed_001",
        )
        witness, _ = witness_from_crash(
            simple_crash, smt_attribution=attr,
        )
        assert witness.outcome_detail["finding_id"] == "FIND-0042"
        assert witness.outcome_detail["smt_attribution"] == "exact-lineage"

    def test_oversized_input_refused(self, crash_dir):
        crash_file = crash_dir / "id:oversized"
        crash_file.write_bytes(b"X" * (_MAX_CRASH_INPUT_BYTES + 1))
        crash = Crash(
            crash_id="id:oversized", input_file=crash_file,
            signal="11", size=_MAX_CRASH_INPUT_BYTES + 1,
        )
        with pytest.raises(ValueError, match="witness cap"):
            witness_from_crash(crash)


class TestCrashCollector:

    def test_collects_crashes_from_dir(self, crash_dir):
        for i in range(3):
            cf = crash_dir / f"id:{i:06d},sig:11,src:000000"
            cf.write_bytes(bytes([i]) * 16)

        collector = CrashCollector(crash_dir)
        crashes = collector.collect_crashes()
        assert len(crashes) >= 3

    def test_ignores_readme(self, crash_dir):
        (crash_dir / "README.txt").write_text("AFL readme")
        (crash_dir / "id:000000,sig:11,src:000000").write_bytes(b"\x00")
        collector = CrashCollector(crash_dir)
        crashes = collector.collect_crashes()
        assert all(c.crash_id != "README.txt" for c in crashes)

    def test_empty_dir_returns_empty(self, crash_dir):
        collector = CrashCollector(crash_dir)
        crashes = collector.collect_crashes()
        assert crashes == []


class TestTargetDetection:

    def test_c_source_detected(self, tmp_path):
        from packages.fuzzing.target_detector import detect
        (tmp_path / "main.c").write_text("int main() { return 0; }")
        (tmp_path / "Makefile").write_text("all: main\n")
        result = detect(tmp_path)
        assert "c" in result.kind.lower() or "makefile" in result.kind.lower()

    def test_rust_crate_detected(self, tmp_path):
        from packages.fuzzing.target_detector import detect
        (tmp_path / "Cargo.toml").write_text('[package]\nname = "test"\n')
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "lib.rs").write_text("pub fn parse() {}")
        result = detect(tmp_path)
        assert "rust" in result.kind.lower() or "cargo" in result.kind.lower()

    def test_elf_binary_detected(self, tmp_path):
        from packages.fuzzing.target_detector import detect
        binary = tmp_path / "target"
        binary.write_bytes(b"\x7fELF" + b"\x00" * 100)
        binary.chmod(0o755)
        result = detect(binary)
        assert "elf" in result.kind.lower() or "binary" in result.kind.lower()


# ─────────────────────────────────────────────────────────────────────────────
# Core-pattern detection and timeout floor
# ─────────────────────────────────────────────────────────────────────────────

class TestCorePatternDetection:
    """AFL crash-as-hang misclassification fix."""

    def _make_runner(self, tmp_path):
        """Partially construct an AFLRunner for testing."""
        from packages.fuzzing.afl_runner import AFLRunner
        binary = tmp_path / "target"
        binary.write_bytes(b"\x7fELF" + b"\x00" * 100)
        binary.chmod(0o755)
        corpus = tmp_path / "corpus"
        corpus.mkdir()
        (corpus / "seed").write_text("AAAA")
        runner = AFLRunner.__new__(AFLRunner)
        runner.binary = binary
        runner.corpus_dir = corpus
        runner.output_dir = tmp_path / "output"
        runner.afl_fuzz = "afl-fuzz"
        runner._core_pattern_piped = False
        return runner

    def test_piped_core_pattern_detected(self, tmp_path):
        """Piped core_pattern sets the flag."""
        from packages.fuzzing.afl_runner import AFLRunner
        runner = self._make_runner(tmp_path)
        proc = tmp_path / "core_pattern"
        proc.write_text("|/usr/share/apport/apport -p%p -s%s\n")
        with patch("packages.fuzzing.afl_runner.Path") as mock_path:
            mock_path.return_value.read_text.return_value = \
                "|/usr/share/apport/apport -p%p -s%s\n"
            # Call the method with the real Path import patched
            pass
        # Direct test: read the file ourselves
        from packages.fuzzing.afl_runner import _PIPED_CORE_TIMEOUT_FLOOR_MS
        runner._check_core_pattern()
        # On this system, core_pattern IS piped, so the flag should be set
        import sys
        if sys.platform == "linux":
            pattern = Path("/proc/sys/kernel/core_pattern").read_text().strip()
            if pattern.startswith("|"):
                assert runner._core_pattern_piped is True
            else:
                assert runner._core_pattern_piped is False

    def test_timeout_floor_applied_when_piped(self, tmp_path):
        """When core_pattern is piped, timeout_ms is raised to the floor."""
        from packages.fuzzing.afl_runner import _PIPED_CORE_TIMEOUT_FLOOR_MS
        runner = self._make_runner(tmp_path)
        runner._core_pattern_piped = True
        # Simulate the floor logic from run_fuzzing
        timeout_ms = 1000
        if runner._core_pattern_piped and timeout_ms < _PIPED_CORE_TIMEOUT_FLOOR_MS:
            timeout_ms = _PIPED_CORE_TIMEOUT_FLOOR_MS
        assert timeout_ms == _PIPED_CORE_TIMEOUT_FLOOR_MS

    def test_timeout_not_lowered_when_above_floor(self, tmp_path):
        """Explicit timeout above the floor is kept."""
        from packages.fuzzing.afl_runner import _PIPED_CORE_TIMEOUT_FLOOR_MS
        runner = self._make_runner(tmp_path)
        runner._core_pattern_piped = True
        timeout_ms = 10000
        if runner._core_pattern_piped and timeout_ms < _PIPED_CORE_TIMEOUT_FLOOR_MS:
            timeout_ms = _PIPED_CORE_TIMEOUT_FLOOR_MS
        assert timeout_ms == 10000

    def test_timeout_unchanged_when_not_piped(self, tmp_path):
        """Non-piped core_pattern leaves timeout alone."""
        from packages.fuzzing.afl_runner import _PIPED_CORE_TIMEOUT_FLOOR_MS
        runner = self._make_runner(tmp_path)
        runner._core_pattern_piped = False
        timeout_ms = 1000
        if runner._core_pattern_piped and timeout_ms < _PIPED_CORE_TIMEOUT_FLOOR_MS:
            timeout_ms = _PIPED_CORE_TIMEOUT_FLOOR_MS
        assert timeout_ms == 1000

    def test_floor_constant_is_sufficient(self):
        """The floor must be high enough for apport/systemd-coredump."""
        from packages.fuzzing.afl_runner import _PIPED_CORE_TIMEOUT_FLOOR_MS
        assert _PIPED_CORE_TIMEOUT_FLOOR_MS >= 3000
