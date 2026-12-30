"""Lifecycle and trust-gate tests for libexec/raptor-validation-helper.

Stage 0 starts the run record; any failure after that point must flip
the record to 'failed' rather than strand it in 'running'. The stage E
dynamic-execution gates must all resolve the project 'dynamic' marker
against the run's --target, not the launcher cwd fallback. Colocated
with the run-lifecycle CLI tests.
"""

import importlib.util
import os
import subprocess
import sys
from importlib.machinery import SourceFileLoader
from pathlib import Path
from unittest.mock import patch

import pytest

from core.testing.standalone_cli import standalone_cli_env
from core.json import load_json
from core.run.metadata import RUN_METADATA_FILE

pytestmark = pytest.mark.fresh_process(whole_file=True)

REPO_ROOT = Path(__file__).resolve().parents[3]
HELPER = str(REPO_ROOT / "libexec" / "raptor-validation-helper")


def _load_helper():
    loader = SourceFileLoader("raptor_validation_helper", HELPER)
    spec = importlib.util.spec_from_loader("raptor_validation_helper", loader)
    mod = importlib.util.module_from_spec(spec)
    with pytest.MonkeyPatch.context() as mp, patch.object(sys, "path", sys.path.copy()):
        mp.setenv("_RAPTOR_TRUSTED", "1")
        loader.exec_module(mod)
    return mod


def _run_stage0(tmp_path: Path, *extra: str, no_bridge: bool = True):
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    target = tmp_path / "target"
    target.mkdir(exist_ok=True)
    (target / "a.c").write_text("int add(int a, int b) { return a + b; }\n")
    out = tmp_path / "out"
    env = os.environ.copy()
    env["HOME"] = str(home)
    env["_RAPTOR_TRUSTED"] = "1"
    env.pop("RAPTOR_CALLER_DIR", None)
    args = [sys.executable, HELPER, "0", "--target", str(target),
            "--out", str(out)]
    if no_bridge:
        args.append("--no-bridge")
    args.extend(extra)
    # Parent consent verification shares this fixture-owned key directory.
    keys = tmp_path / "xdg"
    with standalone_cli_env(env=env, data_home=keys) as child_env:
        child_env.update(HOME=str(home), RAPTOR_REGISTRY_HOME=str(home / ".raptor"))
        result = subprocess.run(args, capture_output=True, text=True, env=child_env, timeout=30)
    return result, out


class TestStage0Stranding:

    def test_invalid_sanitizer_cut_mode_marks_run_failed(self, tmp_path):
        result, out = _run_stage0(tmp_path, "--sanitizer-cut", "bogus")
        assert result.returncode != 0
        # The run record was created by start_run before the mode was
        # resolved — it must end 'failed', never a phantom 'running'.
        meta = load_json(out / RUN_METADATA_FILE)
        assert meta is not None, result.stderr
        assert meta["status"] == "failed"

    def test_valid_sanitizer_cut_mode_still_starts_run(self, tmp_path):
        result, out = _run_stage0(tmp_path, "--sanitizer-cut", "off")
        assert result.returncode == 0, result.stderr
        assert "OUTPUT_DIR=" in result.stdout
        # Stage 0 leaves the run in-flight for stages A-F/1.
        meta = load_json(out / RUN_METADATA_FILE)
        assert meta["status"] == "running"


class TestBridgeConfigMarker:

    def test_no_bridge_marker_rewritten_both_ways(self, tmp_path):
        # --no-bridge persists its opt-out for the D/E boundary
        # re-enrichment ...
        result, out = _run_stage0(tmp_path)
        assert result.returncode == 0, result.stderr
        assert load_json(out / "bridge-config.json") == {"no_bridge": True}
        # ... and a later stage-0 run WITHOUT the flag on the same out
        # dir must clear the stale opt-out — the marker is rewritten
        # to each invocation's truth, never left sticky.
        result, out = _run_stage0(tmp_path, no_bridge=False)
        assert result.returncode == 0, result.stderr
        assert load_json(out / "bridge-config.json") == {"no_bridge": False}


class TestStage0ConsentRecord:
    """Stage 0 persists the explicit consent tri-states as the MAC'd
    run record (and removes a stale one on a no-flags run), through
    the real CLI path."""

    def test_explicit_flags_persist_verified_record(self, tmp_path,
                                                    monkeypatch):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
        result, out = _run_stage0(tmp_path, "--no-dynamic", "--build")
        assert result.returncode == 0, result.stderr
        from packages.exploitability_validation.trust_consent import (
            load_consent,
        )
        rec = load_consent(out)
        assert rec is not None
        assert (rec.dynamic, rec.build) == (False, True)
        assert rec.provenance == "record"

    def test_no_flags_run_removes_stale_record(self, tmp_path,
                                               monkeypatch):
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
        result, out = _run_stage0(tmp_path, "--no-dynamic")
        assert result.returncode == 0, result.stderr
        assert (out / "trust-consent.json").exists()
        # A later stage 0 on the same out dir WITHOUT flags must not
        # leave the previous run's denial looking current (same
        # rewrite-both-ways doctrine as bridge-config above).
        result, out = _run_stage0(tmp_path)
        assert result.returncode == 0, result.stderr
        assert not (out / "trust-consent.json").exists()
        # The out-of-band mint state must be cleared WITH the record:
        # a leftover state file would read as deletion-of-denial and
        # deny the run's dynamic channels fail-closed.
        from packages.exploitability_validation.trust_consent import (
            load_consent as load_consent_after,
        )
        assert load_consent_after(out) is None


class TestWitnessExecutionGate:

    def test_gate_receives_run_target_and_run_dir(self, tmp_path,
                                                  monkeypatch, capsys):
        # The project 'dynamic' marker's one-target rule must be
        # resolved from the run's --target (like the sibling sink-watch
        # and symbolic-replay gates), not from the launcher cwd — and
        # the marker lookup must be routed to the RUN PIN's project by
        # passing the workdir as run_dir (an omitted run_dir consults
        # the ambient session project, wrong in both directions).
        mod = _load_helper()
        trust = pytest.importorskip("core.project.trust")
        ws = pytest.importorskip(
            "packages.exploitability_validation.witness_stage")
        seen = {}

        def fake_gate(explicit, *, banner=True, target_path=None,
                      run_dir=None):
            seen["target_path"] = target_path
            seen["run_dir"] = run_dir
            return trust.TrustResolution(False, "default", None, "run-pin")

        def never(*args, **kwargs):
            raise AssertionError("must not execute when gate refuses")

        monkeypatch.setattr(trust, "resolve_dynamic_validation_detail",
                            fake_gate)
        monkeypatch.setattr(ws, "eligible_findings",
                            lambda findings: list(findings))
        monkeypatch.setattr(ws, "run_witness_stage", never)

        data = {"findings": [{"id": "FIND-1"}]}
        mod._run_witness_execution(str(tmp_path), str(tmp_path / "tree"),
                                   data, dynamic=None)
        assert seen["target_path"] == str(tmp_path / "tree")
        assert Path(seen["run_dir"]) == tmp_path
        assert "dynamic execution not granted" in capsys.readouterr().out
