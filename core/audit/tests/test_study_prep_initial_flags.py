"""Actual study-prep argv assembly; no subprocess/model/backend launch."""
import subprocess
import sys
from core.audit import orchestrator as orch
from core.config import RaptorConfig


def test_manual_library_prep_uses_initial_isolated_no_bytecode_python(tmp_path, monkeypatch):
    target, library, out = tmp_path / "target", tmp_path / "library", tmp_path / "out"
    target.mkdir()
    library.mkdir()
    out.mkdir()
    config = orch.OrchestratorConfig(target,out,study_libraries=[(str(library),"owned")],
                                    no_study_libraries=True)
    captured = []
    def prep(cmd, *, env, timeout, study_queue=None):
        captured.append((cmd,env,timeout,study_queue))
        assert cmd[:3] == [sys.executable,"-I","-B"]
        assert cmd[3].endswith("/libexec/raptor-study-prep")
        assert cmd[4] == str(library) and cmd[5] == str(out / "study" / "lib-owned")
        assert env["_RAPTOR_TRUSTED"] == "1" and timeout > 0
        # Stop at the actual prep seam; no mechanical or model work follows.
        return subprocess.CompletedProcess(cmd,1,stdout="",stderr="owned no-work stop")
    monkeypatch.setattr(RaptorConfig,"get_llm_env",lambda: {})
    monkeypatch.setattr(orch,"_run_study_prep",prep)
    queue = orch.StudyQueue()
    orch._run_library_studies(config,queue,{"files":[]})
    assert len(captured) == 1 and captured[0][3] is queue
