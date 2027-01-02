"""/audit → /validate post-pass lifecycle seam — hermetic end-to-end.

The post-pass is a CHILD phase of a live parent run: its lifecycle
start must land in the PARENT RUN's pinned project. Pre-fix the child
``raptor-run-lifecycle start`` re-resolved the project ambiently
(session binding, then the last-activated ``.active`` default); when
another session bumped the machine-wide default mid-run, the child
resolved a DIFFERENT project whose target-match gate refused the
start ("target ... is outside project ...") — the post-pass then
skipped with ``skipped_reason="lifecycle start failed"`` and every
emitted finding stayed unvalidated.

Real ``raptor-run-lifecycle`` subprocesses run against a temp HOME +
RAPTOR_OUT_DIR (registry, ``.active`` symlink, sessions dir all under
the temp home); only the sandboxed ``claude -p`` dispatch is faked —
the pipeline plumbing is under test, not the LLM.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from types import EllipsisType, SimpleNamespace

import pytest

from core.testing.state_isolation import pin_user_state_dirs

_REPO_ROOT = Path(__file__).resolve().parents[3]

# The dispatch transport is faked (run_untrusted_networked patched) —
# clear the kill switch the root conftest sets.
pytestmark = pytest.mark.usefixtures("cc_spawn_machinery_enabled")


def _write_run_marker(run_dir: Path, *, command: str, target: Path,
                      project: str | EllipsisType | None = ..., status: str = "running",
                      ) -> None:
    """Write a ``.raptor-run.json`` run marker.

    ``project=...`` (the default) writes a pinned marker; passing the
    sentinel ``None`` writes an authoritative-projectless pin; omitting
    the key entirely (``project`` left as the module sentinel) is
    expressed by ``project="__legacy__"``.
    """
    meta: dict = {
        "version": 2,
        "command": command,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "status": status,
        "target_path": str(target),
    }
    if project != "__legacy__":
        meta["project"] = None if project is ... else project
        meta["project_source"] = "argv"
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / ".raptor-run.json").write_text(
        json.dumps(meta), encoding="utf-8")


@pytest.fixture
def seam(tmp_path, monkeypatch):
    """Two registered projects, ``.active`` pointing at the WRONG one,
    and a live parent audit run pinned to the right one."""
    home = tmp_path / "home"
    home.mkdir()
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    registry_home = home / ".raptor"
    out_base = tmp_path / "out"
    code = tmp_path / "code"
    code.mkdir()
    (code / "a.c").write_text("int f(void);\n", encoding="utf-8")
    other_target = tmp_path / "other"
    other_target.mkdir()

    # Pin before HOME changes so the helper can check the actual operator home.
    # Both parent bindings and lifecycle children must resolve the same base.
    pin_user_state_dirs(monkeypatch, registry_home)
    monkeypatch.setenv("HOME", str(home))
    for key in ("TMPDIR", "TEMP", "TMP"):
        monkeypatch.setenv(key, str(scratch))
    monkeypatch.setenv("RAPTOR_OUT_DIR", str(out_base))
    monkeypatch.setenv("_RAPTOR_TRUSTED", "1")
    monkeypatch.setenv("RAPTOR_DIR", str(_REPO_ROOT))
    # A live session's credential must not leak into the child — the
    # seam under test is exactly the sessionless/detached shape.
    monkeypatch.delenv("_RAPTOR_SCRATCH_AUTH", raising=False)
    monkeypatch.delenv("RAPTOR_SESSION_PID", raising=False)
    monkeypatch.delenv("RAPTOR_SESSION_TOKEN", raising=False)
    # Env-credential dispatch mode: the proxy mode would try to stand
    # up a real credential dispatcher.
    monkeypatch.delenv("RAPTOR_CC_CREDENTIAL_MODE", raising=False)

    projects_dir = registry_home / "projects"
    monkeypatch.setattr("core.project.project.DEFAULT_OUTPUT_BASE",
                        out_base / "projects")
    # No process-scoped --project override in this process.
    monkeypatch.setattr("core.run.pin._process_project", None)
    monkeypatch.setattr("core.run.pin._process_project_set", False)

    from core.project.project import ProjectManager
    mgr = ProjectManager(projects_dir=projects_dir)
    proj_out = out_base / "projects" / "projalpha"
    mgr.create("projalpha", str(code), output_dir=str(proj_out))
    mgr.create("projbeta", str(other_target),
               output_dir=str(out_base / "projects" / "projbeta"))
    # The mid-run default switch: another session's activity re-points
    # the machine-wide last-activated default at a different project.
    mgr.set_active("projbeta")

    parent = proj_out / "audit-parent-run"
    _write_run_marker(parent, command="audit", target=code,
                      project="projalpha")

    # Gate legs that need a human/sandbox or a claude binary.
    monkeypatch.setattr(
        "core.security.rule_of_two._session_has_human_terminal",
        lambda: True)
    monkeypatch.setattr("core.llm.cc_adapter.resolve_claude_cli",
                        lambda explicit=None: "/bin/true")

    def _fake_cc_dispatch(cmd, *args, **kwargs):
        # The faked LLM: write the terminal artifact the output probe
        # requires into the child run dir the dispatch names.
        run_dir = Path(kwargs["output"])
        (run_dir / "validation-report.md").write_text(
            "# Validation Report\n\n1 finding validated.\n",
            encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="done", stderr="")

    monkeypatch.setattr(
        "core.orchestration.skill_dispatch.run_untrusted_networked",
        _fake_cc_dispatch)
    monkeypatch.setattr(
        "core.llm.cc_probe.probe_cc_session_model",
        lambda _binary=None: "fake-model")

    return SimpleNamespace(code=code, proj_out=proj_out, parent=parent,
                           out_base=out_base, projects_dir=projects_dir)


def _finding_result():
    from core.audit.orchestrator import OrchestratorResult, ReviewOutcome
    r = OrchestratorResult()
    r.outcomes = [ReviewOutcome(
        file="a.c", function="f", status="finding", body="bug",
        hypothesis="", review_result=None, line=1,
    )]
    r.findings = 1
    r.reviewed = 1
    return r


def _postpass_record(out_dir: Path) -> dict:
    return json.loads(
        (out_dir / "validate-postpass.json").read_text(encoding="utf-8"))


# These integration checks exercise the shipped lifecycle subprocesses.
@pytest.mark.slow
@pytest.mark.fresh_process
class TestPostpassReachesRunningValidate:
    def test_postpass_starts_and_completes_in_the_parents_project(
            self, seam):
        # The field defect's exact shape: parent audit run live in its
        # pinned project, machine default pointing elsewhere. The
        # post-pass must still start — in the PARENT's project.
        from core.audit.validate import validate_findings
        validate_findings(_finding_result(), target_path=seam.code,
                          out_dir=seam.parent)

        record = _postpass_record(seam.parent)
        assert record["ran"] is True, record.get("skipped_reason")
        assert record["skipped_reason"] == ""
        validate_dir = Path(record["validate_dir"])
        # Landed as a sibling run in the parent run's pinned project —
        # never in the project the stale machine default names.
        assert validate_dir.parent == seam.proj_out
        meta = json.loads(
            (validate_dir / ".raptor-run.json").read_text(
                encoding="utf-8"))
        assert meta["command"] == "validate"
        assert meta["status"] == "completed"
        assert meta["project"] == "projalpha"
        assert (validate_dir / "validation-report.md").is_file()

    def test_legacy_parent_cannot_start_and_skips_cleanly(self, seam):
        # A pin-less (pre-series) parent marker gives the child nothing
        # to thread: it re-resolves ambiently, lands on the mismatching
        # machine default, and the start is genuinely refused. The
        # post-pass must skip cleanly with the recorded reason — this
        # is also the pre-fix behaviour, pinned as the legacy shape.
        _write_run_marker(seam.parent, command="audit", target=seam.code,
                          project="__legacy__")
        from core.audit.validate import validate_findings
        validate_findings(_finding_result(), target_path=seam.code,
                          out_dir=seam.parent)

        record = _postpass_record(seam.parent)
        assert record["ran"] is False
        # The skip record carries the helper's one-line refusal detail
        # — the bare constant left the operator with no lead on WHY.
        reason = record["skipped_reason"]
        assert reason.startswith("lifecycle start failed: ERROR: target ")
        assert "is outside project projbeta" in reason
        assert "\n" not in reason
        assert record["validate_dir"] is None
        # The follow-up command still reaches the operator.
        assert str(record["followup_command"]).startswith("/validate ")

    def test_poisoned_parent_pin_starts_standalone(self, seam):
        # A parent started with --out records its AMBIENT pin even
        # when that project's registered target does not contain the
        # parent's own target (get_output_dir's --out arm warns and
        # proceeds) — the marker then pins a project the target was
        # never inside. Threading that pin verbatim made the child
        # helper's target-match gate refuse the start
        # deterministically ("target ... is outside project ...");
        # the /validate post-pass of an exhaustive audit run skipped
        # with the bare "lifecycle start failed". The dispatcher must
        # vet the pin against the CHILD's target and start the child
        # standalone instead — outside the project's target, project
        # placement and trust markers do not apply.
        _write_run_marker(seam.parent, command="audit", target=seam.code,
                          project="projbeta")
        from core.audit.validate import validate_findings
        validate_findings(_finding_result(), target_path=seam.code,
                          out_dir=seam.parent)

        record = _postpass_record(seam.parent)
        assert record["ran"] is True, record.get("skipped_reason")
        validate_dir = Path(record["validate_dir"])
        # Standalone run: under the out base — never a refusal, never
        # a landing inside the mismatching project.
        assert validate_dir.parent == seam.out_base
        meta = json.loads(
            (validate_dir / ".raptor-run.json").read_text(
                encoding="utf-8"))
        assert meta["command"] == "validate"
        assert meta["status"] == "completed"
        assert meta.get("project") is None
        assert (validate_dir / "validation-report.md").is_file()

    def test_corrupt_registry_keeps_pin_and_records_the_refusal(
            self, seam, monkeypatch, caplog):
        # Unknown vet arm, end-to-end: the pin is HEALTHY (projalpha's
        # registered target contains the child target) but the
        # project's registry entry is corrupt JSON at child-start
        # time. The pin rides the process-scoped ``--project``
        # override — the only route that reaches the vet with a
        # corrupt registry: the parent-marker route already drops
        # missing/unparseable projects at pin RESOLUTION
        # (``resolve_witnessed_run_pin``'s registry check demotes to
        # authoritatively projectless). The vet cannot answer
        # (load() -> None, load_json strict=False) — the pin must
        # thread UNCHANGED and the helper's own gate adjudicates: it
        # refuses ("--project: project ... does not exist") and that
        # refusal rides back into the skip record. Same placement
        # outcome as base, but the operator now sees the real error
        # instead of the bare constant — and a vet that demoted here
        # instead would silently strip project placement from this
        # healthy pin.
        monkeypatch.setattr("core.run.pin._process_project", "projalpha")
        monkeypatch.setattr("core.run.pin._process_project_set", True)
        (seam.projects_dir / "projalpha.json").write_text(
            '{"name": "projalpha", "target":', encoding="utf-8")
        from core.audit.validate import validate_findings
        validate_findings(_finding_result(), target_path=seam.code,
                          out_dir=seam.parent)

        assert "could not be loaded for vetting" in caplog.text
        assert "keeping the pin" in caplog.text
        record = _postpass_record(seam.parent)
        assert record["ran"] is False
        reason = record["skipped_reason"]
        assert reason.startswith("lifecycle start failed: ERROR: ")
        assert "projalpha" in reason
        assert "does not exist" in reason
        assert "\n" not in reason
        assert record["validate_dir"] is None
        assert str(record["followup_command"]).startswith("/validate ")

    def test_projectless_parent_threads_the_explicit_none(self, seam):
        # A parent pinned authoritatively projectless must not let the
        # child fall through to the machine default either: the child
        # runs standalone (bound-to-none is authoritative).
        _write_run_marker(seam.parent, command="audit", target=seam.code,
                          project=None)
        from core.audit.validate import validate_findings
        validate_findings(_finding_result(), target_path=seam.code,
                          out_dir=seam.parent)

        record = _postpass_record(seam.parent)
        assert record["ran"] is True, record.get("skipped_reason")
        validate_dir = Path(record["validate_dir"])
        # Standalone run: under the out base, not in either project.
        assert validate_dir.parent == seam.out_base
