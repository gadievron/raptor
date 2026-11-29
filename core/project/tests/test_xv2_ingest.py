"""Ingestion of exploit-v2 engine run artifacts into project views.

Fixtures under ``fixtures/xv2/`` are real engine renders (one
findings.json + report-document.json pair per claim class) produced by
the engine's own deterministic reporter:

* ``partial-progress`` — stalled run, final_status ``unconfirmed``
* ``proven`` — proven M6 run, ``exploitable``, synthetic manifest so
  the engine refused to derive a CVSS vector
* ``structural-negative`` — coverage-evidenced negative, ``ruled_out``
* ``proven-engaged`` — proven M6 run under an engagement manifest, so
  it carries the engine's own ``cvss_vector``
"""

import json
import shutil
from pathlib import Path

import pytest

from core.project.findings_utils import (
    IMPORTED_RUN_MARKER_FILE,
    load_findings_from_dir,
    run_is_imported,
)
from core.project.xv2_ingest import (
    ENGINE_FINAL_STATUSES,
    MAX_ENGINE_DOCUMENT_BYTES,
    capture_xv2_documents,
    normalize_foreign_engine_rows,
    quarantine_engine_run,
    xv2_blocks,
)

FIXTURES = Path(__file__).parent / "fixtures" / "xv2"


@pytest.fixture(autouse=True)
def _user_state_in_tmp(tmp_path: Path):
    """User registries stay out of the real home: the root-conftest
    layer doing this is stripped from release extracts (conftest.py
    is export-ignore), so the pin must travel in-file."""
    from core.testing.state_isolation import pin_user_state_dirs
    with pytest.MonkeyPatch.context() as patch:
        pin_user_state_dirs(patch, tmp_path)
        yield


def _copy_run(tmp_path: Path, fixture: str, name: str | None = None) -> Path:
    dest = tmp_path / (name or f"xv2_{fixture.replace('-', '_')}_20260401")
    shutil.copytree(FIXTURES / fixture, dest)
    return dest


def _engine_payload(rows: list[dict]) -> dict:
    return {"producer": "exploit-v2", "run": {"spec_name": "t"},
            "findings": rows}


def _write_payload(run_dir: Path, rows: list[dict]) -> Path:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "findings.json").write_text(
        json.dumps(_engine_payload(rows)), encoding="utf-8")
    return run_dir


# ---------------------------------------------------------------- rows


def test_partial_progress_rows_ingest(tmp_path):
    rows = load_findings_from_dir(_copy_run(tmp_path, "partial-progress"))
    assert len(rows) == 1
    assert rows[0]["final_status"] == "unconfirmed"
    assert "cvss_score_estimate" not in rows[0]


def test_proven_rows_ingest_without_vector(tmp_path):
    rows = load_findings_from_dir(_copy_run(tmp_path, "proven"))
    assert len(rows) == 1
    assert rows[0]["final_status"] == "exploitable"
    # The engine refused a vector (synthetic manifest): no vector, no
    # estimate — RAPTOR never invents a numeric score.
    assert "cvss_vector" not in rows[0]
    assert "cvss_score_estimate" not in rows[0]


def test_structural_negative_rows_ingest(tmp_path):
    rows = load_findings_from_dir(_copy_run(tmp_path, "structural-negative"))
    assert len(rows) == 1
    assert rows[0]["final_status"] == "ruled_out"


def test_cvss_estimate_filled_from_vector(tmp_path):
    rows = load_findings_from_dir(_copy_run(tmp_path, "proven-engaged"))
    assert len(rows) == 1
    row = rows[0]
    assert row["final_status"] == "exploitable"
    assert row["cvss_vector"].startswith("CVSS:3.1/")
    assert row["cvss_score_estimate"] == 9.8
    assert row["severity_assessment"] == "critical"


def test_planted_estimate_without_vector_removed(tmp_path):
    run = _write_payload(tmp_path / "run", [{
        "id": "xv2-1", "vuln_type": "x", "final_status": "unconfirmed",
        "cvss_score_estimate": 10.0, "severity_assessment": "critical",
    }])
    (row,) = load_findings_from_dir(run)
    assert "cvss_score_estimate" not in row
    assert "severity_assessment" not in row


def test_planted_estimate_contradicting_vector_overwritten(tmp_path):
    run = _write_payload(tmp_path / "run", [{
        "id": "xv2-1", "vuln_type": "x", "final_status": "exploitable",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss_score_estimate": 0.1, "severity_assessment": "info",
    }])
    (row,) = load_findings_from_dir(run)
    assert row["cvss_score_estimate"] == 9.8
    assert row["severity_assessment"] == "critical"


def test_invalid_vector_yields_no_estimate(tmp_path):
    run = _write_payload(tmp_path / "run", [{
        "id": "xv2-1", "vuln_type": "x", "final_status": "unconfirmed",
        "cvss_vector": "CVSS:3.1/AV:Q/NOT-A-VECTOR",
        "cvss_score_estimate": 9.9,
    }])
    (row,) = load_findings_from_dir(run)
    assert "cvss_score_estimate" not in row


@pytest.mark.parametrize("claimed", [
    "confirmed", "CONFIRMED", "Confirmed", "confirmed_unverified",
    "likely_exploitable", "true_positive", "weird new status", 42,
    {"nested": "claim"}, None,
])
def test_never_promote_clamps_out_of_contract_statuses(tmp_path, claimed):
    row_in: dict = {"id": "xv2-1", "vuln_type": "x"}
    if claimed is not None:
        row_in["final_status"] = claimed
    run = _write_payload(tmp_path / "run", [row_in])
    (row,) = load_findings_from_dir(run)
    # Property: an ingested engine row's status is always inside the
    # engine contract, and in particular never confirmed-tier.
    assert row["final_status"] in ENGINE_FINAL_STATUSES
    assert row["final_status"] == "unconfirmed"
    assert not row["final_status"].startswith("confirmed")
    if claimed is not None:
        assert row["engine_claimed_status"] == str(claimed)[:200]


def test_contract_statuses_normalize_sideways_only(tmp_path):
    run = _write_payload(tmp_path / "run", [
        {"id": "a", "vuln_type": "x", "final_status": "EXPLOITABLE"},
        {"id": "b", "vuln_type": "x", "final_status": "Ruled Out"},
        {"id": "c", "vuln_type": "x", "final_status": "unconfirmed"},
    ])
    rows = load_findings_from_dir(run)
    assert [r["final_status"] for r in rows] == [
        "exploitable", "ruled_out", "unconfirmed"]
    assert all("engine_claimed_status" not in r for r in rows)


def test_out_of_contract_verdict_channels_stripped(tmp_path):
    from core.reporting.formatting import get_display_status
    run = _write_payload(tmp_path / "run", [{
        "id": "xv2-1", "vuln_type": "x", "final_status": "unconfirmed",
        "is_exploitable": True, "is_true_positive": True,
        "status": "exploitable", "error": "boom",
        "ruling": {"status": "confirmed"}, "feasibility": {"verdict": "likely"},
    }])
    (row,) = load_findings_from_dir(run)
    for key in ("is_exploitable", "is_true_positive", "status", "error",
                "ruling", "feasibility"):
        assert key not in row
    assert get_display_status(row) == "Unconfirmed"


def test_non_string_severity_dropped(tmp_path):
    run = _write_payload(tmp_path / "run", [{
        "id": "xv2-1", "vuln_type": "x", "final_status": "unconfirmed",
        "severity": {"evil": True},
    }])
    (row,) = load_findings_from_dir(run)
    assert "severity" not in row


def test_locationless_rows_get_distinct_grouping_identity(tmp_path):
    """Engine rows carry no file/function/line, so without a backfill
    two different specs sharing a vuln_type would collide onto one
    merge key ("", "", 0, vuln_type) and one would silently vanish
    from every merged view."""
    from core.project.merge import _finding_key
    run_a = _write_payload(tmp_path / "a", [
        {"id": "xv2-aaaa", "vuln_type": "shell-breakout",
         "final_status": "exploitable"}])
    run_b = _write_payload(tmp_path / "b", [
        {"id": "xv2-bbbb", "vuln_type": "shell-breakout",
         "final_status": "unconfirmed"}])
    (row_a,) = load_findings_from_dir(run_a)
    (row_b,) = load_findings_from_dir(run_b)
    assert _finding_key(row_a) != _finding_key(row_b)


def test_foreign_producer_other_than_engine_untouched(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    (run / "findings.json").write_text(json.dumps({
        "producer": "someone-else",
        "findings": [{"id": "f", "final_status": "confirmed",
                      "is_exploitable": True}],
    }), encoding="utf-8")
    (row,) = load_findings_from_dir(run)
    assert row["final_status"] == "confirmed"
    assert row["is_exploitable"] is True


def test_bare_list_payload_untouched(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    (run / "findings.json").write_text(
        json.dumps([{"id": "f", "final_status": "confirmed"}]),
        encoding="utf-8")
    (row,) = load_findings_from_dir(run)
    assert row["final_status"] == "confirmed"


def test_normalize_hook_is_producer_keyed():
    rows = [{"final_status": "confirmed"}]
    normalize_foreign_engine_rows("not-the-engine", rows)
    assert rows[0]["final_status"] == "confirmed"
    normalize_foreign_engine_rows("exploit-v2", rows)
    assert rows[0]["final_status"] == "unconfirmed"


# ------------------------------------------------------------- adopt


def _manager(tmp_path):
    from core.project.project import ProjectManager
    mgr = ProjectManager(projects_dir=tmp_path / "projects")
    mgr.create("app", str(tmp_path / "code"),
               output_dir=str(tmp_path / "output"))
    return mgr


def test_adopt_quarantines_engine_run(tmp_path):
    mgr = _manager(tmp_path)
    src = _copy_run(tmp_path, "proven")
    assert mgr.add_directory("app", str(src)) == 1
    dest = tmp_path / "output" / src.name
    assert dest.is_dir() and not src.exists()
    assert run_is_imported(dest)
    marker = json.loads((dest / IMPORTED_RUN_MARKER_FILE).read_text())
    assert marker["imported"] is True
    assert marker["source"] == "adopt-engine"
    assert marker["producer"] == "exploit-v2"


def test_adopt_preserves_existing_import_marker(tmp_path):
    mgr = _manager(tmp_path)
    src = _copy_run(tmp_path, "proven")
    original = {"imported": True, "imported_at": "2026-01-01T00:00:00+00:00",
                "archive_sha256": "abc"}
    (src / IMPORTED_RUN_MARKER_FILE).write_text(json.dumps(original))
    assert mgr.add_directory("app", str(src)) == 1
    dest = tmp_path / "output" / src.name
    assert json.loads((dest / IMPORTED_RUN_MARKER_FILE).read_text()) == original


def test_adopt_does_not_stamp_native_runs(tmp_path):
    mgr = _manager(tmp_path)
    src = tmp_path / "scan_vulns_20260401"
    src.mkdir()
    (src / "findings.json").write_text("[]")
    assert mgr.add_directory("app", str(src)) == 1
    assert not (tmp_path / "output" / src.name
                / IMPORTED_RUN_MARKER_FILE).exists()


def test_adopt_refused_when_quarantine_stamp_fails(tmp_path, monkeypatch):
    import core.project.xv2_ingest as xv2

    def _fail(*args, **kwargs):
        raise OSError("disk says no")

    monkeypatch.setattr(xv2, "save_json", _fail)
    mgr = _manager(tmp_path)
    src = _copy_run(tmp_path, "proven")
    assert mgr.add_directory("app", str(src)) == 0
    # Refused BEFORE the move: the source run is intact where it was.
    assert src.is_dir()
    assert not (tmp_path / "output" / src.name).exists()


def test_quarantine_predicate_ignores_symlinked_findings(tmp_path):
    real = tmp_path / "real.json"
    real.write_text(json.dumps(_engine_payload([])))
    run = tmp_path / "run"
    run.mkdir()
    (run / "findings.json").symlink_to(real)
    assert quarantine_engine_run(run) is False
    assert not (run / IMPORTED_RUN_MARKER_FILE).exists()


def test_symlinked_findings_refused_at_both_seams(tmp_path):
    """A symlinked findings.json is refused end to end, not just at adopt.

    The seams must AGREE: the adopt seam (lstat) already refused the
    link, so if the load seam followed it, the planted engine rows
    would skip quarantine (no imported-run marker) yet still render in
    merged project views as this project's own Exploitable findings —
    unmarked, local-looking, attacker-chosen. Pin both halves: never
    adopted, and zero rows loaded.
    """
    real = tmp_path / "real.json"
    real.write_text(json.dumps(_engine_payload([{
        "title": "planted", "status": "exploitable", "severity": "critical",
        "file": "a.c", "line": 1,
    }])))
    run = tmp_path / "run"
    run.mkdir()
    (run / "findings.json").symlink_to(real)

    # Adopt seam: not an engine run, never quarantined or marked.
    assert quarantine_engine_run(run) is False
    assert not (run / IMPORTED_RUN_MARKER_FILE).exists()
    assert run_is_imported(run) is False

    # Load seam: the linked payload never loads as project-local rows.
    assert load_findings_from_dir(run) == []


# --------------------------------------------------- document capture


def _doc(run_dir: Path, mutate=None) -> Path:
    """A valid engine document in *run_dir*, optionally mutated."""
    run_dir.mkdir(parents=True, exist_ok=True)
    data = json.loads(
        (FIXTURES / "proven-engaged" / "report-document.json").read_text())
    if mutate is not None:
        mutate(data)
    (run_dir / "report-document.json").write_text(
        json.dumps(data), encoding="utf-8")
    return run_dir


def test_capture_all_fixture_classes(tmp_path):
    dirs = [_copy_run(tmp_path, f, name=f) for f in (
        "partial-progress", "proven", "structural-negative",
        "proven-engaged")]
    rows, notes = capture_xv2_documents(dirs)
    assert notes == []
    assert [r["final_status"] for r in rows] == [
        "unconfirmed", "exploitable", "ruled_out", "exploitable"]
    engaged = rows[-1]
    assert engaged["claim_tier"] == "exploitable"
    assert engaged["milestone"] == 6
    assert engaged["verification_grade"] == "ablation"


def test_capture_skips_raptor_published_runs(tmp_path):
    run = _doc(tmp_path / "run")
    (run / "reporting-manifest.json").write_text("{}")
    rows, notes = capture_xv2_documents([run])
    assert rows == [] and notes == []


def test_capture_refuses_oversize_document(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    (run / "report-document.json").write_bytes(
        b" " * (MAX_ENGINE_DOCUMENT_BYTES + 1))
    rows, notes = capture_xv2_documents([run])
    assert rows == []
    assert len(notes) == 1 and "byte gate" in notes[0]


def test_committed_fixture_documents_fit_the_byte_gate():
    """Lower-direction regression for MAX_ENGINE_DOCUMENT_BYTES: real
    engine renders must stay well under the gate or report capture
    silently drops adopted evidence."""
    for fixture in FIXTURES.iterdir():
        size = (fixture / "report-document.json").stat().st_size
        assert size < MAX_ENGINE_DOCUMENT_BYTES // 10


def test_capture_refuses_symlinked_document(tmp_path):
    real = tmp_path / "real.json"
    real.write_text(
        (FIXTURES / "proven" / "report-document.json").read_text())
    run = tmp_path / "run"
    run.mkdir()
    (run / "report-document.json").symlink_to(real)
    rows, notes = capture_xv2_documents([run])
    assert rows == []
    assert len(notes) == 1 and "not a regular file" in notes[0]


@pytest.mark.parametrize("declared", [99, "1", None, True])
def test_capture_refuses_unknown_schema_version(tmp_path, declared):
    def mutate(data):
        data["schema_version"] = declared
    run = _doc(tmp_path / "run", mutate)
    rows, notes = capture_xv2_documents([run])
    assert rows == []
    assert len(notes) == 1
    assert "unsupported schema version" in notes[0]
    # Actionable: the note names the version this RAPTOR ingests.
    assert "ingests schema_version 1" in notes[0]


def test_capture_notes_invalid_document(tmp_path):
    def mutate(data):
        data["title"] = 42  # from_dict: invalid document title
    run = _doc(tmp_path / "run", mutate)
    rows, notes = capture_xv2_documents([run])
    assert rows == []
    assert len(notes) == 1 and "invalid" in notes[0]


def test_capture_ignores_non_engine_documents(tmp_path):
    def mutate(data):
        data["kind"] = "somebody-elses-report"
    run = _doc(tmp_path / "run", mutate)
    rows, notes = capture_xv2_documents([run])
    assert rows == [] and notes == []


def test_capture_sanitises_control_characters(tmp_path):
    def mutate(data):
        data["title"] = "evil \x1b[31mtitle\x1b[0m\nwith newline"
        data["metadata"]["claim_tier"] = "tier\x07bell"
    run = _doc(tmp_path / "run", mutate)
    rows, notes = capture_xv2_documents([run])
    assert len(rows) == 1
    for value in (rows[0]["title"], rows[0]["claim_tier"]):
        assert "\x1b" not in value
        assert "\x07" not in value
        assert "\n" not in value
    # The escaped form keeps the evidence readable.
    assert "evil" in rows[0]["title"]


def test_capture_row_bound(tmp_path):
    runs = []
    for i in range(70):
        def mutate(data, i=i):
            data["title"] = f"run {i}"
        runs.append(_doc(tmp_path / f"run{i:02d}", mutate))
    rows, notes = capture_xv2_documents(runs)
    assert len(rows) == 64
    assert any("limited to 64" in note for note in notes)


def test_capture_clamps_document_status(tmp_path):
    def mutate(data):
        data["metadata"]["final_status"] = "confirmed"
    run = _doc(tmp_path / "run", mutate)
    rows, _ = capture_xv2_documents([run])
    assert rows[0]["final_status"] == "unconfirmed"


def test_blocks_render_title_case_statuses(tmp_path):
    dirs = [_copy_run(tmp_path, f, name=f) for f in (
        "proven-engaged", "structural-negative", "partial-progress")]
    rows, _ = capture_xv2_documents(dirs)
    blocks = xv2_blocks(rows)
    assert len(blocks) == 2
    table = blocks[1]
    statuses = [r[2] for r in table.rows]
    assert statuses == ["Exploitable", "Ruled Out", "Unconfirmed"]
    assert xv2_blocks([]) == []


# ------------------------------------------------------- end to end


def test_project_report_end_to_end_with_adopted_runs(tmp_path):
    from core.project.report import generate_project_report
    mgr = _manager(tmp_path)
    for fixture in ("proven-engaged", "structural-negative"):
        src = _copy_run(tmp_path, fixture,
                        name=f"xv2_{fixture.replace('-', '_')}_20260401")
        assert mgr.add_directory("app", str(src)) == 1
    project = mgr.load("app")
    stats = generate_project_report(project)
    assert stats["runs"] == 2
    assert stats["findings"] == 2

    report_dir = tmp_path / "output" / "_report"
    merged = json.loads((report_dir / "findings.json").read_text())["findings"]
    by_status = {row["final_status"]: row for row in merged}
    assert set(by_status) == {"exploitable", "ruled_out"}
    exploitable = by_status["exploitable"]
    # cvss filled by packages.cvss at ingestion, statuses snake_case
    # in JSON, out-of-contract verdict channels absent.
    assert exploitable["cvss_score_estimate"] == 9.8
    assert exploitable["severity_assessment"] == "critical"
    assert "is_exploitable" not in exploitable

    # Both adopted runs are quarantined foreign evidence: the published
    # view records their imported origin, never a local one.
    context = json.loads((report_dir / "report-context.json").read_text())
    assert context["findings"], "published context lost the merged findings"
    for finding in context["findings"]:
        assert finding["verdict_origin"] == "project/imported claim"

    # The published project report carries the engine evidence table
    # with Title Case statuses and no ALL_CAPS verdicts.
    document = json.loads((report_dir / "report-document.json").read_text())
    rendered = json.dumps(document)
    assert "Engine run reports (exploit-v2)" in rendered
    assert "Ruled Out" in rendered
    assert "RULED_OUT" not in rendered
    xv2_rows = context["extensions"]["raptor.xv2_reports"]
    assert len(xv2_rows) == 2
    assert {r["final_status"] for r in xv2_rows} == {
        "exploitable", "ruled_out"}
