"""Owned final-status journal identity; no verdict assurance."""
import pytest
from copy import deepcopy
from core.audit.record import append_audit_log, load_verified_audit_log
from core.audit.corpus.run_corpus import _parse_audit_log_outcomes

from core.audit import collector, orchestrator as orch
from core.coverage.journal import is_mechanical_echo, load_entries
from core.testing.module_views import module_function_view


def test_sibling_latest_status_cannot_hide_another_occurrence_drift(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    out.mkdir()
    (target / "unit.c").write_text("#ifdef FIRST\nunsigned f(unsigned n) { return n; }\n#else\nunsigned f(unsigned n) { return n + 1; }\n#endif\n")
    times = iter(("2026-11-12T00:00:00+00:00", "2026-11-12T00:00:01+00:00"))
    writer = module_function_view(collector, bindings={"now_iso": lambda: next(times)})
    first = orch.ReviewOutcome("unit.c", "f", "clean", "Owned original first status", line=2)
    sibling = orch.ReviewOutcome("unit.c", "f", "suspicious", "Owned sibling status", line=4)
    for outcome in (first, sibling):
        assert writer.append_journal_for_outcome(out_dir=out, target_path=target, run_id=out.name,
            outcome=outcome, gap={"line_start": outcome.line, "line_end": outcome.line}) is not None
    final = orch.ReviewOutcome("unit.c", "f", "suspicious", "Owned corrected first status", line=2)
    result = orch.OrchestratorResult(outcomes=[final, sibling], suspicious=2)
    updated = orch._rejournal_final_statuses(result, orch.OrchestratorConfig(target_path=target, out_dir=out))
    rows = load_entries(out, fresh=True)
    assert result.outcomes[0] is final and result.outcomes[1] is sibling
    assert len(rows) == 3 and rows[-1].line_start == 2
    assert rows[-1].verdict == "suspicious" and updated == 1


def _journal_case(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    out.mkdir()
    (target / "unit.c").write_text("#ifdef FIRST\nunsigned f(unsigned n) { return n; }\n#else\nunsigned f(unsigned n) { return n + 1; }\n#endif\n")
    ticks = iter(f"2026-11-12T00:00:{second:02d}+00:00" for second in range(10))
    writer = module_function_view(collector, bindings={"now_iso": lambda: next(ticks)})

    def append(line, status, strategies, *, end=None):
        prior = orch.ReviewOutcome("unit.c", "f", status, "Owned journal history", line=line)
        return writer.append_journal_for_outcome(out_dir=out, target_path=target, run_id=out.name,
            outcome=prior, gap={"line_start": line, "line_end": end, "strategies": strategies})

    return orch.OrchestratorConfig(target_path=target, out_dir=out), append


def test_corrective_donor_is_the_same_occurrence_despite_later_sibling(tmp_path, monkeypatch):
    config, append = _journal_case(tmp_path, monkeypatch)
    assert append(2, "suspicious", ["auth"], end=2) is not None
    assert append(4, "dark", ["general"], end=4) is not None
    final = orch.ReviewOutcome("unit.c", "f", "clean", "Owned corrected first status", line=2)
    result = orch.OrchestratorResult(outcomes=[final], clean=1)
    assert orch._rejournal_final_statuses(result, config) == 1
    rows = load_entries(config.out_dir, fresh=True)
    assert len(rows) == 3 and rows[-1].line_start == rows[-1].line_end == 2
    assert rows[-1].strategies == ["auth"] and rows[-1].verdict == "clean"
    assert orch._rejournal_final_statuses(result, config) == 0
    assert len(load_entries(config.out_dir, fresh=True)) == 3


@pytest.mark.parametrize("history", ["unknown_only", "unknown_and_sibling", "sibling_only"])
def test_unknown_outcome_joins_only_unknown_history(tmp_path, monkeypatch, history):
    config, append = _journal_case(tmp_path, monkeypatch)
    initial = 0
    if history != "sibling_only":
        assert append(0, "clean", ["legacy"]) is not None
        initial += 1
    if history != "unknown_only":
        assert append(4, "dark", ["general"], end=4) is not None
        initial += 1
    final = orch.ReviewOutcome("unit.c", "f", "suspicious", "Owned unknown-site status", line=0)
    result = orch.OrchestratorResult(outcomes=[final], suspicious=1)
    changed = history != "sibling_only"
    assert orch._rejournal_final_statuses(result, config) == int(changed)
    rows = load_entries(config.out_dir, fresh=True)
    assert len(rows) == initial + int(changed)
    assert final.line == 0
    if changed:
        assert rows[-1].line_start == 0 and rows[-1].line_end is None
        assert rows[-1].strategies == ["legacy"] and rows[-1].verdict == "suspicious"


@pytest.mark.parametrize("final_status", ["clean", "suspicious"])
def test_unscoped_echo_triggers_refresh_without_masking_real_site_drift(tmp_path, monkeypatch, final_status):
    config, append = _journal_case(tmp_path, monkeypatch)
    assert append(2, "clean", ["auth"], end=2) is not None
    assert append(0, "suspicious", ["post-loop-mechanical"]) is not None
    final = orch.ReviewOutcome("unit.c", "f", final_status, "Owned final status", line=2)
    result = orch.OrchestratorResult(outcomes=[final], clean=int(final_status == "clean"),
                                     suspicious=int(final_status == "suspicious"))
    assert orch._rejournal_final_statuses(result, config) == 1
    rows = load_entries(config.out_dir, fresh=True)
    assert len(rows) == 3 and rows[-1].line_start == rows[-1].line_end == 2
    assert rows[-1].strategies == ["auth"] and rows[-1].verdict == final_status
    assert not is_mechanical_echo(rows[-1])


def _case(tmp_path, monkeypatch, *, line=7):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    out = tmp_path / "out"
    out.mkdir()
    entry = {"action": "orchestrator_review", "key": f"unit.c:f:{line}",
             "function_qualified": "f", "status": "suspicious",
             "hypothesis": "initial caller contract", "cost_usd": 2.0,
             "duration_s": 3.0}
    append_audit_log(out, entry)
    final = orch.ReviewOutcome("unit.c", "f", "suspicious", "final rationale",
        line=line, hypothesis="different unresolved contract", cost_usd=2.0,
        duration_s=3.0, review_result={"hypothesis": "model response unchanged"})
    config = orch.OrchestratorConfig(target_path=tmp_path, out_dir=out)
    return out, final, config


def test_same_status_final_claim_reaches_corpus_reader_once(tmp_path, monkeypatch):
    out, final, config = _case(tmp_path, monkeypatch)
    before_review = deepcopy(final.review_result)
    result = orch.OrchestratorResult(outcomes=[final], suspicious=1)
    assert orch._relog_final_statuses(result, config) == 1
    rows = list(load_verified_audit_log(out))
    assert len(rows) == 2 and rows[-1]["final_status_correction"] is True
    assert rows[-1]["prior_status"] == rows[-1]["status"] == "suspicious"
    assert rows[-1]["hypothesis"] == final.hypothesis
    assert "strategies" not in rows[-1]
    parsed, _ = _parse_audit_log_outcomes(out / ".audit-log.jsonl")
    assert parsed["unit.c:f:7"]["hypothesis"] == final.hypothesis
    assert parsed["unit.c:f:7"]["cost_usd"] == 2.0
    assert final.review_result == before_review and result.outcomes[0] is final
    assert orch._relog_final_statuses(result, config) == 0


def test_final_empty_claim_and_evidence_clear_stale_material(tmp_path, monkeypatch):
    out, final, config = _case(tmp_path, monkeypatch)
    append_audit_log(out, {"action": "orchestrator_review", "key": "unit.c:f:7",
        "status": "suspicious", "hypothesis": "prior", "evidence_tool": "old-marker"})
    final.hypothesis = ""
    final.evidence_tool = ""
    assert orch._relog_final_statuses(orch.OrchestratorResult(outcomes=[final]), config) == 1
    parsed, _ = _parse_audit_log_outcomes(out / ".audit-log.jsonl")
    assert parsed["unit.c:f:7"].get("hypothesis", "") == ""
    assert parsed["unit.c:f:7"].get("evidence_tool", "") == ""


def test_later_sibling_does_not_supply_changed_claim_history(tmp_path, monkeypatch):
    out, final, config = _case(tmp_path, monkeypatch, line=7)
    append_audit_log(out, {"action": "orchestrator_review", "key": "unit.c:f:20",
        "status": "suspicious", "hypothesis": final.hypothesis})
    assert orch._relog_final_statuses(orch.OrchestratorResult(outcomes=[final]), config) == 1
    rows = list(load_verified_audit_log(out))
    assert rows[-1]["key"] == "unit.c:f:7"


def test_unverified_row_cannot_hide_final_claim_correction(tmp_path, monkeypatch):
    out, final, config = _case(tmp_path, monkeypatch)
    import json
    with (out / ".audit-log.jsonl").open("a") as stream:
        stream.write(json.dumps({"action": "orchestrator_review", "key": "unit.c:f:7",
            "status": "suspicious", "hypothesis": final.hypothesis}) + "\n")
    assert orch._relog_final_statuses(orch.OrchestratorResult(outcomes=[final]), config) == 1
    rows = list(load_verified_audit_log(out))
    assert rows[-1]["hypothesis"] == final.hypothesis


pytestmark = pytest.mark.usefixtures("_owned_audit_key_metadata")
