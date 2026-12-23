"""Ordinary adapter EIO is not a retained-result write failure."""
import errno
import json

import pytest

from core.audit import dark_verify
from core.audit.report import generate_report
from core.audit.tests.test_processing_finalization_integration import _finalize
from core.audit.tests.test_processing_limitations import MESSAGES, _setup, _snapshot
from core.audit.tests.test_report_completeness import TestCompleteRunReport as _CompleteRun
from core.coverage.journal import ReviewJournalEntry, append_entry, load_entries, now_iso


@pytest.fixture
def _owned_finalization_journal_metadata(
    _isolated_mac_keys, _isolated_scorecard_sidecar, _reset_llm_egress_state,
    monkeypatch, tmp_path, request,
):
    """Own only this inert-adapter test pair's clean journal metadata."""
    import os
    import sys

    if sys.platform != "linux":
        yield
        return
    from core.security import mac_key
    mac_key._normal_denial_process()  # Before inherited mutexes or context state.
    owner_identity = mac_key._parent_owner_state()
    from core.security import _journal_child_descriptors as descriptors
    from core.security import _private_key_store as store
    from core.security import _journal_native_route as native_route
    from core.startup import _journal_initial_origin as origin

    mac_key._normal_denial_process()
    assert mac_key._parent_owner_identity_matches(owner_identity)

    # The original body explicitly selects tmp_path/data before its first mint.
    from pathlib import Path
    initial_xdg = os.environ.get("XDG_DATA_HOME")
    body_xdg = str(tmp_path / "data")
    expected_key_paths = tuple(
        Path(body_xdg) / "raptor" / name
        for name in ("journal-mac.key", "resume-state-mac.key")
    )

    def require_clean_phase():
        mac_key._normal_denial_process()
        assert mac_key._parent_owner_identity_matches(owner_identity)
        assert os.environ.get("XDG_DATA_HOME") in (initial_xdg, body_xdg)
        assert store._STORE is None and store._FAILURE is False
        assert origin._CURRENT.get() is None
        assert native_route._PREPARATION.get() is None
        assert native_route._ROUTE.get() is None
        assert mac_key._NORMAL_DENIAL_ACTIVE is None
        assert mac_key._NORMAL_DENIAL_FAILURE is False
        assert mac_key._NORMAL_DENIAL_SEALED is False
        assert mac_key._NORMAL_DENIAL_IMPORT_PENDING is False
        assert mac_key._NORMAL_DENIAL_PREPARING is False
        assert mac_key._NORMAL_DENIAL_CALLBACK is None
        assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
        assert mac_key._NORMAL_PARENT_DATA.get() is None
        assert not mac_key._RETAINED_KEYS
        assert descriptors.active_scope() is None
        assert descriptors._UNCERTAIN is False

    mac_key._normal_denial_process()
    assert mac_key._parent_owner_identity_matches(owner_identity)
    with mac_key._NORMAL_DENIAL_LOCK:
        require_clean_phase()
        assert mac_key._NORMAL_METADATA_SCOPE is None
        registry = mac_key._NORMAL_DENIAL_RECORDS
        assert type(registry) is dict and not registry
        assert not descriptors._ACTIVE
        scope = mac_key._original_process_metadata_scope()
        try:
            yield
        finally:
            # Dirty, launched or foreign state is never repaired by this fixture.
            require_clean_phase()
            assert mac_key._NORMAL_METADATA_SCOPE is scope
            assert mac_key._NORMAL_DENIAL_RECORDS is registry
            assert descriptors._ACTIVE == {scope}
            owned = tuple(registry.items())
            if owned:
                assert os.environ.get("XDG_DATA_HOME") == body_xdg
                expected = set()
                for path in expected_key_paths:
                    try:
                        info = os.stat(path, follow_symlinks=False)
                    except FileNotFoundError as error:
                        if error.errno != errno.ENOENT:
                            raise
                    else:
                        expected.add(mac_key._retained_fd_identity(info))
                assert {identity for identity, _ in owned}.issubset(expected)
            tokens = []
            for identity, owner in owned:
                assert owner.identity == identity
                owner.require_current()
                for record in owner.records:
                    token = record["child_token"]
                    assert token.scope is scope
                    tokens.append(token)
            assert len(tokens) == len(scope.records)
            assert {id(token) for token in tokens} == {id(token) for token in scope.records}
            faults = []
            for _, owner in owned:
                faults.extend(mac_key._retire_key_fd_records(owner.records))
            faults.extend(scope.retire())
            assert not faults, "owned metadata retirement failed; worker must exit"
            assert scope.closed and scope not in descriptors._ACTIVE
            assert all(token.state == "closed" for token in tokens)
            for identity, owner in owned:
                assert registry[identity] is owner
                del registry[identity]
            mac_key._NORMAL_METADATA_SCOPE = None


@pytest.mark.usefixtures("_owned_finalization_journal_metadata")
@pytest.mark.parametrize("kind", ["dark", "differential"])
def test_actual_ordinary_adapter_eio_does_not_publish_retention_failure(
    kind, tmp_path, monkeypatch, capsys,
):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.setenv("_RAPTOR_TRUSTED", "1")
    out = _CompleteRun()._complete_run(tmp_path)
    append_entry(out, ReviewJournalEntry(
        ts=now_iso(), run_id=out.name, file="a.c", function="prior_concern",
        verdict="suspicious", source_hash="abc123def456", line_start=1,
        body="Retained prior reasoning", confidence=.65,
    ))
    findings = [{"id": "prior-concern", "file": "a.c", "function": "prior_concern",
                 "line": 1, "status": "suspicious", "confidence": .65,
                 "title": "Retained prior concern", "body": "Retained prior reasoning"}]
    findings_path = out / "findings.json"
    findings_path.write_text(json.dumps(findings), encoding="utf-8")
    prior_findings = findings_path.read_bytes()
    journal_path = out / "review-journal.jsonl"
    prior_journal = journal_path.read_bytes()
    prior_entries = [(e.file, e.function, e.verdict, e.body, e.confidence)
                     for e in load_entries(out)]
    # An independent coverage gap makes partial=False an invalid negative oracle.
    (out / "cost-breakdown.json").unlink()
    op = _setup(kind, tmp_path, monkeypatch, confirms=False)
    op.config.out_dir = out
    fault = OSError(errno.EIO, "ordinary-adapter-EIO-706")
    calls = []

    def fail(*args, **kwargs):
        calls.append("ordinary adapter reached")
        raise fault

    monkeypatch.setattr(dark_verify, "execute_witness", fail)
    try:
        op.run()
    except OSError as caught:
        assert caught is fault
    assert calls
    assert op.result.processing_limitations == []
    # Preserve whichever ordinary-error policy the real producer applied.
    after_producer = _snapshot(op.result)
    baseline = generate_report(out, final_status="completed")
    _finalize(out, op.result, monkeypatch)
    console = capsys.readouterr().out
    (out / "captured-console.txt").write_text(console, encoding="utf-8")
    report = json.loads((out / "audit-report.json").read_text())
    assert report["stats"] == baseline["stats"]
    assert report["findings"] == baseline["findings"]
    assert report["completeness"]["partial"] is True
    assert any("cost-breakdown.json" in item for item in report["completeness"]["missing"])
    assert not set(MESSAGES.values()).intersection(report["completeness"]["missing"])
    assert not (out / "processing-completeness.json").exists()
    public = console
    for name in ("audit-report.json", "audit-report.md", "audit-summary.json", "report-context.json"):
        public += (out / name).read_text()
    assert all(label not in public for label in MESSAGES.values())
    assert _snapshot(op.result) == after_producer
    assert journal_path.read_bytes().startswith(prior_journal)
    assert findings_path.read_bytes() == prior_findings
    assert prior_entries == [(e.file, e.function, e.verdict, e.body, e.confidence)
                             for e in load_entries(out)][:len(prior_entries)]
