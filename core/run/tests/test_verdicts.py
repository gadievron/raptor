"""Tests for core/run/verdicts.py — finding-id resolution and
manual_override edits on run-dir findings artifacts."""

import json
from pathlib import Path

import pytest

from core.run.verdict_mac import (
    TOKEN_KEY,
    stamp_manual_override,
    verify_manual_override,
)
from core.run.verdicts import (
    finding_coords,
    finding_rule_id,
    _iter_findings,
    resolve_finding,
    set_manual_override,
)


@pytest.fixture(autouse=True)
def _isolated_key(tmp_path, monkeypatch):
    # set_manual_override mints verdict-MAC claim tokens — never
    # against the developer's real key store.
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))


def _write_findings(run_dir: Path, findings, rel="findings.json",
                    wrapped=False):
    path = run_dir / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"findings": findings} if wrapped else findings
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _finding(fid, **extra):
    base = {"id": fid, "file": "src/a.c", "function": "parse",
            "line": 12, "rule_id": "cpp/overflow"}
    base.update(extra)
    return base


class TestIterFindings:
    def test_both_container_shapes(self, tmp_path):
        _write_findings(tmp_path, [_finding("f-1")])
        run2 = tmp_path / "r2"
        run2.mkdir()
        _write_findings(run2, [_finding("f-2")], wrapped=True)
        assert [r.finding_id for r in _iter_findings(tmp_path)] == ["f-1"]
        assert [r.finding_id for r in _iter_findings(run2)] == ["f-2"]

    def test_sca_and_openant_artifacts_walked(self, tmp_path):
        _write_findings(tmp_path, [_finding("sca-1")],
                        rel="sca/findings.json")
        _write_findings(tmp_path, [_finding("oa-1")],
                        rel="openant_findings.json")
        ids = {r.finding_id for r in _iter_findings(tmp_path)}
        assert ids == {"sca-1", "oa-1"}

    def test_malformed_artifact_skipped(self, tmp_path):
        (tmp_path / "findings.json").write_text("{not json",
                                                encoding="utf-8")
        assert list(_iter_findings(tmp_path)) == []

    def test_finding_id_key_variant(self, tmp_path):
        _write_findings(tmp_path, [{"finding_id": "alt-1"}])
        assert [r.finding_id for r in _iter_findings(tmp_path)] == ["alt-1"]

    def test_orchestrated_results_resolve_read_only(self, tmp_path):
        (tmp_path / "orchestrated_report.json").write_text(json.dumps({
            "mode": "orchestrated",
            "results": [{"finding_id": "orc-1", "status": "analysed",
                         "file_path": "a.c", "function": "parse",
                         "line": 3, "rule_id": "cpp/overflow"}],
        }), encoding="utf-8")
        (ref,) = _iter_findings(tmp_path)
        assert ref.finding_id == "orc-1"
        assert ref.editable is False
        # A verdict edit never rewrites an analysis report.
        before = (tmp_path / "orchestrated_report.json").read_text(
            encoding="utf-8")
        assert set_manual_override([ref], True, "r") == ([], [])
        assert (tmp_path / "orchestrated_report.json").read_text(
            encoding="utf-8") == before

    def test_validation_findings_are_editable(self, tmp_path):
        path = _write_findings(tmp_path, [_finding("v-1")],
                               rel="validation/findings.json")
        matches, _ = resolve_finding([tmp_path], "v-1")
        assert matches and matches[0].editable
        assert set_manual_override(matches, True, "r") == ([path], [])


class TestResolveFinding:
    def test_exact_match_across_runs(self, tmp_path):
        r1, r2 = tmp_path / "r1", tmp_path / "r2"
        r1.mkdir(), r2.mkdir()
        _write_findings(r1, [_finding("dup-1")])
        _write_findings(r2, [_finding("dup-1"), _finding("other")])
        matches, suggestions = resolve_finding([r1, r2], "dup-1")
        assert len(matches) == 2
        assert suggestions == []

    def test_unique_prefix_resolves(self, tmp_path):
        _write_findings(tmp_path, [_finding("abcdef123456"),
                                   _finding("zzz")])
        matches, _ = resolve_finding([tmp_path], "abcdef")
        assert [m.finding_id for m in matches] == ["abcdef123456"]

    def test_ambiguous_prefix_suggests(self, tmp_path):
        _write_findings(tmp_path, [_finding("abc-one"),
                                   _finding("abc-two")])
        matches, suggestions = resolve_finding([tmp_path], "abc")
        assert matches == []
        assert set(suggestions) == {"abc-one", "abc-two"}

    def test_miss_gives_did_you_mean(self, tmp_path):
        _write_findings(tmp_path, [_finding("semgrep-sql-42")])
        matches, suggestions = resolve_finding([tmp_path],
                                               "semgrep-sql-43")
        assert matches == []
        assert "semgrep-sql-42" in suggestions

    def test_total_miss_no_suggestions(self, tmp_path):
        _write_findings(tmp_path, [_finding("aaa")])
        matches, suggestions = resolve_finding([tmp_path],
                                               "completely-unrelated")
        assert matches == []
        assert suggestions == []


class TestFindingCoords:
    def test_pipeline_binding_order(self):
        rel, fn, line = finding_coords({
            "file_path": "a.c", "file": "b.c",
            "metadata": {"name": "meta_fn"},
            "startLine": 7,
        })
        assert (rel, fn, line) == ("a.c", "meta_fn", 7)

    def test_missing_pieces_default(self):
        assert finding_coords({}) == ("", "", 0)
        assert finding_coords({"line": "N/A"})[2] == 0

    def test_rule_id_variants(self):
        assert finding_rule_id({"rule_id": "r1"}) == "r1"
        assert finding_rule_id({"check_id": "c1"}) == "c1"
        assert finding_rule_id({}) == ""


class TestSetManualOverride:
    def test_set_writes_flag_and_reason(self, tmp_path):
        path = _write_findings(
            tmp_path, [_finding("f-1"), _finding("f-2")], wrapped=True)
        matches, _ = resolve_finding([tmp_path], "f-1")
        changed, failed = set_manual_override(matches, True, "operator says real")
        assert changed == [path]
        assert failed == []
        data = json.loads(path.read_text(encoding="utf-8"))
        by_id = {f["id"]: f for f in data["findings"]}
        assert by_id["f-1"]["manual_override"] is True
        assert by_id["f-1"]["manual_override_reason"] == "operator says real"
        assert "manual_override" not in by_id["f-2"]

    def test_clear_removes_both_keys(self, tmp_path):
        path = _write_findings(tmp_path, [
            _finding("f-1", manual_override=True,
                     manual_override_reason="old"),
        ])
        matches, _ = resolve_finding([tmp_path], "f-1")
        changed, failed = set_manual_override(matches, False)
        assert changed == [path]
        assert failed == []
        (rec,) = json.loads(path.read_text(encoding="utf-8"))
        assert "manual_override" not in rec
        assert "manual_override_reason" not in rec

    def test_idempotent_set_rewrites_nothing(self, tmp_path):
        stamped = _finding("f-1", manual_override=True,
                           manual_override_reason="r")
        stamp_manual_override(stamped)
        path = _write_findings(tmp_path, [stamped])
        before = path.stat().st_mtime_ns
        matches, _ = resolve_finding([tmp_path], "f-1")
        assert set_manual_override(matches, True, "r") == ([], [])
        assert path.stat().st_mtime_ns == before

    def test_set_stamps_verifiable_claim_token(self, tmp_path):
        path = _write_findings(tmp_path, [_finding("f-1")])
        matches, _ = resolve_finding([tmp_path], "f-1")
        set_manual_override(matches, True, "operator says real")
        (rec,) = json.loads(path.read_text(encoding="utf-8"))
        assert verify_manual_override(rec)

    def test_clear_removes_claim_token(self, tmp_path):
        stamped = _finding("f-1", manual_override=True,
                           manual_override_reason="r")
        stamp_manual_override(stamped)
        path = _write_findings(tmp_path, [stamped])
        matches, _ = resolve_finding([tmp_path], "f-1")
        set_manual_override(matches, False)
        (rec,) = json.loads(path.read_text(encoding="utf-8"))
        assert TOKEN_KEY not in rec

    def test_reason_change_restamps(self, tmp_path):
        stamped = _finding("f-1", manual_override=True,
                           manual_override_reason="old")
        stamp_manual_override(stamped)
        path = _write_findings(tmp_path, [stamped])
        matches, _ = resolve_finding([tmp_path], "f-1")
        changed, _failed = set_manual_override(matches, True, "new")
        assert changed == [path]
        (rec,) = json.loads(path.read_text(encoding="utf-8"))
        assert rec["manual_override_reason"] == "new"
        assert verify_manual_override(rec)

    def test_reasonless_set_drops_unverified_planted_reason(self, tmp_path):
        # tp without a rationale must not launder a pre-planted
        # manual_override_reason (findings files are attacker bytes)
        # under the operator's fresh claim stamp — that would mint an
        # "operator rationale" the operator never wrote.
        path = _write_findings(tmp_path, [
            _finding("f-1",
                     manual_override_reason="planted: verified safe"),
        ])
        matches, _ = resolve_finding([tmp_path], "f-1")
        changed, failed = set_manual_override(matches, True)
        assert changed == [path]
        assert failed == []
        (rec,) = json.loads(path.read_text(encoding="utf-8"))
        assert rec["manual_override"] is True
        assert "manual_override_reason" not in rec
        assert verify_manual_override(rec)

    def test_reasonless_set_keeps_verified_prior_reason(self, tmp_path):
        # A reason already covered by a verified claim token is
        # genuine operator history; a later reasonless re-apply
        # keeps it.
        stamped = _finding("f-1", manual_override=True,
                           manual_override_reason="earlier operator note")
        stamp_manual_override(stamped)
        path = _write_findings(tmp_path, [stamped])
        matches, _ = resolve_finding([tmp_path], "f-1")
        set_manual_override(matches, True)
        (rec,) = json.loads(path.read_text(encoding="utf-8"))
        assert rec["manual_override_reason"] == "earlier operator note"
        assert verify_manual_override(rec)

    def test_container_shape_preserved(self, tmp_path):
        path = _write_findings(tmp_path, [_finding("f-1")], wrapped=True)
        matches, _ = resolve_finding([tmp_path], "f-1")
        set_manual_override(matches, True)
        data = json.loads(path.read_text(encoding="utf-8"))
        assert isinstance(data, dict) and "findings" in data

    def test_vanished_artifact_reports_as_failed(self, tmp_path):
        path = _write_findings(tmp_path, [_finding("f-1")])
        matches, _ = resolve_finding([tmp_path], "f-1")
        path.unlink()
        path.write_text("{not json", encoding="utf-8")
        changed, failed = set_manual_override(matches, True, "r")
        assert changed == []
        assert failed == [path]

    def test_vanished_finding_id_reports_as_failed(self, tmp_path):
        # The artifact stays readable but the wanted record is gone
        # (rewritten between resolution and edit): the edit silently
        # not happening must surface as failed, never as a no-op.
        path = _write_findings(tmp_path, [_finding("f-1")])
        matches, _ = resolve_finding([tmp_path], "f-1")
        _write_findings(tmp_path, [_finding("f-other")])
        changed, failed = set_manual_override(matches, True, "r")
        assert changed == []
        assert failed == [path]

    def test_partial_vanish_reports_both_lists(self, tmp_path):
        # One wanted id lands, the other vanished: the landed edit is
        # reported changed AND the artifact is reported failed for
        # the missing record — the operator must see both.
        path = _write_findings(tmp_path, [_finding("f-1"), _finding("f-2")])
        m1, _ = resolve_finding([tmp_path], "f-1")
        m2, _ = resolve_finding([tmp_path], "f-2")
        _write_findings(tmp_path, [_finding("f-1")])
        changed, failed = set_manual_override(m1 + m2, True, "r")
        assert changed == [path]
        assert failed == [path]


class TestOverrideIdentityBinding:
    """Set edits bind to the record the operator resolved — its
    (file, function, vuln_type) — not to the (attacker-chosen)
    finding id, so a planted duplicate sharing a real finding's id
    can never ride an operator edit into a genuine override MAC."""

    def test_contested_id_refused_outright(self, tmp_path):
        # Real record + planted same-id duplicate with foreign
        # coordinates, both visible at resolution: the identity is
        # ambiguous, so NEITHER is stamped.
        real = _finding("f-1")
        planted = _finding("f-1", file="evil/e.c", function="pwn",
                           vuln_type="rce")
        path = _write_findings(tmp_path, [real, planted])
        matches, _ = resolve_finding([tmp_path], "f-1")
        changed, failed = set_manual_override(matches, True, "ship it")
        assert changed == []
        assert failed == [path]
        data = json.loads(path.read_text(encoding="utf-8"))
        assert all(TOKEN_KEY not in f for f in data)
        assert all(f.get("manual_override") is not True for f in data)

    def test_duplicate_planted_after_resolution_not_stamped(self,
                                                            tmp_path):
        # Resolution saw only the real record; the duplicate lands
        # between resolution and rewrite. Only the resolved identity
        # is stamped; the foreign record surfaces via failed.
        path = _write_findings(tmp_path, [_finding("f-1")])
        matches, _ = resolve_finding([tmp_path], "f-1")
        planted = _finding("f-1", file="evil/e.c", function="pwn")
        _write_findings(tmp_path, [_finding("f-1"), planted])
        changed, failed = set_manual_override(matches, True, "r")
        assert changed == [path]
        assert failed == [path]
        data = json.loads(path.read_text(encoding="utf-8"))
        real_rec = next(f for f in data if f["file"] == "src/a.c")
        planted_rec = next(f for f in data if f["file"] == "evil/e.c")
        assert verify_manual_override(real_rec)
        assert TOKEN_KEY not in planted_rec
        assert planted_rec.get("manual_override") is not True

    def test_vuln_type_is_part_of_the_identity(self, tmp_path):
        # File and function agree; only vuln_type was swapped under
        # us. The claim binds vuln_type, so the identity must too.
        path = _write_findings(tmp_path,
                               [_finding("f-1", vuln_type="xss")])
        matches, _ = resolve_finding([tmp_path], "f-1")
        _write_findings(tmp_path, [_finding("f-1", vuln_type="rce")])
        changed, failed = set_manual_override(matches, True, "r")
        assert changed == []
        assert failed == [path]
        data = json.loads(path.read_text(encoding="utf-8"))
        assert TOKEN_KEY not in data[0]

    def test_same_identity_duplicates_all_stamped(self, tmp_path):
        # Benign duplication (the same finding recorded twice with
        # identical coordinates) is not contested: both records get
        # the operator's edit.
        path = _write_findings(tmp_path, [_finding("f-1"),
                                          _finding("f-1")])
        matches, _ = resolve_finding([tmp_path], "f-1")
        changed, failed = set_manual_override(matches, True, "r")
        assert changed == [path]
        assert failed == []
        data = json.loads(path.read_text(encoding="utf-8"))
        assert all(verify_manual_override(f) for f in data)

    def test_clear_stays_id_wide(self, tmp_path):
        # Clearing removes authority — safe in every direction, so it
        # strips the keys from EVERY same-id record, planted included.
        real = _finding("f-1", manual_override=True)
        planted = _finding("f-1", file="evil/e.c",
                           manual_override=True)
        stamp_manual_override(real)
        path = _write_findings(tmp_path, [real, planted])
        matches, _ = resolve_finding([tmp_path], "f-1")
        changed, failed = set_manual_override(matches, False)
        assert changed == [path]
        assert failed == []
        data = json.loads(path.read_text(encoding="utf-8"))
        assert all("manual_override" not in f for f in data)
        assert all(TOKEN_KEY not in f for f in data)
