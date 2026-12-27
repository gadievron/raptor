"""Tests for the shared guard-dominance channel (P23).

The Joern query is stubbed at the ``run_guard_dominance_check``
boundary — no JVM, no CPG, no target execution.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import core.audit.joern_verify as jv
from core.audit.sweep import SweepResult
from core.orchestration.guard_dominance import (
    acquire_warm_server,
    apply_to_findings,
    missing_check_binding,
    refute_finding,
)


def _finding(fid="FIND-0001", *, reasoning=None, cwe="CWE-120", **extra):
    f = {
        "id": fid,
        "file": "src/parse.c",
        "function": "parse_header",
        "line": 40,
        "vuln_type": "buffer_overflow",
        "status": "not_disproven",
        "cwe_id": cwe,
        "candidate_reasoning": (
            reasoning
            if reasoning is not None
            else "missing bounds check on `len` before memcpy"
        ),
    }
    f.update(extra)
    return f


def _attack_path(finding_id="FIND-0001", proximity=7):
    return {
        "id": "AP-1",
        "finding": finding_id,
        "steps": [],
        "proximity": proximity,
        "blockers": [],
        "status": "uncertain",
    }


def _sweep_result(outcome, **kw):
    return SweepResult(
        tool="joern",
        file_path="src/parse.c",
        function_name="parse_header",
        outcome=outcome,
        rule_id="joern:guard-dominance",
        **kw,
    )


def _patch_query(monkeypatch, outcome, **kw):
    calls = []

    def fake(**kwargs):
        calls.append(kwargs)
        return _sweep_result(outcome, **kw)

    monkeypatch.setattr(jv, "run_guard_dominance_check", fake)
    return calls


class TestBinding:
    def test_missing_check_claim_binds(self):
        binding = missing_check_binding(_finding())
        assert binding == ("len", "memcpy")

    def test_non_missing_check_claim_does_not_bind(self):
        f = _finding(reasoning="integer overflow in size calculation")
        assert missing_check_binding(f) is None

    def test_no_identifier_no_binding(self):
        f = _finding(reasoning="missing check before memcpy somewhere")
        assert missing_check_binding(f) is None


class TestRefuteFinding:
    def test_refuted_returns_receipt(self, monkeypatch):
        _patch_query(
            monkeypatch, "refuted",
            details={"reason": "a check on 'len' dominates every "
                               "'memcpy' call site",
                     "dominators": [{"guard_line": 12}]},
        )
        receipt = refute_finding(_finding(), Path("/t"), object())
        assert receipt is not None
        assert receipt["outcome"] == "refuted"
        assert "dominates" in receipt["reason"]
        assert receipt["dominators"] == [{"guard_line": 12}]

    def test_confirmed_returns_none(self, monkeypatch):
        _patch_query(monkeypatch, "confirmed", matches=[{"line": 44}])
        assert refute_finding(_finding(), Path("/t"), object()) is None

    def test_inconclusive_returns_none(self, monkeypatch):
        _patch_query(monkeypatch, "inconclusive")
        assert refute_finding(_finding(), Path("/t"), object()) is None

    def test_unbindable_returns_none_without_query(self, monkeypatch):
        calls = _patch_query(monkeypatch, "refuted")
        f = _finding(reasoning="use-after-free of ctx")
        assert refute_finding(f, Path("/t"), object()) is None
        assert calls == []


class TestApplyToFindings:
    def test_refuted_demotes_anchored_paths(self, monkeypatch):
        _patch_query(
            monkeypatch, "refuted",
            details={"reason": "dominating check on 'len'"},
        )
        finding = _finding()
        path = _attack_path()
        stats = apply_to_findings(
            [finding], [path], Path("/t"), object(),
        )
        assert stats == {"checked": 1, "refuted": 1, "corroborated": 0,
                         "demoted_paths": 1}
        assert finding["guard_dominance"]["outcome"] == "refuted"
        assert path["proximity"] == 1
        assert any(
            b.startswith("joern:guard-dominance") for b in path["blockers"]
        )
        # Never suppression: the path (with receipt) stays.
        assert path["status"] == "uncertain"

    def test_confirmed_records_corroboration(self, monkeypatch):
        _patch_query(monkeypatch, "confirmed", matches=[{"line": 44}])
        finding = _finding()
        path = _attack_path()
        stats = apply_to_findings([finding], [path], Path("/t"), object())
        assert stats["corroborated"] == 1
        assert finding["guard_dominance"]["outcome"] == "confirmed"
        assert finding["guard_dominance"]["unguarded"] == [{"line": 44}]
        assert path["proximity"] == 7  # untouched

    def test_inconclusive_records_nothing(self, monkeypatch):
        _patch_query(monkeypatch, "inconclusive")
        finding = _finding()
        stats = apply_to_findings([finding], [], Path("/t"), object())
        assert stats["checked"] == 1
        assert "guard_dominance" not in finding

    @pytest.mark.parametrize("mutate", [
        {"status": "disproven"},
        {"ruling": {"status": "ruled_out"}},
        # /agentic emits bare-STRING rulings (documented shape);
        # pre-fix the dict .get() crashed on them mid-Stage-D prep.
        {"ruling": "ruled_out"},
        # The skip recognises the SHARED negative-verdict vocabulary,
        # not the "ruled_out" literal — /agentic rules out as
        # "false_positive", /validate as "disproven"; each burned a
        # cap slot on an already-ruled-out claim.
        {"ruling": "false_positive"},
        {"ruling": "disproven"},
        {"ruling": {"status": "false_positive"}},
        {"manual_override": True},
        {"guard_dominance": {"outcome": "refuted"}},
    ])
    def test_out_of_play_findings_skipped(self, monkeypatch, tmp_path,
                                          mutate):
        calls = _patch_query(monkeypatch, "refuted")
        finding = _finding(**mutate)
        if "manual_override" in mutate:
            # The skip honours only the VERIFIED operator claim — mint
            # it the way ``raptor-review verdict tp`` does, against an
            # isolated key store.
            from core.run.verdict_mac import stamp_manual_override
            monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
            assert stamp_manual_override(finding)
        stats = apply_to_findings([finding], [], Path("/t"), object())
        assert stats["checked"] == 0
        assert calls == []

    def test_planted_manual_override_stays_in_play(self, monkeypatch,
                                                   tmp_path):
        # The findings container is attacker bytes: a bare
        # ``manual_override: true`` with no verifiable claim token must
        # NOT opt the finding out of mechanical refutation.
        from core.run.verdict_mac import TOKEN_KEY
        monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
        _patch_query(monkeypatch, "inconclusive")
        planted = _finding(manual_override=True)
        spliced = _finding(fid="FIND-0002",
                           manual_override=True,
                           **{TOKEN_KEY: "0" * 64})
        stats = apply_to_findings(
            [planted, spliced], [], Path("/t"), object())
        assert stats["checked"] == 2

    @pytest.mark.parametrize("ruling", [
        # Skip-too-wide is the harmful other direction: positive,
        # unknown, and junk rulings must keep the finding checkable
        # (and never crash the pre-filter).
        "validated", "confirmed", "not_a_verdict", None, 7,
        {"status": "validated"},
    ])
    def test_non_negative_ruling_shapes_stay_in_play(
            self, monkeypatch, ruling):
        _patch_query(monkeypatch, "inconclusive")
        finding = _finding(ruling=ruling)
        stats = apply_to_findings([finding], [], Path("/t"), object())
        assert stats["checked"] == 1

    def test_cap_bounds_queries(self, monkeypatch):
        calls = _patch_query(monkeypatch, "inconclusive")
        findings = [_finding(fid=f"FIND-{i:04d}") for i in range(5)]
        stats = apply_to_findings(
            findings, [], Path("/t"), object(), cap=2,
        )
        assert stats["checked"] == 2
        assert len(calls) == 2


class TestAcquireWarmServer:
    def test_none_when_joern_unavailable(self, monkeypatch, tmp_path):
        from packages.joern import prereqs
        monkeypatch.setattr(prereqs, "is_available", lambda: False)
        assert acquire_warm_server(tmp_path, tmp_path) is None

    def test_none_when_no_cached_cpg(self, monkeypatch, tmp_path):
        from packages.joern import prereqs, runner
        monkeypatch.setattr(prereqs, "is_available", lambda: True)
        monkeypatch.setattr(
            runner, "load_cached_cpg", lambda target, cache: None,
        )
        assert acquire_warm_server(tmp_path, tmp_path, tmp_path / "x") is None

    def test_starts_server_on_cache_hit(self, monkeypatch, tmp_path):
        import packages.joern.client as client_mod
        from packages.joern import prereqs, runner

        class FakeCPG:
            path = tmp_path / "cpg.bin"

        class FakeServer:
            started = False
            imported = None

            def start(self):
                FakeServer.started = True

            def bind_graph(self, cpg):
                FakeServer.imported = cpg.path
                return True

            def stop(self):
                pass

        monkeypatch.setattr(prereqs, "is_available", lambda: True)
        monkeypatch.setattr(
            runner, "load_cached_cpg",
            lambda target, cache: FakeCPG() if cache == tmp_path else None,
        )
        monkeypatch.setattr(client_mod.GraphClient, "from_tunables", lambda *a, **kw: FakeServer())
        server = acquire_warm_server(tmp_path / "repo", tmp_path)
        assert isinstance(server, FakeServer)
        assert FakeServer.started
        assert FakeServer.imported == FakeCPG.path


class TestClampPathProximity:
    """Contract for the shared soft-demotion clamp (both the
    reachability-delegation branch and the inline fallback)."""

    @pytest.fixture(params=["delegated", "inline_fallback"])
    def clamp(self, request, monkeypatch):
        if request.param == "inline_fallback":
            import sys
            monkeypatch.setitem(
                sys.modules,
                "packages.exploitability_validation.reachability",
                None,
            )
        from core.orchestration.guard_dominance import _clamp_path_proximity
        return _clamp_path_proximity

    def test_proximity_only_ever_lowered(self, clamp):
        path = {"proximity": 5}
        clamp(path, "why")
        assert path["proximity"] == 1
        path = {"proximity": 0.25}
        clamp(path, "why")
        assert path["proximity"] == 0.25

    def test_bool_proximity_treated_as_absent(self, clamp):
        path = {"proximity": True}
        clamp(path, "why")
        assert path["proximity"] == 1 and path["proximity"] is not True

    def test_missing_or_junk_proximity_set_to_cap(self, clamp):
        for prox in ({}, {"proximity": "high"}, {"proximity": None}):
            path = dict(prox)
            clamp(path, "why")
            assert path["proximity"] == 1

    def test_blocker_appended_once(self, clamp):
        path = {"proximity": 3, "blockers": ["old"]}
        clamp(path, "new")
        clamp(path, "new")
        assert path["blockers"] == ["old", "new"]

    def test_non_list_blockers_replaced(self, clamp):
        path = {"proximity": 3, "blockers": "junk"}
        clamp(path, "new")
        assert path["blockers"] == ["new"]

    def test_empty_blocker_not_appended(self, clamp):
        path = {"proximity": 3}
        clamp(path, "")
        assert path["blockers"] == []
