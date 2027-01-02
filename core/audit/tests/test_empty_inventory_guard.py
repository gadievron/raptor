"""Startup refusal for empty inventories.

A checklist with ZERO reviewable items must refuse at orchestrator
startup (``terminated_by="empty_inventory"``, CLI exit nonzero,
lifecycle failed) instead of running an empty review loop to a clean
"complete, 0 findings" conclusion — a silent no-op indistinguishable
from a genuine clean bill of health. The OTHER zero-gaps case —
items exist and coverage already accounts for all of them — is
legitimate and must keep completing exactly as before.
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from core.testing.module_registry import module_registry_scope

from core.audit.orchestrator import (
    OrchestratorConfig,
    ReviewOutcome,
    _nothing_to_review,
    _reviewable_item_count,
    run_orchestrator,
)

pytestmark = pytest.mark.fresh_process(whole_file=True)

_SCRIPT = Path(__file__).resolve().parents[3] / "libexec" / "raptor-audit"


def _write_out_dir(tmp_path: Path, checklist: dict) -> tuple[Path, Path]:
    target = tmp_path / "target"
    target.mkdir(exist_ok=True)
    out = tmp_path / "out"
    out.mkdir(exist_ok=True)
    (out / "checklist.json").write_text(json.dumps(checklist))
    return target, out


def _clean_review(ctx, config):
    return ReviewOutcome(
        file=ctx["file"], function=ctx["function"],
        status="clean", body="reviewed", model="test-model",
    )


class TestReviewableItemCount:
    def test_counts_items_across_files(self):
        checklist = {"files": [
            {"path": "a.c", "items": [{"name": "f1"}, {"name": "f2"}]},
            {"path": "b.c", "items": [{"name": "g1"}]},
        ]}
        assert _reviewable_item_count(checklist) == 3

    def test_legacy_functions_key(self):
        checklist = {"files": [
            {"path": "a.c", "functions": [{"name": "f1"}]},
        ]}
        assert _reviewable_item_count(checklist) == 1

    def test_stale_total_items_field_ignored(self):
        # total_items is builder-stamped and can lie on inherited or
        # hand-edited checklists — the count comes from files[].items.
        checklist = {"total_items": 99, "files": []}
        assert _reviewable_item_count(checklist) == 0

    def test_non_dict_entries_tolerated(self):
        checklist = {"files": ["junk", {"path": "a.c", "items": [
            "junk", {"name": "f1"},
        ]}]}
        assert _reviewable_item_count(checklist) == 1

    def test_never_dispatched_kinds_excluded_by_default(self):
        # The review loop never dispatches these under the default
        # kind set (see gaps._resolve_reviewable_kinds) — a checklist
        # of only extraction artifacts is still an empty inventory.
        checklist = {"files": [{"path": "a.c", "items": [
            {"name": "d1", "kind": "declaration"},
            {"name": "M1", "kind": "constant_macro"},
        ]}]}
        assert _reviewable_item_count(checklist) == 0

    def test_positive_include_kinds_opts_kinds_back_in(self):
        # A positive --include-kinds entry naming an artifact kind
        # makes the loop dispatch it — the count must follow.
        checklist = {"files": [{"path": "a.c", "items": [
            {"name": "d1", "kind": "declaration"},
            {"name": "M1", "kind": "constant_macro"},
        ]}]}
        assert _reviewable_item_count(
            checklist, {"declaration"}) == 1

    def test_interstitial_counted_while_lane_enabled(self):
        # UNSTAMPED interstitial: deliberate over-count — the per-item
        # content gate is a source read this pre-check must not
        # replicate, so absent a stamp the item counts as long as its
        # lane is on (fail-open toward proceeding).
        checklist = {"files": [{"path": "a.php", "items": [
            {"name": "interstitial_1", "kind": "interstitial"},
        ]}]}
        assert _reviewable_item_count(checklist) == 1
        assert _reviewable_item_count(checklist, {"none"}) == 0

    def test_interstitial_stamp_makes_count_precise(self):
        # STAMPED items cost nothing to consult: stamped-False wiring
        # no longer holds the count above zero; stamped-True handlers
        # count exactly as gap selection would dispatch them.
        wiring_only = {"files": [{"path": "a.php", "items": [
            {"name": "interstitial:1-3", "kind": "interstitial",
             "script_handler": False},
        ]}]}
        assert _reviewable_item_count(wiring_only) == 0
        handler = {"files": [{"path": "a.php", "items": [
            {"name": "interstitial:8-9", "kind": "interstitial",
             "script_handler": True},
        ]}]}
        assert _reviewable_item_count(handler) == 1
        assert _reviewable_item_count(handler, {"none"}) == 0
        # Forged non-bool stamps read as absent (fail-open count).
        forged = {"files": [{"path": "a.php", "items": [
            {"name": "interstitial:8-9", "kind": "interstitial",
             "script_handler": "false"},
        ]}]}
        assert _reviewable_item_count(forged) == 1


@pytest.mark.parametrize(("files", "kinds", "says"), [
    ([], None, "no source code there in a language that RAPTOR can review"),
    ([{"path": "a.c", "items": []}, {"path": "b.c", "items": []}], None, "read 2 file(s) there and found no function"),
    ([{"path": "a.h", "items": [{"name": "M", "kind": "constant_macro"}]}], None, "found only 1 item(s) there, such as"),
    ([{"path": "a.h", "items": [{"name": "M", "kind": "constant_macro"}]}], {"none"},
     "none of the 1 item(s) found there is of a kind that --include-kinds none selects"),
])
def test_the_message_says_why_and_what_to_change(files, kinds, says):
    text = _nothing_to_review({"files": files}, Path("/src/project"), kinds)
    assert text.startswith("nothing to review in /src/project: ")
    assert says in text


@pytest.mark.slow
class TestEmptyInventoryRefusal:
    def test_empty_files_list_refuses(self, tmp_path: Path):
        target, out = _write_out_dir(tmp_path, {
            "target_path": str(tmp_path / "target"),
            "files": [],
        })
        config = OrchestratorConfig(
            target_path=target, out_dir=out, resume=False,
        )
        result = run_orchestrator(config, _clean_review)
        assert result.terminated_by == "empty_inventory"
        assert result.reviewed == 0
        assert result.findings == 0

    def test_zero_item_file_entries_refuse(self, tmp_path: Path):
        # File entries exist but hold no items — still an empty
        # inventory (the observed shape when the builder ran against
        # the wrong target kind).
        target, out = _write_out_dir(tmp_path, {
            "target_path": str(tmp_path / "target"),
            "files": [
                {"path": "a.c", "items": []},
                {"path": "b.c", "items": []},
            ],
        })
        config = OrchestratorConfig(
            target_path=target, out_dir=out, resume=False,
        )
        result = run_orchestrator(config, _clean_review)
        assert result.terminated_by == "empty_inventory"
        assert result.reviewed == 0

    def test_refusal_names_the_target(self, tmp_path: Path, caplog):
        target, out = _write_out_dir(tmp_path, {
            "target_path": str(tmp_path / "target"),
            "files": [],
        })
        config = OrchestratorConfig(
            target_path=target, out_dir=out, resume=False,
        )
        with caplog.at_level("ERROR", logger="core.audit.orchestrator"):
            run_orchestrator(config, _clean_review)
        text = "\n".join(r.getMessage() for r in caplog.records)
        assert "nothing to review" in text
        assert str(target) in text
        assert "raptor-build-checklist" not in text

    def test_artifact_kind_only_checklist_refuses(self, tmp_path: Path):
        # Items exist but every one is an extraction-artifact kind the
        # default review loop never dispatches — still a silent no-op
        # shape, still refused.
        target, out = _write_out_dir(tmp_path, {
            "target_path": str(tmp_path / "target"),
            "files": [{"path": "a.c", "items": [
                {"name": "d1", "kind": "declaration",
                 "line_start": 1, "line_end": 1},
                {"name": "M1", "kind": "constant_macro",
                 "line_start": 2, "line_end": 2},
            ]}],
        })
        config = OrchestratorConfig(
            target_path=target, out_dir=out, resume=False,
        )
        result = run_orchestrator(config, _clean_review)
        assert result.terminated_by == "empty_inventory"

    def test_macro_recovery_can_rescue_an_empty_inventory(
        self, tmp_path: Path, monkeypatch,
    ):
        # ORDERING PIN: the guard fires AFTER macro recovery, which
        # can only ADD items — a generator-macro-only file set the
        # recovery rescues must proceed to a normal review, not be
        # refused at startup. A guard moved before the recovery fails
        # this test.
        target = tmp_path / "target"
        (target / "src").mkdir(parents=True)
        (target / "src" / "gen.c").write_text(
            "DEFINE_HANDLER(gen_fn)\n"
            "int body_marker;\n"
        )
        out = tmp_path / "out"
        out.mkdir()
        (out / "checklist.json").write_text(json.dumps({
            "target_path": str(target),
            "files": [],
        }))

        import core.audit.preprocessor_view as ppv

        def _fake_augment(checklist, target_path, **kwargs):
            checklist.setdefault("files", []).append({
                "path": "src/gen.c",
                "items": [{
                    "name": "gen_fn", "line_start": 1, "line_end": 2,
                    "macro_defined": True,
                }],
            })
            return 1

        monkeypatch.setattr(
            ppv, "augment_checklist_with_macro_functions", _fake_augment,
        )
        monkeypatch.setattr(
            "core.audit.orchestrator._run_mechanical_detectors",
            lambda *a, **k: ({}, set()),
        )
        config = OrchestratorConfig(
            target_path=target, out_dir=out, resume=False,
            # Guard ordering depends on macro recovery, not a live JVM.
            joern_overrides={"enabled": False},
        )
        result = run_orchestrator(config, _clean_review)
        assert result.terminated_by == "complete"
        assert result.reviewed == 1

    def test_missing_checklist_reason_unchanged(self, tmp_path: Path):
        # The pre-existing missing-file lane keeps its own stop reason;
        # empty_inventory is only the file-exists-but-describes-nothing
        # case.
        target = tmp_path / "target"
        target.mkdir()
        out = tmp_path / "out"
        out.mkdir()
        config = OrchestratorConfig(
            target_path=target, out_dir=out, resume=False,
        )
        result = run_orchestrator(config, _clean_review)
        assert result.terminated_by == "no_checklist"


@pytest.mark.slow
class TestFullCoverageZeroGapsStillCompletes:
    def test_second_run_over_reviewed_inventory_completes(
        self, tmp_path: Path, monkeypatch,
    ):
        # Keep real journal/coverage handling; detector findings are not
        # involved in the distinction between empty and fully reviewed.
        monkeypatch.setattr(
            "core.audit.orchestrator._run_mechanical_detectors",
            lambda *a, **k: ({}, set()),
        )
        # Items exist; coverage (run 1's review journal) accounts for
        # all of them, so run 2 legitimately computes ZERO gaps. That
        # run must keep presenting as today: terminated_by="complete"
        # (exit 0 at the CLI), nothing re-reviewed — the guard fires on
        # empty INVENTORIES, never on full coverage.
        target = tmp_path / "target"
        (target / "src").mkdir(parents=True)
        (target / "src" / "auth.c").write_text(
            "int check_pw(char *pw, int len) {\n"
            "  char buf[256];\n"
            "  memcpy(buf, pw, len);\n"
            "  return buf[0];\n"
            "}\n"
        )
        out = tmp_path / "out"
        out.mkdir()
        (out / "checklist.json").write_text(json.dumps({
            "target_path": str(target),
            "files": [{"path": "src/auth.c", "items": [
                {"name": "check_pw", "line_start": 1, "line_end": 5},
            ]}],
        }))

        def review_with_delivered_context(ctx, config):
            from core.audit.context import format_context_for_prompt

            delivered = []
            format_context_for_prompt(ctx, knowledge_delivery_sink=delivered.append)
            assert len(delivered) == 1
            outcome = _clean_review(ctx, config)
            outcome.review_result = delivered[0]
            return outcome

        first = run_orchestrator(
            OrchestratorConfig(target_path=target, out_dir=out,
                               resume=False,
                               joern_overrides={"enabled": False}),
            review_with_delivered_context,
        )
        assert first.terminated_by == "complete"
        assert first.reviewed == 1

        second = run_orchestrator(
            OrchestratorConfig(target_path=target, out_dir=out,
                               resume=False,
                               joern_overrides={"enabled": False}),
            review_with_delivered_context,
        )
        assert second.terminated_by == "complete"
        assert second.reviewed == 0


@pytest.fixture(scope="module")
def audit_cli():
    """Import the raptor-audit script as a module (trust marker set)."""

    with pytest.MonkeyPatch.context() as state:
        state.setenv("_RAPTOR_TRUSTED", "1")
        with module_registry_scope("raptor_audit_cli_empty_inv") as modules:
            spec = importlib.util.spec_from_loader(
                "raptor_audit_cli_empty_inv",
                importlib.machinery.SourceFileLoader(
                    "raptor_audit_cli_empty_inv", str(_SCRIPT),
                ),
            )
            mod = importlib.util.module_from_spec(spec)
            modules["raptor_audit_cli_empty_inv"] = mod
            with patch.object(sys, "path", sys.path.copy()):
                spec.loader.exec_module(mod)
            yield mod


class TestCliRefusalPresentation:
    def test_empty_inventory_is_not_a_completed_stop(self, audit_cli):
        assert "empty_inventory" not in audit_cli._COMPLETED_STOP_REASONS
        assert audit_cli._exit_code_for("empty_inventory") == 1

    def test_finalize_fails_lifecycle_and_skips_summary(
        self, audit_cli, tmp_path: Path, monkeypatch, capsys,
    ):
        # The refusal must NOT print the "Audit complete" line or stamp
        # the run completed — that is the exact silent-no-op shape the
        # guard exists to kill.
        failed: list[tuple[Path, str]] = []
        monkeypatch.setattr(
            audit_cli, "_lifecycle_fail",
            lambda out_dir, reason: failed.append((out_dir, reason)),
        )

        import core.audit.report as report_mod

        def _no_report(*a, **k):  # pragma: no cover - assertion path
            raise AssertionError(
                "generate_report must not run for an empty-inventory "
                "refusal")

        monkeypatch.setattr(report_mod, "generate_report", _no_report)

        class _Result:
            terminated_by = "empty_inventory"

        rc = audit_cli._finalize_run(tmp_path, _Result(), "")
        captured = capsys.readouterr()
        assert rc == 1
        assert failed and failed[0][0] == tmp_path
        assert "Audit complete" not in captured.out
        assert "Audit refused" in captured.err
