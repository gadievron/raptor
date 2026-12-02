"""Prepared expansion candidates reach enrichment without another tool run."""
from __future__ import annotations

import hashlib
import json

import pytest

from core.audit.preprocessor_view import ExpandedView
from core.inventory.extractors import _ts_parser_for
from core.inventory.sink_discovery import SinkDiscoveryResult
from core.orchestration import context_map_sinks as sinks


def _prepared(tmp_path, monkeypatch, names=("one.c", "two.c"), *, source_bytes=None):
    if _ts_parser_for("c") is None:
        pytest.skip("C grammar required")
    source_bytes = source_bytes or b"void f(){ WRAP(); }"
    records, views, calls = [], {}, []
    for name in names:
        (tmp_path / name).write_bytes(source_bytes)
        records.append({"path": name, "sha256": hashlib.sha256(source_bytes).hexdigest()})
        views[name] = ExpandedView(
            ok=True, file_path=name, text="void f(){ candidate(); }",
            line_map=((name, 1),), tool="owned prepared fixture", source_files=(name,),
        )

    def expand(**kwargs):
        calls.append(kwargs["file_path"])
        return views[kwargs["file_path"]]

    monkeypatch.setattr("core.audit.preprocessor_view.expand_translation_unit", expand)
    monkeypatch.setattr(sinks, "discover_sinks_for_target", lambda *a, **kw: SinkDiscoveryResult([], [], [], {}))
    monkeypatch.setattr(sinks, "_merge_heuristic_sinks", lambda *a, **kw: 0)
    return {"files": records}, views, calls


def test_actual_enrichment_accumulates_two_views_without_extra_expansion(tmp_path, monkeypatch):
    inventory, _, calls = _prepared(tmp_path, monkeypatch)
    context = {"sinks": [], "sink_details": [], "entry_points": []}
    assert sinks.enrich_with_sink_discovery(context, tmp_path, source_inventory=inventory) > 0
    assert calls == ["one.c", "two.c"]
    envelopes = context["expanded_observations"]
    assert len(envelopes) == 2
    assert {e["observations"][0]["origin_file"] for e in envelopes} == {"one.c", "two.c"}
    for envelope in envelopes:
        assert envelope["observations"][0]["callee_chain"] == ("candidate",)
        assert envelope["observations"][0]["candidate_source_caller"]["name"] == "f"
        assert envelope["can_establish_absence"] is False
        assert envelope["build_context_verified"] is False
        assert envelope["compiler_input_link_verified"] is False
    assert context["sinks"] == context["sink_details"] == []
    assert context["expanded_observation_loss"] == {}


def test_changed_source_refuses_inventory_attribution(tmp_path, monkeypatch):
    inventory, _, _ = _prepared(tmp_path, monkeypatch, ("one.c",))
    inventory["files"][0]["sha256"] = "0" * 64
    context = {}
    sinks.enrich_with_sink_discovery(context, tmp_path, source_inventory=inventory)
    envelope, = context["expanded_observations"]
    assert envelope["status"] == "refused"
    assert envelope["observations"] == ()
    assert ("source_snapshot_mismatch", 1) in envelope["loss"]


def test_missing_inventory_discloses_refusal_without_inventing_hashes(tmp_path, monkeypatch):
    _, _, calls = _prepared(tmp_path, monkeypatch, ("one.c",))
    context = {}
    sinks.enrich_with_sink_discovery(context, tmp_path)
    assert calls == ["one.c"]
    assert context["expanded_observations"][0]["loss"] == (("source_inventory_unavailable", 1),)


def test_view_budget_is_aggregate_and_disclosed(tmp_path, monkeypatch):
    inventory, _, calls = _prepared(tmp_path, monkeypatch)
    monkeypatch.setattr(sinks, "EXPANDED_OBSERVATION_VIEW_CAP", 1)
    context = {}
    sinks.enrich_with_sink_discovery(context, tmp_path, source_inventory=inventory)
    assert len(context["expanded_observations"]) == 1
    assert context["expanded_observation_loss"]["consumer_view_budget"] == 1
    assert calls == ["one.c", "two.c"]


def test_call_budget_is_aggregate_and_retains_loss(tmp_path, monkeypatch):
    inventory, _, _ = _prepared(tmp_path, monkeypatch)
    monkeypatch.setattr(sinks, "EXPANDED_OBSERVATION_CALL_CAP", 1)
    context = {}
    sinks.enrich_with_sink_discovery(context, tmp_path, source_inventory=inventory)
    first, second = context["expanded_observations"]
    assert len(first["observations"]) == 1
    assert second["observations"] == ()
    assert ("consumer_observation_budget", 1) in second["loss"]
    assert second["status"] == "partial"


def test_output_budget_is_disclosed_without_unbounded_envelopes(tmp_path, monkeypatch):
    inventory, _, _ = _prepared(tmp_path, monkeypatch)
    monkeypatch.setattr(sinks, "EXPANDED_OBSERVATION_BYTE_CAP", 1)
    context = {}
    sinks.enrich_with_sink_discovery(context, tmp_path, source_inventory=inventory)
    assert context["expanded_observations"] == []
    assert context["expanded_observation_loss"]["consumer_output_budget"] == 2


@pytest.mark.parametrize("mode", ["disabled", "unavailable", "no-candidate"])
def test_rerun_cannot_keep_stale_positive_observations(tmp_path, monkeypatch, mode):
    inventory, views, calls = _prepared(tmp_path, monkeypatch, ("one.c",))
    context = {}
    sinks.enrich_with_sink_discovery(context, tmp_path, source_inventory=inventory)
    assert context["expanded_observations"][0]["observations"]
    calls.clear()
    if mode == "unavailable":
        views["one.c"].ok = False
    elif mode == "no-candidate":
        (tmp_path / "one.c").write_text("void f() {}")
    assert sinks.enrich_with_sink_discovery(
        context, tmp_path, source_inventory=inventory, expand_macros=mode != "disabled",
    ) > 0
    assert context["expanded_observations"] == []
    assert context["expanded_observation_loss"]
    assert calls == (["one.c"] if mode == "unavailable" else [])


def test_source_capture_preserves_crlf_byte_hashes(tmp_path, monkeypatch):
    inventory, _, _ = _prepared(
        tmp_path, monkeypatch, ("one.c",), source_bytes=b"void f(){ WRAP(); }\r\n",
    )
    context = {}
    sinks.enrich_with_sink_discovery(context, tmp_path, source_inventory=inventory)
    envelope, = context["expanded_observations"]
    assert envelope["status"] == "observed"
    assert envelope["observations"][0]["origin_sha256"] == inventory["files"][0]["sha256"]


def test_non_utf8_capture_refuses_without_aborting_enrichment(tmp_path, monkeypatch):
    inventory, _, _ = _prepared(
        tmp_path, monkeypatch, ("one.c",), source_bytes=b"void f(){ WRAP(); } //\xff",
    )
    context = {}
    sinks.enrich_with_sink_discovery(context, tmp_path, source_inventory=inventory)
    assert context["expanded_observations"][0]["loss"] == (("consumer_observation_failed", 1),)
    assert "sink_discovery" in context


def test_escaping_marker_source_is_not_read_or_attributed(tmp_path, monkeypatch):
    inventory, views, _ = _prepared(tmp_path, monkeypatch, ("one.c",))
    outside = tmp_path.parent / "outside.c"
    outside.write_text("void outside() {}")
    views["one.c"].source_files = ("../outside.c",)
    context = {}
    sinks.enrich_with_sink_discovery(context, tmp_path, source_inventory=inventory)
    assert context["expanded_observations"][0]["loss"] == (("source_capture_unavailable", 1),)


def test_cli_hands_existing_inventory_to_sink_stage(tmp_path, monkeypatch):
    from core.orchestration.tests.test_libexec_enrich_context_map import _run

    target = tmp_path / "target"
    target.mkdir()
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "context-map.json").write_text(json.dumps({"sinks": []}))
    (run_dir / "checklist.json").write_text(json.dumps({"target_path": str(target), "files": []}))
    inventory = {"files": [{"path": "owned.c", "sha256": "1" * 64}]}
    monkeypatch.setattr(
        "core.orchestration.checklist_inventory.inventory_from_checklist", lambda checklist: inventory,
    )
    seen = []

    def sink_stage(context_map, target_path, *, source_inventory=None):
        seen.append(source_inventory)
        return 0

    assert _run(run_dir, monkeypatch, sink_stage) == 0
    assert seen == [inventory]
    assert seen[0] is inventory


def test_symlink_marker_capture_is_refused(tmp_path, monkeypatch):
    inventory, views, _ = _prepared(tmp_path, monkeypatch, ("one.c",))
    outside = tmp_path.parent / "symlink-outside.c"
    outside.write_text("void outside() {}")
    (tmp_path / "alias.h").symlink_to(outside)
    views["one.c"].source_files = ("alias.h",)
    context = {}
    sinks.enrich_with_sink_discovery(context, tmp_path, source_inventory=inventory)
    assert context["expanded_observations"][0]["loss"] == (("source_capture_unavailable", 1),)
