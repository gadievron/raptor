"""Captured input bytes feed source observations without compiler authority."""
from dataclasses import replace
import hashlib
from core.audit.preprocessor_view import ExpandedView
from core.inventory.compiler_inputs import capture_compiler_inputs
from core.inventory.expanded_graph import ExpansionContext, _observe_captured_expansion
from core.inventory.extractors import extract_items


def _case(tmp_path):
    source = "void work(){ WRAP(); }"
    (tmp_path / "owned.c").write_text(source)
    bundle = capture_compiler_inputs(tmp_path, source="owned.c", inputs=(), configuration_id="debug")
    inv = {"files": [{"path": "owned.c", "language": "c", "sha256": hashlib.sha256(source.encode()).hexdigest(),
        "items": [item.to_dict() for item in extract_items("owned.c", "c", source)]}]}
    view = ExpandedView(ok=True, file_path="owned.c", text="void work(){ danger(); }",
        line_map=(("owned.c", 1),), tool="reported-tool", source_files=("owned.c",))
    return bundle, inv, view


def test_mutated_host_source_does_not_change_captured_candidate(tmp_path):
    bundle, inventory, view = _case(tmp_path)
    (tmp_path / "owned.c").write_text("replacement")
    result = _observe_captured_expansion(view, language="c", context=ExpansionContext("debug"), source_inventory=inventory, bundle=bundle)
    observation, = result.observations
    assert observation.candidate_source_caller.name == "work"
    assert observation.origin_byte_span is None and observation.mapping == "line_candidate"
    assert result.captured_bundle_id == bundle.bundle_id and result.captured_input_set_complete
    assert not result.compiler_input_link_verified and not result.build_context_verified and not result.can_establish_absence


def test_config_mismatch_and_changed_captured_payload_refuse(tmp_path):
    bundle, inventory, view = _case(tmp_path)
    result = _observe_captured_expansion(view, language="c", context=ExpansionContext("release"), source_inventory=inventory, bundle=bundle)
    assert not result.observations and result.loss == (("captured_configuration_mismatch", 1),)
    corrupted = replace(bundle, inputs=(replace(bundle.inputs[0], data=b"corrupted"),))
    result = _observe_captured_expansion(view, language="c", context=ExpansionContext("debug"), source_inventory=inventory, bundle=corrupted)
    assert not result.observations and result.loss == (("captured_input_hash_mismatch", 1),)


def test_partial_explicit_inputs_retain_loss_with_positive_candidate(tmp_path):
    bundle, inventory, view = _case(tmp_path)
    bundle = capture_compiler_inputs(tmp_path, source="owned.c", inputs=("missing.h",), configuration_id="debug")
    result = _observe_captured_expansion(view, language="c", context=ExpansionContext("debug"), source_inventory=inventory, bundle=bundle)
    assert result.observations and result.status == "partial"
    assert not result.captured_input_set_complete and ("captured_input-unavailable", 1) in result.loss


def test_malformed_public_bundle_members_refuse_without_crashing(tmp_path):
    bundle, inventory, view = _case(tmp_path)
    for invalid in (replace(bundle, inputs=(None,)), replace(bundle, losses=(None,)),
                    replace(bundle, losses=(None,) * 4099), replace(bundle, bundle_id="x" * 10000)):
        result = _observe_captured_expansion(view, language="c", context=ExpansionContext("debug"), source_inventory=inventory, bundle=invalid)
        assert result.status == "refused" and not result.observations


def test_unpaired_surrogate_bundle_labels_refuse_before_hashing(tmp_path):
    bundle, inventory, view = _case(tmp_path)
    for invalid in (replace(bundle, configuration_id="\ud800"),
                    replace(bundle, source="\ud800"),
                    replace(bundle, inputs=(replace(bundle.inputs[0], logical_path="\ud800"),))):
        result = _observe_captured_expansion(view, language="c", context=ExpansionContext("debug"), source_inventory=inventory, bundle=invalid)
        assert result.status == "refused" and not result.observations


def test_reported_spelling_range_stays_separate_from_original_review_span(tmp_path):
    from core.inventory.compiler_spans import ReportedByteRange, ReportedCompilerSpan
    bundle, inventory, view = _case(tmp_path)
    raw = bundle.inputs[0].data
    start = raw.index(b"work")
    reported = ReportedCompilerSpan(ReportedByteRange("owned.c", start, start + 4, hashlib.sha256(b"work").hexdigest()), None)
    result = _observe_captured_expansion(view, language="c", context=ExpansionContext("debug"), source_inventory=inventory, bundle=bundle, reported_spans=(reported,))
    observed, = result.reported_span_observations
    assert observed.spelling.start == start and observed.expansion is None
    call, = result.observations
    assert call.origin_byte_span is None and call.mapping == "line_candidate"
    assert not result.compiler_input_link_verified and not result.build_context_verified and not result.can_establish_absence


def test_invalid_reported_ranges_preserve_call_and_capture_losses(tmp_path):
    from core.inventory.compiler_spans import ReportedCompilerSpan
    bundle, inventory, view = _case(tmp_path)
    bundle = capture_compiler_inputs(tmp_path, source="owned.c", inputs=("missing.h",), configuration_id="debug")
    result = _observe_captured_expansion(view, language="c", context=ExpansionContext("debug"), source_inventory=inventory, bundle=bundle, reported_spans=(ReportedCompilerSpan(None, None),))
    assert result.observations and not result.reported_span_observations
    assert result.status == "partial"
    assert ("captured_input-unavailable", 1) in result.loss and ("reported-span-unmapped", 1) in result.loss
    assert not result.captured_input_set_complete and not result.compiler_input_link_verified


def test_reported_ranges_change_artifact_identity_but_cannot_rescue_failed_view(tmp_path):
    from core.inventory.compiler_spans import ReportedByteRange, ReportedCompilerSpan
    bundle, inventory, view = _case(tmp_path)
    def observe(reports):
        return _observe_captured_expansion(view, language="c", context=ExpansionContext("debug"), source_inventory=inventory, bundle=bundle, reported_spans=reports)
    raw = bundle.inputs[0].data
    first = ReportedCompilerSpan(ReportedByteRange("owned.c", 0, 4, hashlib.sha256(raw[:4]).hexdigest()), None)
    second = ReportedCompilerSpan(ReportedByteRange("owned.c", 5, 9, hashlib.sha256(raw[5:9]).hexdigest()), None)
    assert observe((first,)).artifact_id != observe((second,)).artifact_id
    view.ok = False
    refused = observe((first,))
    assert refused.status == "unavailable" and not refused.reported_span_observations
    assert not refused.observations and not refused.compiler_input_link_verified


def test_reported_ranges_serialize_separately_and_queries_remain_unverified(tmp_path):
    from core.inventory.compiler_spans import ReportedByteRange, ReportedCompilerSpan
    from core.inventory.expanded_graph import merge_expanded_graph
    from core.analysis.expanded_graph import _observed_callers
    bundle, inventory, view = _case(tmp_path)
    raw = bundle.inputs[0].data
    record = ReportedCompilerSpan(ReportedByteRange("owned.c", 0, 4, hashlib.sha256(raw[:4]).hexdigest()), None)
    result = _observe_captured_expansion(view, language="c", context=ExpansionContext("debug"), source_inventory=inventory, bundle=bundle, reported_spans=(record,))
    source_graph = {"calls": [{"chain": ["WRAP"]}]}
    merged = merge_expanded_graph(source_graph, result)
    assert source_graph == {"calls": [{"chain": ["WRAP"]}]}
    serialized, = merged["expanded_observations"]
    reported, = serialized["reported_span_observations"]
    assert reported["spelling"]["logical_path"] == "owned.c" and reported["expansion"] is None
    assert serialized["observations"][0]["origin_byte_span"] is None
    assert not serialized["compiler_input_link_verified"] and not serialized["build_context_verified"]
    query = _observed_callers(result, ("danger",))
    assert query.observations and not query.can_establish_absence and not query.build_context_verified
