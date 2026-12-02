"""Captured input bytes feed source observations without compiler authority."""
from dataclasses import replace
import hashlib
from core.audit.preprocessor_view import ExpandedView
from core.inventory.compiler_inputs import capture_compiler_inputs
from core.inventory.expanded_graph import ExpansionContext, observe_captured_expansion
from core.inventory.extractors import extract_items


def case(tmp_path):
    source = "void work(){ WRAP(); }"
    (tmp_path / "owned.c").write_text(source)
    bundle = capture_compiler_inputs(tmp_path, source="owned.c", inputs=(), configuration_id="debug")
    inv = {"files": [{"path": "owned.c", "language": "c", "sha256": hashlib.sha256(source.encode()).hexdigest(),
        "items": [item.to_dict() for item in extract_items("owned.c", "c", source)]}]}
    view = ExpandedView(ok=True, file_path="owned.c", text="void work(){ danger(); }",
        line_map=(("owned.c", 1),), tool="reported-tool", source_files=("owned.c",))
    return bundle, inv, view


def test_mutated_host_source_does_not_change_captured_candidate(tmp_path):
    bundle, inventory, view = case(tmp_path)
    (tmp_path / "owned.c").write_text("replacement")
    result = observe_captured_expansion(view, language="c", context=ExpansionContext("debug"), source_inventory=inventory, bundle=bundle)
    observation, = result.observations
    assert observation.candidate_source_caller.name == "work"
    assert observation.origin_byte_span is None and observation.mapping == "line_candidate"
    assert result.captured_bundle_id == bundle.bundle_id and result.captured_input_set_complete
    assert not result.compiler_input_link_verified and not result.build_context_verified and not result.can_establish_absence


def test_config_mismatch_and_changed_captured_payload_refuse(tmp_path):
    bundle, inventory, view = case(tmp_path)
    result = observe_captured_expansion(view, language="c", context=ExpansionContext("release"), source_inventory=inventory, bundle=bundle)
    assert not result.observations and result.loss == (("captured_configuration_mismatch", 1),)
    corrupted = replace(bundle, inputs=(replace(bundle.inputs[0], data=b"corrupted"),))
    result = observe_captured_expansion(view, language="c", context=ExpansionContext("debug"), source_inventory=inventory, bundle=corrupted)
    assert not result.observations and result.loss == (("captured_input_hash_mismatch", 1),)


def test_partial_explicit_inputs_retain_loss_with_positive_candidate(tmp_path):
    bundle, inventory, view = case(tmp_path)
    bundle = capture_compiler_inputs(tmp_path, source="owned.c", inputs=("missing.h",), configuration_id="debug")
    result = observe_captured_expansion(view, language="c", context=ExpansionContext("debug"), source_inventory=inventory, bundle=bundle)
    assert result.observations and result.status == "partial"
    assert not result.captured_input_set_complete and ("captured_input-unavailable", 1) in result.loss


def test_malformed_public_bundle_members_refuse_without_crashing(tmp_path):
    bundle, inventory, view = case(tmp_path)
    for invalid in (replace(bundle, inputs=(None,)), replace(bundle, losses=(None,)),
                    replace(bundle, losses=(None,) * 4099), replace(bundle, bundle_id="x" * 10000)):
        result = observe_captured_expansion(view, language="c", context=ExpansionContext("debug"), source_inventory=inventory, bundle=invalid)
        assert result.status == "refused" and not result.observations


def test_unpaired_surrogate_bundle_labels_refuse_before_hashing(tmp_path):
    bundle, inventory, view = case(tmp_path)
    for invalid in (replace(bundle, configuration_id="\ud800"),
                    replace(bundle, source="\ud800"),
                    replace(bundle, inputs=(replace(bundle.inputs[0], logical_path="\ud800"),))):
        result = observe_captured_expansion(view, language="c", context=ExpansionContext("debug"), source_inventory=inventory, bundle=invalid)
        assert result.status == "refused" and not result.observations
