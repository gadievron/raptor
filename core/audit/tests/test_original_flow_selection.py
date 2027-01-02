"""UNRUN original owner/source selection controls, not flow SDK qualification.

The genuine initial source wrapper creates each owner; no registry is populated
by a fixture. Flow dispatch remains unbound and must not reach another wire.
"""
from copy import copy
import pytest
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata  # noqa: F401
from core.audit import original_flow_members as flow
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_original_flow_member_ack import invoke_acknowledged_processor

def invoke_actual_original(runtime,config,ctx,bundle):
    return invoke_acknowledged_processor(runtime,config,bundle,occurrence=ctx)[0]
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


def selected_inputs(ctx):
    checklist = {"files": [{"path": "unit.py", "items": [
        {"name": "caller", "line_start": 3, "line_end": 4}]}]}
    hop = {"file": "unit.py", "name": "caller", "line": 3}
    trace = {"id": "owned-flow", "source": dict(hop),
             "hops": [dict(hop)], "sink": dict(hop)}
    return checklist, trace


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_owner_selection_is_nonmutating_and_copy_is_not_issued(sdk_clients, tmp_path):
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        invoke_actual_original(runtime, config, ctx, bundle)
        key = ("unit.py", "caller", 3)
        owner = runtime._assessment_owners.current[key]
        before = (dict(runtime._assessment_owners.primary_completions),
                  dict(runtime._assessment_owners.primary_publications), runtime._calls[key])
        checklist, trace = selected_inputs(ctx)
        with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace,
                                          lambda gap: ctx) as issued:
            assert flow._measure_flow(runtime, issued) is issued
            assert issued.steps == (0, 0, 0) and len(issued.members) == 1
            assert issued.members[0].owner is owner
            assert flow._issued_flow_current(runtime, copy(issued)) is None
            assert issued.scope is None  # This control selects, never dispatches.
        assert flow._issued_flow_current(runtime, issued) is None
        assert runtime._assessment_owners.current[key] is owner
        assert before == (dict(runtime._assessment_owners.primary_completions),
                          dict(runtime._assessment_owners.primary_publications), runtime._calls[key])
        assert len(bundle.state["requests"]) == 1


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize("drift", ["physical", "context", "row_copy", "trace"])
def test_actual_selection_refuses_drift_after_callback(sdk_clients, tmp_path, drift):
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        invoke_actual_original(runtime, config, ctx, bundle)
        checklist, trace = selected_inputs(ctx)
        def assemble(gap):
            if drift == "physical":
                (config.target_path / "unit.py").write_text("def caller():\n    return None\n")
            elif drift == "context":
                ctx["source"] = "def caller():\n    return None\n"
            elif drift == "row_copy":
                checklist["files"][0]["items"][0] = dict(checklist["files"][0]["items"][0])
            else:
                trace["hops"][0]["line"] = 4
            return ctx
        with pytest.raises(ValueError):
            with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble):
                pytest.fail("changed original selection was yielded")
        assert len(bundle.state["requests"]) == 1


@pytest.mark.fresh_process
@pytest.mark.slow
def test_preparation_terminal_releases_only_winning_reservation(sdk_clients, tmp_path):
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        invoke_actual_original(runtime, config, ctx, bundle)
        checklist, trace = selected_inputs(ctx)
        terminal = KeyboardInterrupt("owned preparation")
        def interrupted(gap):
            with pytest.raises(ValueError, match="flow_selection_busy"):
                with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace,
                                                  lambda original_gap: ctx):
                    pytest.fail("reentrant loser yielded")
            raise terminal
        with pytest.raises(KeyboardInterrupt) as caught:
            with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, interrupted):
                pytest.fail("interrupted preparation yielded")
        assert caught.value is terminal
        with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace,
                                          lambda gap: ctx) as issued:
            assert flow._issued_flow_current(runtime, issued) is issued
        assert len(bundle.state["requests"]) == 1


@pytest.mark.fresh_process
@pytest.mark.slow
def test_retired_original_owner_invalidates_flow_without_replacement_by_flow(sdk_clients, tmp_path):
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        invoke_actual_original(runtime, config, ctx, bundle)
        checklist, trace = selected_inputs(ctx)
        with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace,
                                          lambda gap: ctx) as issued:
            previous = issued.members[0].owner
            successor = runtime._assessment_owners.begin(runtime._origin(ctx), "owned-successor", config)
            assert successor is not None and successor is not previous
            assert flow._issued_flow_current(runtime, issued) is None
        assert len(bundle.state["requests"]) == 1


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize("mutation", ["unchanged", "equal_bool", "int_subclass", "nested_object"])
def test_original_assembler_trace_type_mutation_is_observed_and_refused(
        sdk_clients, tmp_path, mutation):
    class DerivedInt(int):
        pass
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        invoke_actual_original(runtime, config, ctx, bundle)
        checklist, trace = selected_inputs(ctx)
        # This is a real trace scalar; it need not be an occurrence line to be
        # part of the original producer's immutable selection material.
        trace["hops"][0]["observation"] = {"position": 1}
        observed = []
        def assemble(gap):
            before = trace["hops"][0]["observation"]["position"]
            replacement = {"unchanged": 1, "equal_bool": True,
                           "int_subclass": DerivedInt(1), "nested_object": object()}[mutation]
            trace["hops"][0]["observation"]["position"] = replacement
            observed.append((type(before), type(replacement), before is replacement))
            return ctx
        if mutation == "unchanged":
            with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
                assert flow._measure_flow(runtime, issued) is issued
        else:
            with pytest.raises(ValueError):
                with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble):
                    pytest.fail("mutated trace selection yielded")
        assert len(observed) == 1 and observed[0][0] is int
        assert observed[0][1] is {"unchanged": int, "equal_bool": bool,
                                 "int_subclass": DerivedInt, "nested_object": object}[mutation]
        assert len(bundle.state["requests"]) == 1
        # All failed preparations release THEIR selection reservation. Restore
        # original data, not owner state, and require a real fresh selection.
        trace["hops"][0]["observation"]["position"] = 1
        with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace,
                                          lambda gap: ctx) as fresh:
            assert flow._issued_flow_current(runtime, fresh) is fresh


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize("drift", ["unchanged", "target", "output", "store"])
def test_original_owner_namespace_is_not_rebased_at_flow_entry(sdk_clients, tmp_path, drift):
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        invoke_actual_original(runtime, config, ctx, bundle)
        key = ("unit.py", "caller", 3)
        owner = runtime._assessment_owners.current[key]
        original_target, original_out = config.target_path, config.out_dir
        store = bundle.client._attempt_reservation_store
        original_store_out = store.out_dir
        other = tmp_path / "different-original-namespace"
        other.mkdir()
        # Same bytes in a different root cannot relabel the retained owner.
        (other / "unit.py").write_bytes((original_target / "unit.py").read_bytes())
        checklist, trace = selected_inputs(ctx)
        assembled = []
        def assemble(gap):
            assembled.append(gap)
            return ctx
        try:
            if drift == "target":
                config.target_path = other
            elif drift == "output":
                config.out_dir = other
            elif drift == "store":
                store.out_dir = other
            if drift == "unchanged":
                with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
                    assert flow._measure_flow(runtime, issued) is issued
                assert len(assembled) == 1
            else:
                # Output drift may be refused even earlier by the genuine
                # controller's original RunLock check. This is not a claim
                # that this case specifically reaches the new path equality.
                with pytest.raises(ValueError):
                    with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble):
                        pytest.fail("pre-entry namespace drift yielded")
                assert assembled == []
        finally:
            config.target_path, config.out_dir, store.out_dir = original_target, original_out, original_store_out
        assert runtime._assessment_owners.current[key] is owner
        assert owner.target_root == original_target.resolve() and owner.out_dir == original_out.resolve()
        assert len(bundle.state["requests"]) == 1
        with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace,
                                          lambda gap: ctx) as fresh:
            assert flow._measure_flow(runtime, fresh) is fresh


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize("drift", ["target", "output", "store"])
def test_original_namespace_callback_change_cannot_pass_final_pure_cas(sdk_clients, tmp_path, drift):
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        invoke_actual_original(runtime, config, ctx, bundle)
        checklist, trace = selected_inputs(ctx)
        store = bundle.client._attempt_reservation_store
        original = (config.target_path, config.out_dir, store.out_dir)
        alternate = tmp_path / "callback-namespace"
        alternate.mkdir()
        observed = []
        def assemble(gap):
            if drift == "target":
                config.target_path = alternate
            elif drift == "output":
                config.out_dir = alternate
            else:
                store.out_dir = alternate
            observed.append(drift)
            return ctx
        try:
            with pytest.raises(ValueError):
                with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble):
                    pytest.fail("callback namespace change yielded")
            assert observed == [drift]
        finally:
            config.target_path, config.out_dir, store.out_dir = original
        assert len(bundle.state["requests"]) == 1
        with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace,
                                          lambda gap: ctx) as fresh:
            assert flow._measure_flow(runtime, fresh) is fresh
