"""Original preparation/history producers; durable G writer tested separately."""
from copy import deepcopy

import pytest
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from .test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata

from core.audit.source_claim_decisions import decide_source_claim_material
from core.audit.source_claim_material import project_source_claim_material, SOURCE_CLAIM_MATERIAL_FIELD
from core.audit.source_outcome_claims import reduce_source_outcome_claims, native_source_claim_data_pin
from .test_prepared_claim_context import case  # noqa: F401 -- dependent original fixture
from .test_prepared_claim_pipeline import pipeline_case, run  # noqa: F401 -- original fixture
from .test_source_outcome_claims import inputs

FUNCTIONS = (reduce_source_outcome_claims, project_source_claim_material, native_source_claim_data_pin)


def material(c):
    values = inputs(c)
    transition = reduce_source_outcome_claims(**values)
    history = project_source_claim_material(values["history"], transition)
    return values, history


def test_actual_preparation_reproduces_published_material_without_reusing_states(pipeline_case):  # noqa: F811
    c = pipeline_case
    run(c)
    values, history = material(c)
    original = deepcopy(history)
    decision = decide_source_claim_material(history, values["snapshot"], values["source"], FUNCTIONS)
    assert decision["state"] == "recorded"
    assert decision["claims"][0]["state"] == "supported"
    assert decision["claims"][0]["accepted_event_ids"] == [values["snapshot"].facts[0].event_id]
    assert history == original
    assert len(c.calls) == 1


@pytest.mark.parametrize("fault", ["raw-result", "dependencies"])
def test_export_invalidates_previously_supported_fact_when_actual_inputs_change(pipeline_case, fault):  # noqa: F811
    import json
    c = pipeline_case
    run(c)
    values, history = material(c)
    if fault == "raw-result":
        next((c.out / "prepared-smt-results").glob("*.json")).write_text("{}")
    else:
        manifest = json.loads(c.manifest.read_text())
        manifest["target"]["dependencies"] = ["changed"]
        c.manifest.write_text(json.dumps(manifest))
    fresh = c.pipeline.source_claim_snapshot()
    decision = decide_source_claim_material(history, fresh, values["source"], FUNCTIONS)
    assert decision["state"] == "unresolved"
    assert decision["reason"] == "published_state_not_reproduced"
    assert all(row["state"] == "unresolved" for row in decision["claims"])
    assert len(c.calls) == 1


@pytest.mark.parametrize("fault", ["policy", "state", "event"])
def test_reader_does_not_adopt_changed_saved_material(pipeline_case, fault):  # noqa: F811
    c = pipeline_case
    run(c)
    values, history = material(c)
    packet = history[SOURCE_CLAIM_MATERIAL_FIELD]
    if fault == "policy":
        packet["policy_version"] = "future-unsupported-policy"
    elif fault == "state":
        packet["claims"][0]["state"] = "finding"
    else:
        packet["claims"][0]["accepted_event_ids"] = ["another-request"]
    decision = decide_source_claim_material(history, values["snapshot"], values["source"], FUNCTIONS)
    assert decision["state"] == "unresolved"
    assert all(row["state"] == "unresolved" for row in decision["claims"])
    assert len(c.calls) == 1


def test_standalone_writer_cannot_self_enroll_or_bypass_original_export_caller(tmp_path):
    from core.audit.source_claim_decisions import write_source_claim_decisions
    with pytest.raises(ValueError, match="source_claim_reader_(custody_unavailable|not_original_consumer)"):
        write_source_claim_decisions(tmp_path, object())
    assert not (tmp_path / "source-claim-decisions.json").exists()


@pytest.mark.slow
def test_report_load_does_not_reuse_old_artifact_after_current_export_refusal(sdk_clients, tmp_path):
    from core.json import save_json
    from core.audit.report import generate_report
    from core.audit import ordinary_primary_publication as publication
    from .test_original_ordinary_source_producer import original_native_case
    from .test_ordinary_primary_durable_G import invoke_actual_processor, actual_row
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, _ctx, bundle):
        with publication._original_ordinary_g_candidate(config, runtime):
            outcome, _result, _gap, _receipts = invoke_actual_processor(runtime, config, bundle)
            assert actual_row(config).body == outcome.body
            save_json(config.out_dir / "source-claim-decisions.json", {
                "version": 1, "policy_version": "source-claim-export-v1",
                "material_policy_version": "source-claim-material-v1",
                "role": "per-claim-original-publication-decisions", "status_authority": False,
                "observed_at_export": True, "rows": []})
            save_json(config.out_dir / "findings-graded.json", {"source_claim_decisions": {
                "state": "unavailable", "rows": [], "status_authority": False}})
            loaded = generate_report(config.out_dir, target_path=config.target_path)["source_claim_decisions"]
            assert loaded["state"] == "unavailable"
            assert loaded["rows"] == [] and loaded["status_authority"] is False
            assert len(bundle.state["requests"]) == 1


@pytest.mark.parametrize("fault", ["next-code", "payload-return"])
def test_original_delegate_return_fault_is_refused_before_next_foreign_call(pipeline_case, fault):  # noqa: F811
    import sys
    from core.audit import source_claim_decisions as reader
    from core.audit.findings_export import write_graded_findings
    from core.coverage import journal
    from core.audit.source_claim_reduction import capture_source_claims

    c = pipeline_case
    run(c)
    # The real fixture already exported an empty decisions artifact. Refusal
    # must preserve it, rather than pretend this invocation started absent.
    artifact = c.out / "source-claim-decisions.json"
    original_artifact = artifact.read_bytes()
    original_stamp = artifact.stat()
    original_code = journal.load_entries_checked.__code__
    callbacks = []
    injected = []
    previous = sys.getprofile()

    def foreign(*args, **kwargs):
        raise AssertionError("foreign journal must never run")

    assert foreign.__code__.co_freevars == original_code.co_freevars == ()

    def observe(frame, event, value):
        if event == "call" and frame.f_code is foreign.__code__:
            callbacks.append("foreign journal")
        if event == "return" and not injected:
            caller = frame.f_back
            if (fault == "next-code" and frame.f_code is capture_source_claims.__code__
                    and caller is not None and caller.f_code is reader.write_source_claim_decisions.__code__):
                injected.append(fault)
                journal.load_entries_checked.__code__ = foreign.__code__
            elif (fault == "payload-return" and frame.f_code is native_source_claim_data_pin.__code__
                    and caller is not None and caller.f_code is reader.write_source_claim_decisions.__code__):
                payload = frame.f_locals.get("value")
                if type(payload) is dict and payload.get("role") == "per-claim-original-publication-decisions":
                    injected.append(fault)
                    payload["role"] = "changed-after-original-pin"
        if previous is not None:
            previous(frame, event, value)

    export = {"findings": [], "clean_review_traces": [], "stats": {}}
    try:
        sys.setprofile(observe)
        if fault == "next-code":
            with pytest.raises(RuntimeError, match="source_claim_reader_definitions_changed"):
                write_graded_findings(export, c.out, prepared_claim_pipeline=c.pipeline)
        else:
            write_graded_findings(export, c.out, prepared_claim_pipeline=c.pipeline)
    finally:
        sys.setprofile(previous)
        journal.load_entries_checked.__code__ = original_code
        assert injected == [fault]
        assert callbacks == []
    if fault == "payload-return":
        assert export["source_claim_decisions"]["state"] == "unavailable"
    assert artifact.read_bytes() == original_artifact
    final_stamp = artifact.stat()
    assert (final_stamp.st_dev, final_stamp.st_ino, final_stamp.st_mode,
            final_stamp.st_uid, final_stamp.st_gid, final_stamp.st_nlink,
            final_stamp.st_size, final_stamp.st_mtime_ns, final_stamp.st_ctime_ns) == (
        original_stamp.st_dev, original_stamp.st_ino, original_stamp.st_mode,
        original_stamp.st_uid, original_stamp.st_gid, original_stamp.st_nlink,
        original_stamp.st_size, original_stamp.st_mtime_ns, original_stamp.st_ctime_ns)
    assert len(c.calls) == 1


@pytest.mark.slow
@pytest.mark.parametrize("fault", ["plain-alias", "plain-code"])
def test_actual_G_export_checks_plain_history_dependency_before_foreign_call(sdk_clients, tmp_path, fault):
    import sys
    from core.audit import source_claim_decisions as reader
    from core.audit import source_outcome_claims, ordinary_primary_publication as publication
    from core.audit.findings_export import write_graded_findings
    from core.audit.source_claim_reduction import capture_source_claims
    from .test_original_ordinary_source_producer import original_native_case
    from .test_ordinary_primary_durable_G import invoke_actual_processor, actual_row

    original_alias = reader._plain_history
    original_code = source_outcome_claims._plain_history.__code__
    injected, callbacks = [], []
    previous = sys.getprofile()

    def foreign(*args, **kwargs):
        raise AssertionError("foreign plain history must never execute")

    assert foreign.__code__.co_freevars == original_code.co_freevars == ()

    def observe(frame, event, value):
        if event == "call" and frame.f_code is foreign.__code__:
            callbacks.append("foreign plain history")
        if (event == "return" and not injected and frame.f_code is capture_source_claims.__code__
                and frame.f_back is not None and frame.f_back.f_code is reader.write_source_claim_decisions.__code__):
            injected.append(fault)
            if fault == "plain-alias":
                reader._plain_history = foreign
            else:
                source_outcome_claims._plain_history.__code__ = foreign.__code__
        if previous is not None:
            previous(frame, event, value)

    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, _ctx, bundle):
        with publication._original_ordinary_g_candidate(config, runtime):
            outcome, result, gap, _receipts = invoke_actual_processor(runtime, config, bundle)
            assert actual_row(config).body == outcome.body
            export = {"findings": [], "clean_review_traces": [], "stats": {}}
            try:
                sys.setprofile(observe)
                with pytest.raises(RuntimeError, match="source_claim_reader_definitions_changed"):
                    write_graded_findings(export, config.out_dir, prepared_claim_pipeline=config.prepared_claim_pipeline)
            finally:
                sys.setprofile(previous)
                reader._plain_history = original_alias
                source_outcome_claims._plain_history.__code__ = original_code
                assert injected == [fault]
                assert callbacks == []
            assert not (config.out_dir / "source-claim-decisions.json").exists()
            assert result.outcomes == [outcome]
            assert len(bundle.state["requests"]) == 1
            assert bundle.client._attempt_reservation_store.pending() == []


@pytest.mark.slow
def test_actual_G_export_rejects_joint_reader_cell_and_profile_rebaseline(sdk_clients, tmp_path):
    import sys
    from core.audit import source_claim_decisions as reader
    from core.audit import source_outcome_claims, ordinary_primary_publication as publication
    from core.audit.findings_export import write_graded_findings
    from .test_original_ordinary_source_producer import original_native_case
    from .test_ordinary_primary_durable_G import invoke_actual_processor, actual_row

    callbacks = []
    original_code = source_outcome_claims._plain_history.__code__
    previous = sys.getprofile()

    def foreign(*args, **kwargs):
        raise AssertionError("foreign reader history must never execute")

    assert foreign.__code__.co_freevars == original_code.co_freevars == ()

    def observe(frame, event, value):
        if event == "call" and frame.f_code is foreign.__code__:
            callbacks.append("foreign")
        if previous is not None:
            previous(frame, event, value)

    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, _ctx, bundle):
        with publication._original_ordinary_g_candidate(config, runtime):
            outcome, result, gap, _receipts = invoke_actual_processor(runtime, config, bundle)
            assert actual_row(config).body == outcome.body
            original_binding = reader._READER_CELL[0]
            assert publication.original_source_claim_reader() is original_binding
            original_profiles = original_binding[2]
            assert original_profiles[14][0] == "plain"
            try:
                source_outcome_claims._plain_history.__code__ = foreign.__code__
                old = original_profiles[14]
                replacement = (old[0], old[1], foreign.__code__, *old[3:])
                profiles = (*original_profiles[:14], replacement, *original_profiles[15:])
                reader._READER_CELL[0] = (*original_binding[:2], profiles, *original_binding[3:])
                assert publication.original_source_claim_reader() is original_binding
                assert reader._READER_CELL[0] is not original_binding
                sys.setprofile(observe)
                with pytest.raises(RuntimeError, match="source_claim_reader_definitions_changed"):
                    write_graded_findings({"findings": [], "clean_review_traces": [], "stats": {}},
                        config.out_dir, prepared_claim_pipeline=config.prepared_claim_pipeline)
            finally:
                sys.setprofile(previous)
                source_outcome_claims._plain_history.__code__ = original_code
                reader._READER_CELL[0] = original_binding
            assert callbacks == []
            assert not (config.out_dir / "source-claim-decisions.json").exists()
            assert result.outcomes == [outcome]
            assert len(bundle.state["requests"]) == 1
            assert bundle.client._attempt_reservation_store.pending() == []


@pytest.mark.slow
def test_actual_G_export_rejects_joint_getter_cells_and_reader_rebaseline(sdk_clients, tmp_path):
    import sys
    from core.audit import source_claim_decisions as reader
    from core.audit import source_outcome_claims, ordinary_primary_publication as publication
    from core.audit import source_claim_ownership as ownership
    from core.audit.findings_export import write_graded_findings
    from .test_original_ordinary_source_producer import original_native_case
    from .test_ordinary_primary_durable_G import invoke_actual_processor, actual_row

    callbacks = []
    original_code = source_outcome_claims._plain_history.__code__
    previous = sys.getprofile()

    def foreign(*args, **kwargs):
        raise AssertionError("foreign reader history must never execute")

    assert foreign.__code__.co_freevars == original_code.co_freevars == ()

    def observe(frame, event, value):
        if event == "call" and frame.f_code is foreign.__code__:
            callbacks.append("foreign")
        if previous is not None:
            previous(frame, event, value)

    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, _ctx, bundle):
        with publication._original_ordinary_g_candidate(config, runtime):
            outcome, result, gap, _receipts = invoke_actual_processor(runtime, config, bundle)
            assert actual_row(config).body == outcome.body
            original_binding = reader._READER_CELL[0]
            assert publication.original_source_claim_reader() is original_binding
            original_parent = original_binding[0]
            parent_cells = dict(zip(publication.original_source_claim_parent.__code__.co_freevars,
                                    publication.original_source_claim_parent.__closure__))
            reader_cells = dict(zip(publication.original_source_claim_reader.__code__.co_freevars,
                                    publication.original_source_claim_reader.__closure__))
            parent_cell = parent_cells['source_binding']
            reader_cell = reader_cells['reader_binding']
            assert parent_cell.cell_contents is original_parent
            assert reader_cell.cell_contents is original_binding
            assert ownership._BINDING is publication._SOURCE_CLAIM_CUSTODY is original_parent
            issued_parent = parent_cells['source_issued_row'].cell_contents
            issued_reader = reader_cells['reader_issued_row'].cell_contents
            original_profiles = original_binding[2]
            assert original_profiles[14][0] == "plain"
            try:
                source_outcome_claims._plain_history.__code__ = foreign.__code__
                old = original_profiles[14]
                replacement = (old[0], old[1], foreign.__code__, *old[3:])
                profiles = (*original_profiles[:14], replacement, *original_profiles[15:])
                fake_parent = tuple(list(original_parent))
                fake_binding = (fake_parent, original_binding[1], profiles, *original_binding[3:])
                parent_cell.cell_contents = fake_parent
                reader_cell.cell_contents = fake_binding
                reader._READER_CELL[0] = fake_binding
                ownership._BINDING = fake_parent
                publication._SOURCE_CLAIM_CUSTODY = fake_parent
                assert parent_cells['source_issued_row'].cell_contents is issued_parent
                assert reader_cells['reader_issued_row'].cell_contents is issued_reader
                assert reader._READER_CELL[0] is not original_binding
                sys.setprofile(observe)
                with pytest.raises(RuntimeError, match="source_claim_reader_definitions_changed"):
                    write_graded_findings({"findings": [], "clean_review_traces": [], "stats": {}},
                        config.out_dir, prepared_claim_pipeline=config.prepared_claim_pipeline)
            finally:
                sys.setprofile(previous)
                source_outcome_claims._plain_history.__code__ = original_code
                parent_cell.cell_contents = original_parent
                reader_cell.cell_contents = original_binding
                ownership._BINDING = original_parent
                publication._SOURCE_CLAIM_CUSTODY = original_parent
                reader._READER_CELL[0] = original_binding
            assert publication.original_source_claim_parent() is original_parent
            assert publication.original_source_claim_reader() is original_binding
            assert callbacks == []
            assert not (config.out_dir / "source-claim-decisions.json").exists()
            assert result.outcomes == [outcome]
            assert len(bundle.state["requests"]) == 1
            assert bundle.client._attempt_reservation_store.pending() == []
