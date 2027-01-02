"""UNRUN: original factory, source issuer, Phase2 and SDK MockTransport."""
from pathlib import Path
import json

import pytest
from core.audit import knowledge_resume_normal as normal, knowledge_study as study
from core.audit import knowledge_resume_runtime_hooks as hooks, orchestrator
from core.audit.tests.test_original_ordinary_source_producer import (
    original_native_case, _issue_original_requests,
)
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients

pytestmark = pytest.mark.fresh_process(whole_file=True)

@pytest.mark.parametrize("mode", ["healthy", "different", "prepare-mutation", "target-mutation", "wire-mutation", "ambiguous", "path-foreign"])
@pytest.mark.slow
def test_original_copied_fullfile_focus_with_currentness(
        sdk_clients, tmp_path, monkeypatch, mode):
    monkeypatch.setenv("RAPTOR_STUDY_MAX_OUTPUT_TOKENS", "1024")
    full = tmp_path / "full-study"
    full.mkdir()
    # The original bounded root scan cannot reach unit.py after these files.
    # This is a real source tree, not a substituted resolver result.
    # Ambiguity needs two actual discovered candidates. An over-limit global
    # scan now refuses atomically instead of returning a partial candidate set.
    # All focus/currentness cases retain the original 4001-file challenge.
    for index in range(0 if mode == "ambiguous" else 4001):
        (full / f"a{index:04}.py").write_text("# bounded unrelated source\n")
    factory = normal.initialize_original_normal_runtime
    def initialize(config, **kwargs):
        target = Path(config.target_path) / "unit.py"
        if mode == "ambiguous":
            # Preserve the genuine caller occurrence at lines3–4 while
            # removing the local class. Two DISTINCT actual current files
            # make the existing resolver return two declaration candidates.
            lines = target.read_text().splitlines(keepends=True)
            target.write_text("\n\n" + "".join(lines[2:]))
            for name in ("000-one.py", "000-two.py"):
                (full / name).write_text("class foo_t:\n    pass\n")
        text = target.read_text()
        (full / "unit.py").write_text(text + ("# foreign full file\n" if mode == "different" else ""))
        if mode == "path-foreign":
            foreign = tmp_path / "foreign.py"
            foreign.write_text(text)
            (full / "unit.py").unlink()
            (full / "unit.py").symlink_to(foreign)
        config.study_root = full  # Real original configuration BEFORE factory capture.
        return factory(config, **kwargs)
    monkeypatch.setattr(normal, "initialize_original_normal_runtime", initialize)
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        requests = _issue_original_requests(runtime, config, ctx, bundle)
        request, = requests
        key = runtime._key(request.origin)
        controller = hooks.original_controller(runtime)
        plans, begins, wire_ids = [], [], []
        prepare = study._prepare
        def prepare_observed(*args, **kwargs):
            plan = prepare(*args, **kwargs)
            plans.append(plan)
            if mode == "prepare-mutation":
                (full / "unit.py").write_text((full / "unit.py").read_text() + "# changed before bind\n")
            if mode == "target-mutation":
                target = Path(config.target_path) / "unit.py"
                target.write_text(target.read_text() + "# changed target before bind\n")
            return plan
        monkeypatch.setattr(study, "_prepare", prepare_observed)
        begin = runtime.begin_original_ordinary_source_dispatch
        def begin_observed(**kwargs):
            token, reason = begin(**kwargs)
            assert token is not None and reason == ""
            begins.append((token, kwargs["packet"]))
            return token, reason
        monkeypatch.setattr(runtime, "begin_original_ordinary_source_dispatch", begin_observed)
        def wire(http_request):
            body = json.loads(http_request.content)
            assert body.get("stream") in (None, False)
            row, = bundle.client._attempt_reservation_store.pending()
            assert 0 < row["reservation_tokens"] <= 30000
            assert 0 <= row["reservation_usd"] <= .12
            wire_ids.append(row["attempt_id"])
            if mode == "wire-mutation":
                (full / "unit.py").write_text((full / "unit.py").read_text() + "# changed after admission\n")
        bundle.state["handler"] = wire
        def respond(response):
            packet = begins[0][1]
            payload = {"subject_answers": [{"request_id": request.request_id,
                "status": "partial", "explanation": "The supplied class declaration is empty.",
                "reason": "Source context only; no construction or caller proof.",
                "material_ids": [m.material_id for m in packet.materials]}]}
            message = response["choices"][0]["message"]
            if message.get("tool_calls"):
                message["tool_calls"][0]["function"]["arguments"] = json.dumps(payload)
            else:
                message["content"] = json.dumps(payload)
            return response
        bundle.state["transform"] = respond
        result = orchestrator.OrchestratorResult()
        study.study_batch(requests, runtime, config, result, checklist={}, should_stop=lambda: False)
        plan, = plans
        if mode in {"different", "path-foreign"}:
            assert request.request_id not in plan.focus_context
            assert plan.unavailable[request.request_id] == "source_subject_unresolved_in_bounded_scope"
        else:
            assert len(plan.focus_context[request.request_id]) == 2
            contexts = plan.request_context[request.request_id]
            assert {m.source_root for m in contexts} == {"target", "study"}
            assert {plan.expected[m.material_id].sha256 for m in contexts} == {request.origin.source_identity.sha256}
        expected_wires = 1 if mode in {"healthy", "wire-mutation"} else 0
        assert len(wire_ids) == len(begins) == expected_wires
        assert len(bundle.state["requests"]) == 1 + expected_wires
        assert runtime._calls[key] == controller.state.floor(key)["calls"] == 1 + expected_wires
        answers = runtime._source_answers.get(request.request_id, ())
        if mode == "healthy":
            answer, = answers
            assert answer.status == "partial" and answer.producer == "model"
            assert normal.original_answer_dispatch(runtime, answer) is not None
            assert {m.source_root for m in answer.inputs} == {"target", "study"}
            assert bundle.client._attempt_reservation_store.pending() == []
        else:
            assert not any(answer.status in {"answered", "partial"} for answer in answers)
        if mode == "ambiguous":
            assert plan.unavailable[request.request_id] == "ambiguous_identifier_material"


@pytest.mark.fresh_process
@pytest.mark.parametrize("subject", ["c_helper", "caller"], ids=["included-helper", "same-declaration-anchor"])
@pytest.mark.slow
def test_original_c_copy_focus_resolves_real_included_helper(
        sdk_clients, tmp_path, monkeypatch, subject):
    from core.audit.context import assemble_context
    from core.audit.tests.test_original_ordinary_source_producer import make_original_source_review
    from core.audit.refutation_source import capture_source_identity

    monkeypatch.setenv("RAPTOR_STUDY_MAX_OUTPUT_TOKENS", "1024")
    full = tmp_path / "full-c-study"
    full.mkdir()
    for index in range(4001):
        (full / f"a{index:04}.c").write_text("/* bounded unrelated source */\n")
    source = '#include "detail.h"\nint caller(struct foo_t *x) {\n    return c_helper(x);\n}\n'
    header = "struct foo_t { int value; };\nstatic inline int c_helper(struct foo_t *x) { return x->value; }\n"
    factory = normal.initialize_original_normal_runtime
    def initialize(config, **kwargs):
        (Path(config.target_path) / "unit.c").write_text(source)
        (full / "unit.c").write_text(source)
        (full / "detail.h").write_text(header)
        config.study_root = full
        return factory(config, **kwargs)
    monkeypatch.setattr(normal, "initialize_original_normal_runtime", initialize)
    def payload(response, value):
        message = response["choices"][0]["message"]
        if message.get("tool_calls"):
            message["tool_calls"][0]["function"]["arguments"] = json.dumps(value)
        else:
            message["content"] = json.dumps(value)
        return response
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        assembled = assemble_context(target_path=Path(config.target_path), file_path="unit.c",
            function_name="caller", line_start=2, line_end=4, integer_abi="unknown")
        # Retain the original helper's caller-owned context object. No source
        # origin, owner, scope, request, or registry is installed by this test.
        ctx.clear()
        ctx.update(assembled)
        assert ctx["source"] == "\n".join(
            f"{number:4d}  {line}" for number, line in enumerate(source.splitlines()[1:4], start=2))
        review_wires = []
        def first_wire(http_request):
            body = json.loads(http_request.content)
            assert "c_helper(x)" in json.dumps(body)
            row, = bundle.client._attempt_reservation_store.pending()
            assert 0 < row["reservation_tokens"] <= 30000
            review_wires.append(row["attempt_id"])
        bundle.state["handler"] = first_wire
        bundle.state["transform"] = lambda response: payload(response, {
            "status": "clean", "body": "Need actual source context only.",
            "reading_list": [{"subject": subject, "context": "Explain the selected source implementation."}]})
        selected = runtime.wrap_primary_source_review(make_original_source_review(bundle.client))
        outcome = runtime.wrap_unit(lambda gap: selected(ctx, config))(
            {"file": "unit.c", "name": "caller", "line_start": 2})
        assert outcome is not None and len(review_wires) == 1
        request, = (r for r in runtime.requests() if r.kind == "target_study")
        assert request.origin.file == "unit.c" and request.origin.function == "caller"
        assert request.origin.source_identity == capture_source_identity(config.target_path, "unit.c")
        assert request.subject == subject
        focused, packets, study_wires = [], [], []
        resolve = study._safe_resolve
        def observed_resolve(*args, **kwargs):
            paths = kwargs.get("files")
            if paths is not None:
                focused.append(tuple(Path(path).resolve() for path in paths))
            return resolve(*args, **kwargs)
        monkeypatch.setattr(study, "_safe_resolve", observed_resolve)
        begin = runtime.begin_original_ordinary_source_dispatch
        def begin_observed(**kwargs):
            lease, reason = begin(**kwargs)
            assert lease is not None and reason == ""
            packets.append((lease, kwargs["packet"]))
            return lease, reason
        monkeypatch.setattr(runtime, "begin_original_ordinary_source_dispatch", begin_observed)
        def study_wire(http_request):
            row, = bundle.client._attempt_reservation_store.pending()
            assert row["work_id"] == packets[0][0].lease_id
            assert 0 < row["reservation_tokens"] <= 30000
            assert 0 <= row["reservation_usd"] <= .12
            study_wires.append(row["attempt_id"])
        bundle.state["handler"] = study_wire
        def answer(response):
            packet = packets[0][1]
            if subject == "c_helper":
                assert any(m.file == "detail.h" and "return x->value" in m.text for m in packet.materials)
            else:
                copies = [m for m in packet.materials if m.file == "unit.c" and m.source_root == "study"]
                assert len(copies) == 2  # selected declaration plus mandatory original anchor
                assert len({m.material_id for m in copies}) == 2
                assert len({(m.line, m.name, m.text) for m in copies}) == 1
            assert {m.source_root for m in packet.materials if m.file == "unit.c"} == {"target", "study"}
            return payload(response, {"subject_answers": [{"request_id": request.request_id,
                "status": "partial", "explanation": "c_helper returns the supplied struct field.",
                "reason": "Source only; pointer validity and callers are not proved.",
                "material_ids": [m.material_id for m in packet.materials]}]})
        bundle.state["transform"] = answer
        result = orchestrator.OrchestratorResult()
        study.study_batch((request,), runtime, config, result, checklist={}, should_stop=lambda: False)
        assert any((full / "unit.c").resolve() in paths and (full / "detail.h").resolve() in paths
                   for paths in focused)
        assert len(packets) == len(study_wires) == 1
        assert len(bundle.state["requests"]) == 2
        assert study_wires[0] != review_wires[0]
        key = runtime._key(request.origin)
        controller = hooks.original_controller(runtime)
        assert runtime._calls[key] == controller.state.floor(key)["calls"] == 2
        answer, = runtime._source_answers[request.request_id]
        assert answer.status == "partial" and answer.producer == "model"
        assert normal.original_answer_dispatch(runtime, answer) is not None
        assert {m.source_root for m in answer.inputs if m.file == "unit.c"} == {"target", "study"}
        if subject == "c_helper":
            assert any(m.file == "detail.h" for m in answer.inputs)
        assert bundle.client._attempt_reservation_store.pending() == []
        assert len(bundle.client._attempt_reservation_store.reported()) == 2
