"""Conditional charset observations survive normal review without claim authority."""
from copy import deepcopy
from hashlib import sha256
import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from core.audit import check_trace
from core.audit.record import load_verified_audit_log
from core.dataflow import injection_prescreen as ip
from core.smt_solver.path_feasibility import PathSMTResult
from packages.codeql import dataflow_validator as module
from packages.codeql.tests.test_dataflow_validator import _validator, _FULL_RESPONSE
from packages.codeql.tests.test_injection_prescreen_hook import _dataflow
from packages.codeql.tests.test_reachability_prefilter import _analyzer, _finding


MODEL = {
    "path_index": 0, "validator_file": "app.py", "validator_line": 7,
    "kind": "charset", "pattern": "A-Za-z0-9", "sink_classes": ["pathtrav"],
    "reasoning": "owned conditional language exclusion",
    "source_input_sha256": sha256(b"owned model input").hexdigest(),
}


@pytest.fixture
def _owned_charset_observation_metadata(_isolated_cache_mac_key, monkeypatch, tmp_path_factory, request):
    import os
    import sys
    from pathlib import Path

    if sys.platform != "linux":
        yield
        return
    from core.security import mac_key
    mac_key._normal_denial_process()  # Before inherited mutexes/context state.
    owner_identity = mac_key._parent_owner_state()
    from core.security import _journal_child_descriptors as descriptors
    from core.security import _private_key_store as store
    from core.security import _journal_native_route as route
    from core.startup import _journal_initial_origin as origin
    from core.coverage import journal_mac
    from core.llm.budget_errors import LLMBudgetExceededError
    from core.security._retirement_exception import exception_state

    eligible = ('test_signed_charset_observation_roundtrip_preserves_review', 'test_model_observations_keep_their_actual_path_sink', 'test_recorded_request_uses_dispatch_snapshot_not_mutated_caller')
    assert request.node.originalname in eligible
    environment = tuple(os.environ.get(name) for name in ("HOME", "XDG_DATA_HOME", "RAPTOR_CONFIG"))
    data_home = Path(os.environ["XDG_DATA_HOME"])
    assert data_home.parent == tmp_path_factory.getbasetemp() / "isolated-state"
    assert data_home.name.startswith("xdg-data-")
    expected_key_path = data_home / "raptor" / "journal-mac.key"
    assert data_home.is_absolute() and environment[1] == str(data_home)
    assert journal_mac._key_path() == expected_key_path

    def require_clean_phase():
        mac_key._normal_denial_process()
        assert mac_key._parent_owner_identity_matches(owner_identity)
        assert tuple(os.environ.get(name) for name in ("HOME", "XDG_DATA_HOME", "RAPTOR_CONFIG")) == environment
        assert journal_mac._key_path() == expected_key_path
        assert store._STORE is None and store._FAILURE is False
        assert origin._CURRENT.get() is None
        assert route._PREPARATION.get() is None and route._ROUTE.get() is None
        assert mac_key._NORMAL_DENIAL_ACTIVE is None
        assert mac_key._NORMAL_DENIAL_FAILURE is False
        assert mac_key._NORMAL_DENIAL_SEALED is False
        assert mac_key._NORMAL_DENIAL_IMPORT_PENDING is False
        assert mac_key._NORMAL_DENIAL_PREPARING is False
        assert mac_key._NORMAL_DENIAL_CALLBACK is None
        assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
        assert mac_key._NORMAL_PARENT_DATA.get() is None
        assert not mac_key._RETAINED_KEYS
        assert descriptors.active_scope() is None and descriptors._UNCERTAIN is False
        assert journal_mac._JOURNAL_MATERIAL.get() is None
        assert journal_mac._EXISTING_VERIFICATION.get() is None

    mac_key._normal_denial_process()
    assert mac_key._parent_owner_identity_matches(owner_identity)
    with mac_key._NORMAL_DENIAL_LOCK:
        require_clean_phase()
        assert mac_key._NORMAL_METADATA_SCOPE is None
        registry = mac_key._NORMAL_DENIAL_RECORDS
        assert type(registry) is dict and not registry and not descriptors._ACTIVE
    # Allocate no key or metadata eagerly; preserve original producer lock order.
    def retire_owned():
        mac_key._normal_denial_process()
        assert mac_key._parent_owner_identity_matches(owner_identity)
        with mac_key._NORMAL_DENIAL_LOCK:
            require_clean_phase()
            assert mac_key._NORMAL_DENIAL_RECORDS is registry
            scope = mac_key._NORMAL_METADATA_SCOPE
            if scope is None:
                assert not registry and not descriptors._ACTIVE
            else:
                assert type(scope) is descriptors._ProcessMetadataScope
                assert scope.pid == owner_identity[0] and scope.thread == owner_identity[1]
                assert scope.task is owner_identity[2]
                scope.require_cleanup_owner()
                scope.require_active()
                assert descriptors._ACTIVE == {scope}
                owned = tuple(registry.items())
                assert len(owned) <= 1
                if owned:
                    expected = mac_key._retained_fd_identity(
                        os.stat(expected_key_path, follow_symlinks=False))
                    assert owned[0][0] == expected
                tokens = []
                for identity, owner in owned:
                    assert type(owner) is mac_key._NormalKeyDenialRecord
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
                    try:
                        faults.extend(mac_key._retire_key_fd_records(owner.records))
                    except BaseException as error:
                        faults.append(error)
                try:
                    faults.extend(scope.retire())
                except BaseException as error:
                    faults.append(error)
                if faults:
                    selected = next((error for error in faults
                                     if not isinstance(error, Exception)
                                     or isinstance(error, LLMBudgetExceededError)), faults[0])
                    error, trace = exception_state(selected)
                    raise BaseException.with_traceback(error, trace)
                assert scope.closed and scope not in descriptors._ACTIVE
                assert all(token.state == "closed" for token in tokens)
                for identity, owner in owned:
                    assert registry[identity] is owner
                    del registry[identity]
                mac_key._NORMAL_METADATA_SCOPE = None

    primary = cleanup = None
    try:
        yield
    except BaseException as error:
        primary = error
    try:
        retire_owned()
    except BaseException as error:
        cleanup = error
    def protected(error):
        return error is not None and (not isinstance(error, Exception)
                                     or isinstance(error, LLMBudgetExceededError))
    selected = (primary if protected(primary) else cleanup if protected(cleanup)
                else primary if primary is not None else cleanup)
    if selected is not None:
        error, trace = exception_state(selected)
        raise BaseException.with_traceback(error, trace)

@pytest.fixture
def validator(monkeypatch):
    instance = _validator()
    monkeypatch.setattr(ip, "prescreen_finding", lambda **kw: ip.PrescreenVerdict(
        refuted=False, paths_checked=1, evidence=[deepcopy(MODEL)], reason="model only",
    ))
    monkeypatch.setattr(module, "check_path_feasibility_dual", lambda *a, **k: PathSMTResult(
        feasible=None, reasoning="owned diagnostic", satisfied=[], unknown=[],
        unsatisfied=[], smt_available=False, model={},
    ))
    monkeypatch.setattr("core.llm.scorecard.prefilter_decision",
                        lambda *a, **k: SimpleNamespace(short_circuit=False))
    monkeypatch.setattr("core.llm.scorecard.record_prefilter_outcome", lambda *a, **k: None)
    monkeypatch.setattr(module, "load_methodology", lambda *a, **k: "")
    return instance


@pytest.mark.usefixtures("_owned_charset_observation_metadata")
def test_signed_charset_observation_roundtrip_preserves_review(validator, tmp_path):
    result = validator.validate_dataflow_path(_dataflow(), tmp_path, observation_out_dir=tmp_path)
    assert result.error is None
    assert result.is_exploitable is _FULL_RESPONSE["is_exploitable"]
    assert result.reasoning == _FULL_RESPONSE["reasoning"]
    validator.llm.generate_structured.assert_called_once()
    event, = [row for row in load_verified_audit_log(tmp_path)
              if row.get("rule_id") == "smt:conditional-charset-model"]
    assert event["outcome"] == "inconclusive"
    assert event["scope"] == {"file": "app.py", "function": "", "line_start": 7,
                              "hypothesis": "", "source_identity": None}
    assert "claim_reference" not in event
    snapshot = event["result"]
    assert snapshot["complete"] is True  # Serialization only.
    assert snapshot["data"]["raw_output"] == MODEL
    assert snapshot["data"]["request"]["source_input_sha256"] == MODEL["source_input_sha256"]
    details = snapshot["data"]["details"]
    assert details["source_bound"] is False
    assert "sink_interpretation" in details["unverified_source_premises"]
    assert details["assumptions"]["accepted_charset_model"]["pattern"] == MODEL["pattern"]
    export = {"findings": [], "clean_reviews": []}
    check_trace.write_check_results(export, tmp_path)
    sidecar = json.loads((tmp_path / "verification-checks.json").read_text())
    assert sidecar["checks"][0]["result"]["data"]["raw_output"] == MODEL
    assert sidecar["checks"][0]["outcome"] == "inconclusive"


@pytest.mark.parametrize("failure_seam", ["record_check_observation", "append_audit_log"])
def test_optional_recording_failure_preserves_review(validator, tmp_path, monkeypatch, failure_seam):
    def unavailable(*a, **kw):
        raise OSError("owned observation failure")
    monkeypatch.setattr(check_trace, failure_seam, unavailable)
    result = validator.validate_dataflow_path(_dataflow(), tmp_path, observation_out_dir=tmp_path)
    assert result.error is None
    assert result.reasoning == _FULL_RESPONSE["reasoning"]
    assert result.is_exploitable is _FULL_RESPONSE["is_exploitable"]
    validator.llm.generate_structured.assert_called_once()


def test_missing_output_directory_skips_optional_recording(validator, tmp_path, monkeypatch):
    observer = MagicMock(side_effect=AssertionError("no output owner"))
    monkeypatch.setattr(check_trace, "record_check_observation", observer)
    result = validator.validate_dataflow_path(_dataflow(), tmp_path)
    assert result.error is None
    observer.assert_not_called()
    validator.llm.generate_structured.assert_called_once()


@pytest.mark.usefixtures("_owned_charset_observation_metadata")
def test_model_observations_keep_their_actual_path_sink(validator, tmp_path, monkeypatch):
    primary = _dataflow()
    alternative = _dataflow()
    alternative.sink.file_path = "other.py"
    alternative.sink.line = 42
    primary.alternatives = [alternative]
    other_model = {**MODEL, "path_index": 1, "validator_file": "other.py", "validator_line": 8}
    monkeypatch.setattr(ip, "prescreen_finding", lambda **kw: ip.PrescreenVerdict(
        refuted=False, paths_checked=2, evidence=[deepcopy(MODEL), other_model],
    ))
    assert validator._injection_prescreen(primary, tmp_path, observation_out_dir=tmp_path) is None
    events = [row for row in load_verified_audit_log(tmp_path)
              if row.get("rule_id") == "smt:conditional-charset-model"]
    requests = {row["result"]["data"]["request"]["path_index"]:
                row["result"]["data"]["request"] for row in events}
    assert requests[0]["sink"] == {"file": "app.py", "line": 10}
    assert requests[1]["sink"] == {"file": "other.py", "line": 42}


@pytest.mark.usefixtures("_owned_charset_observation_metadata")
def test_recorded_request_uses_dispatch_snapshot_not_mutated_caller(validator, tmp_path, monkeypatch):
    path = _dataflow()

    def model_then_caller_changes(**kwargs):
        assert kwargs["rule_id"] == "py/path-injection"
        assert kwargs["paths"][0].sink.file_path == "app.py"
        path.rule_id = "changed-after-dispatch"
        path.sink.file_path = "after.py"
        path.sink.line = 999
        path.intermediate_steps[0].line = 888
        assert kwargs["paths"][0].sink.file_path == "app.py"
        assert kwargs["paths"][0].sink.line == 10
        assert kwargs["paths"][0].intermediate_steps[0].line == 7
        return ip.PrescreenVerdict(refuted=False, paths_checked=1, evidence=[deepcopy(MODEL)])

    monkeypatch.setattr(ip, "prescreen_finding", model_then_caller_changes)
    assert validator._injection_prescreen(path, tmp_path, observation_out_dir=tmp_path) is None
    event, = [row for row in load_verified_audit_log(tmp_path)
              if row.get("rule_id") == "smt:conditional-charset-model"]
    request = event["result"]["data"]["request"]
    assert request["rule_id"] == "py/path-injection"
    assert request["sink"] == {"file": "app.py", "line": 10}


@pytest.mark.parametrize("overflow", ["paths", "steps"])
def test_observation_snapshot_declines_oversized_inputs_before_dispatch(
    validator, tmp_path, monkeypatch, overflow,
):
    path = _dataflow()
    if overflow == "paths":
        path.alternatives = [_dataflow() for _ in range(ip.MAX_PRESCREEN_PATHS)]
    else:
        path.intermediate_steps = [path.intermediate_steps[0]] * (ip.MAX_PRESCREEN_STEPS + 1)
    producer = MagicMock(side_effect=AssertionError("oversized snapshot must not dispatch"))
    monkeypatch.setattr(ip, "prescreen_finding", producer)
    assert validator._injection_prescreen(path, tmp_path, observation_out_dir=tmp_path) is None
    producer.assert_not_called()


@pytest.mark.parametrize("with_output", [False, True])
def test_validate_finding_forwards_owned_directory_only_when_present(validator, tmp_path, with_output):
    path = _dataflow()
    validator.extract_dataflow_from_sarif = MagicMock(return_value=path)
    expected = module.DataflowValidation(**_FULL_RESPONSE)
    validator.validate_dataflow_path = MagicMock(return_value=expected)
    if with_output:
        result = validator.validate_finding({}, tmp_path, observation_out_dir=tmp_path)
        validator.validate_dataflow_path.assert_called_once_with(path, tmp_path, observation_out_dir=tmp_path)
    else:
        result = validator.validate_finding({}, tmp_path)
        validator.validate_dataflow_path.assert_called_once_with(path, tmp_path)
    assert result is expected


def test_autonomous_caller_routes_run_directory_before_later_stages(tmp_path, monkeypatch):
    analyzer = _analyzer()
    finding = _finding("app.py")
    finding.has_dataflow = True
    monkeypatch.setattr(analyzer, "parse_sarif_finding", lambda *a: finding)
    monkeypatch.setattr(analyzer, "_check_reachability", lambda *a: None)
    monkeypatch.setattr(analyzer, "read_vulnerable_code", lambda *a: "")

    class ReachedValidation(Exception):
        pass

    # Stop at the actual dispatch, before any later review/generation stage.
    analyzer.dataflow_validator = MagicMock()
    analyzer.dataflow_validator.validate_finding.side_effect = ReachedValidation
    repo = tmp_path / "repo"
    output = tmp_path / "run"
    sarif = {"ruleId": "py/path-injection"}
    with pytest.raises(ReachedValidation):
        analyzer.analyze_finding_autonomous(sarif, {}, repo, output)
    analyzer.dataflow_validator.validate_finding.assert_called_once_with(
        sarif, repo, observation_out_dir=output,
    )
