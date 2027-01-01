"""Pure classifier and transport controls; these do not prove native confinement.

Executable sandbox-denial and teardown controls belong to the separately
admitted wrapper integration lane. No test here runs captured Python code.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

from core.inventory import _python_parse_child as child
from core.inventory import python_parse_worker as worker


SOURCE = b"def work():\n    try:\n        dangerous()\n    except Exception:\n        pass\n    raise ValueError()\n"
REQUEST_ID = "a" * 32


def reply_for(raw=SOURCE, request_id=REQUEST_ID):
    # This explicit wire fixture does not attest resource enforcement or native
    # confinement. It exercises only the parent's result-validation boundary.
    reply = child._analyse_source(raw, request_id)
    reply["limits_enforced"] = {
        "cpu_seconds": child.MAX_CPU_SECONDS,
        "address_space_bytes": child.MAX_ADDRESS_SPACE_BYTES,
    }
    return reply


def _wire_for(reply):
    return json.dumps(reply, ensure_ascii=False).encode("utf-8")


def test_primary_observations_match_existing_owned_classifiers():
    from core.inventory.extractors import PythonExtractor
    from core.audit.fail_open_lang import python_handlers
    text = SOURCE.decode()
    reply = child._analyse_source(SOURCE, REQUEST_ID)
    expected = [item.to_dict() for item in PythonExtractor().extract("<captured>", text)
                if item.kind in ("function", "class")]
    assert reply["definitions"] == expected
    assert [{key: value for key, value in item.items()
             if key not in ("enclosing_function", "try_calls", "try_span")}
            for item in reply["handlers"]] == [item.to_dict() for item in python_handlers(text, "<captured>")]
    assert reply["raises"] == [{"line": 6, "exception": "ValueError", "enclosing_function": "work"}]
    assert reply["syntax_complete"] and reply["semantic_authority"]
    assert reply["limits_enforced"] == {}  # classification alone is not execution evidence


def test_captured_imports_and_raise_are_never_executed():
    raw = b"import parser_worker_target_that_does_not_exist\nraise RuntimeError('not executed')\n"
    reply = child._analyse_source(raw, REQUEST_ID)
    assert reply["syntax_complete"]
    assert "parser_worker_target_that_does_not_exist" not in sys.modules
    assert reply["raises"][0]["exception"] == "RuntimeError"


def test_crlf_transform_is_explicit_and_raw_identity_survives():
    raw = SOURCE.replace(b"\n", b"\r\n")
    result = worker._validate_reply(_wire_for(reply_for(raw)), raw, REQUEST_ID)
    assert result.source_sha256 == hashlib.sha256(raw).hexdigest()
    assert result.parsed_source_sha256 == hashlib.sha256(SOURCE).hexdigest()
    assert result.coordinate_transform == "universal-newlines"
    assert result.syntax_complete and result.definitions


def test_resource_failure_uses_real_alternate_grammar_without_semantic_authority(monkeypatch):
    pytest.importorskip("tree_sitter_python")
    before = sys.getrecursionlimit()

    def exhausted(*args, **kwargs):
        raise RecursionError("owned parser-resource control")

    monkeypatch.setattr(child.ast, "parse", exhausted)
    reply = child._analyse_source(SOURCE, REQUEST_ID)
    assert reply["backend"] == "tree-sitter-python"
    assert reply["definitions"][0]["name"] == "work"
    assert not reply["syntax_complete"] and not reply["semantic_authority"]
    assert reply["handlers"] == [] and reply["raises"] == []
    assert "parser-resource-limit" in reply["losses"]
    assert "alternate-semantic-incompleteness" in reply["losses"]
    assert sys.getrecursionlimit() == before


def test_input_and_node_budgets_are_explicit(monkeypatch):
    assert child._analyse_source(b"x" * (child.MAX_SOURCE_BYTES + 1), REQUEST_ID)["losses"] == ["source-byte-budget"]
    monkeypatch.setattr(child, "MAX_NODES", 2)
    reply = child._analyse_source(SOURCE, REQUEST_ID)
    assert reply["losses"] == ["node-budget"]
    assert not reply["semantic_authority"] and reply["definitions"] == []


def test_reply_accepts_only_matching_source_and_invocation():
    result = worker._validate_reply(_wire_for(reply_for()), SOURCE, REQUEST_ID)
    assert result.backend == "python-ast" and result.semantic_authority
    assert result.definitions[0]["name"] == "work"
    assert worker._validate_reply(_wire_for(reply_for()), SOURCE, "b" * 32).losses == ("worker-reply-identity",)
    assert worker._validate_reply(_wire_for(reply_for()), b"def other(): pass\n", REQUEST_ID).losses == ("worker-reply-identity",)


@pytest.mark.parametrize("field,value,loss", [
    ("version", 2, "worker-reply-identity"),
    ("coordinate_transform", "invented", "worker-reply-transform"),
    ("limits_enforced", {}, "worker-hard-limits-unverified"),
    ("limits_enforced", {"cpu_seconds": 0, "address_space_bytes": 1}, "worker-hard-limits-unverified"),
    ("limits_enforced", {"cpu_seconds": 1, "address_space_bytes": child.MAX_ADDRESS_SPACE_BYTES + 1}, "worker-hard-limits-unverified"),
    ("backend", "tree-sitter-python", "worker-reply-authority"),
    ("losses", ["partial"], "worker-reply-authority"),
])
def test_corrupt_or_overclaiming_reply_refuses(field, value, loss):
    reply = deepcopy(reply_for())
    reply[field] = value
    result = worker._validate_reply(_wire_for(reply), SOURCE, REQUEST_ID)
    assert result.losses == (loss,) and not result.semantic_authority


def test_wrong_coordinates_and_oversized_output_refuse():
    reply = reply_for()
    reply["definitions"][0]["line_start"] = 99999
    assert worker._validate_reply(_wire_for(reply), SOURCE, REQUEST_ID).losses == ("worker-observation-coordinate",)
    assert worker._validate_reply(b"x" * (child.MAX_REPLY_BYTES + 1), SOURCE, REQUEST_ID).losses == ("worker-output-budget",)
    assert worker._validate_reply(b"{broken", SOURCE, REQUEST_ID).losses == ("worker-reply-invalid",)


def test_hard_limit_owner_verifies_actual_resource_readback(monkeypatch):
    if not sys.platform.startswith("linux"):
        pytest.skip("Linux hard address-space owner")
    import resource
    state = {}

    def read(resource_id):
        return state.get(resource_id, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))

    monkeypatch.setattr(resource, "getrlimit", read)
    monkeypatch.setattr(resource, "setrlimit", lambda resource_id, value: state.__setitem__(resource_id, value))
    result = child._enforce_limits(2, 128 * 1024 * 1024)
    assert result == {"cpu_seconds": 2, "address_space_bytes": 128 * 1024 * 1024}
    assert state[resource.RLIMIT_CORE] == (0, 0)


def test_transport_uses_fixed_owned_command_and_strict_private_scope(tmp_path, monkeypatch):
    from core.sandbox import context
    observed = {}

    def dispatch(command, **kwargs):
        observed.update(command=command, kwargs=kwargs)
        request = json.loads(kwargs["input"])
        return subprocess.CompletedProcess(command, 0, _wire_for(reply_for(request["source"].encode(), request["request_id"])), b"")

    monkeypatch.setattr(context, "run_untrusted", dispatch)
    monkeypatch.setattr(worker, "_memory_supported", lambda: True)
    result = worker.parse_captured_python(SOURCE.decode(), scratch_parent=tmp_path)
    assert result.semantic_authority
    command, options = observed["command"], observed["kwargs"]
    assert command[1:3] == ["-I", "-B"]
    assert Path(command[3]) == Path(child.__file__).resolve()
    assert options["profile"] == "strict" and options["restrict_reads"] is True
    assert options["fake_home"] is True and options["text"] is False
    assert options["timeout"] == 6 and options["max_capture_bytes"] == child.MAX_REPLY_BYTES
    assert options["limits"]["memory_mb"] == 512
    assert Path(options["cwd"]).parent == tmp_path
    assert not Path(options["cwd"]).exists()  # adapter owns cleanup
    assert "target" not in options


@pytest.mark.parametrize("failure,loss", [
    ("setup", "parser-sandbox-unavailable"),
    ("timeout", "parser-worker-timeout"),
    ("exit", "parser-worker-failed"),
    ("clipped", "parser-worker-capture-incomplete"),
])
def test_transport_failure_has_no_host_parse_retry(tmp_path, monkeypatch, failure, loss):
    from core.sandbox import context
    from core.sandbox._capture import record_truncation
    from core.sandbox.errors import SandboxSetupError
    calls = []

    def dispatch(command, **kwargs):
        calls.append(command)
        if failure == "setup":
            raise SandboxSetupError("owned refusal control")
        if failure == "timeout":
            raise subprocess.TimeoutExpired(command, 6)
        result = subprocess.CompletedProcess(command, 1 if failure == "exit" else 0, b"{}", b"")
        if failure == "clipped":
            record_truncation(result, stdout=True)
        return result

    monkeypatch.setattr(context, "run_untrusted", dispatch)
    monkeypatch.setattr(worker, "_memory_supported", lambda: True)
    result = worker.parse_captured_python(SOURCE.decode(), scratch_parent=tmp_path)
    assert calls and len(calls) == 1
    assert result.losses == (loss,) and result.definitions == ()
    assert not result.syntax_complete and not result.semantic_authority


def test_cancellation_propagates_through_owned_scratch_cleanup(tmp_path, monkeypatch):
    from core.sandbox import context
    paths = []

    def dispatch(command, **kwargs):
        paths.append(Path(kwargs["cwd"]))
        raise KeyboardInterrupt

    monkeypatch.setattr(context, "run_untrusted", dispatch)
    monkeypatch.setattr(worker, "_memory_supported", lambda: True)
    with pytest.raises(KeyboardInterrupt):
        worker.parse_captured_python(SOURCE.decode(), scratch_parent=tmp_path)
    assert paths and all(not path.exists() for path in paths)


def test_unsupported_hard_memory_platform_never_dispatches(tmp_path, monkeypatch):
    from core.sandbox import context

    def forbidden(*args, **kwargs):
        pytest.fail("unsupported hard-memory platform must not dispatch")

    monkeypatch.setattr(context, "run_untrusted", forbidden)
    monkeypatch.setattr(worker, "_memory_supported", lambda: False)
    scratch = tmp_path / "parser-scratch"
    scratch.mkdir()
    result = worker.parse_captured_python(SOURCE.decode(), scratch_parent=scratch)
    assert result.losses == ("hard-address-space-limit-unavailable",)
    assert list(scratch.iterdir()) == []


def test_duplicate_protocol_keys_and_boolean_version_are_refused():
    reply = _wire_for(reply_for())
    duplicate = b'{"version":1,' + reply[1:]
    assert worker._validate_reply(duplicate, SOURCE, REQUEST_ID).losses == ("worker-reply-invalid",)
    record = reply_for()
    record["version"] = True
    assert worker._validate_reply(_wire_for(record), SOURCE, REQUEST_ID).losses == ("worker-reply-identity",)


def test_primary_classifier_reuses_the_owned_ast_without_extract_dispatch(monkeypatch):
    from core.inventory.extractors import PythonExtractor

    def forbidden(*args, **kwargs):
        pytest.fail("classification must not call resource-fallback dispatch recursively")

    monkeypatch.setattr(PythonExtractor, "extract", forbidden)
    reply = child._analyse_source(SOURCE, REQUEST_ID)
    assert reply["syntax_complete"] and reply["definitions"][0]["name"] == "work"


@pytest.mark.parametrize("patch", [
    {"metadata": {"parameters": [None]}}, {"metadata": {"parameters": 1}},
    {"metadata": {"parameters": [["name"]]}}, {"metadata": {"attributes": [None]}},
    {"definition_id": "forged"}, {"qualified_name": "Forged.work"},
    {"start_byte": 0}, {"checked_by": ["forged-review"]}, {"signature": 1},
])
def test_corrupt_definition_metadata_or_authority_never_reaches_deserialisation(patch):
    reply = reply_for()
    reply["definitions"][0].update(patch)
    result = worker._validate_reply(_wire_for(reply), SOURCE, REQUEST_ID)
    assert result.definitions == () and not result.semantic_authority
    assert result.losses == ("worker-observation-schema",)


def test_alternate_native_parse_budget_refuses_without_partial_authority(tmp_path, monkeypatch):
    pytest.importorskip("tree_sitter_python")
    from core.run import gaps
    import core.sandbox.summary as summary

    # Own the real abandonment trail; no parser or cancellation result is
    # replaced. Enough ordinary syntax forces a native deadline check.
    monkeypatch.setattr(gaps, "_gap_count", 0)
    monkeypatch.setattr(gaps, "_pending", [])
    monkeypatch.setattr(summary, "_active_run_dir", tmp_path)
    monkeypatch.setenv("RAPTOR_TS_PARSE_BUDGET_S", "0.000001")
    raw = b"def work():\n" + b"    value = 1 + 2\n" * 10000
    assert len(raw) < child.MAX_SOURCE_BYTES
    reply = child._alternate(raw, REQUEST_ID, "parser-resource-limit")
    assert reply["backend"] == "none"
    assert reply["definitions"] == reply["handlers"] == reply["raises"] == []
    assert not reply["syntax_complete"] and not reply["semantic_authority"]
    assert reply["source_sha256"] == hashlib.sha256(raw).hexdigest()
    assert reply["losses"] == ["parser-resource-limit", "alternate-parser-budget"]
    records = gaps.load_gaps(tmp_path)
    assert len(records) == 1
    assert records[0]["reason"] == "parser budget exceeded"
    assert records[0]["tool"] == "tree-sitter"


def test_missing_alternate_grammar_retains_unavailable_reply():
    from types import ModuleType
    from core.testing.module_views import scoped_function_imports

    imports = ModuleType("importlib")
    core = ModuleType("tree_sitter")
    calls = []
    def forbidden(*args):
        pytest.fail("missing grammar must refuse before constructing a parser or language")
    core.Parser = core.Language = forbidden
    def unavailable(name):
        calls.append(name)
        raise ModuleNotFoundError("owned optional grammar absence", name=name)
    imports.import_module = unavailable
    with scoped_function_imports(child, ["_alternate"], {
        "importlib": imports, "tree_sitter": core,
    }):
        reply = child._alternate(SOURCE, REQUEST_ID, "source-parse-failed")
    assert calls == ["tree_sitter_python"]
    assert reply["backend"] == "none"
    assert reply["source_sha256"] == hashlib.sha256(SOURCE).hexdigest()
    assert reply["losses"] == ["source-parse-failed", "alternate-parser-unavailable"]
    assert not reply["syntax_complete"] and not reply["semantic_authority"]
    assert reply["definitions"] == reply["handlers"] == reply["raises"] == []


def test_base_profile_without_tree_sitter_core_retains_unavailable_reply():
    from importlib.util import find_spec

    if find_spec("tree_sitter") is not None:
        pytest.skip("actual base-profile core absence requires tree_sitter to be uninstalled")
    reply = child._alternate(SOURCE, REQUEST_ID, "source-parse-failed")
    assert reply["backend"] == "none"
    assert reply["source_sha256"] == hashlib.sha256(SOURCE).hexdigest()
    assert reply["losses"] == ["source-parse-failed", "alternate-parser-unavailable"]
    assert not reply["syntax_complete"] and not reply["semantic_authority"]
    assert reply["definitions"] == reply["handlers"] == reply["raises"] == []


def test_primary_parse_does_not_load_the_optional_grammar():
    from types import ModuleType
    from core.testing.module_views import scoped_function_imports

    imports = ModuleType("importlib")
    def forbidden(*args):
        pytest.fail("primary AST classification must not load the alternate grammar")
    imports.import_module = forbidden
    with scoped_function_imports(child, ["_alternate"], {"importlib": imports}):
        reply = child._analyse_source(SOURCE, REQUEST_ID)
    assert reply["backend"] == "python-ast"
    assert reply["syntax_complete"] and reply["semantic_authority"]
    assert reply["losses"] == []
