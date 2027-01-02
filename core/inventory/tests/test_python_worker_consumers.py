"""Owned resource recovery preserves uncertainty in actual consumers."""
import ast
import json
from core.inventory import python_parse_worker as worker
from core.inventory import _python_parse_child as child
from core.audit import fail_open_lang as lang

SOURCE = "def gate():\n    try:\n        check()\n    except Exception:\n        pass\ndef check():\n    raise ValueError()\n"


def _recovered():
    raw = SOURCE.encode()
    reply = child._analyse_source(raw, "owned-request")
    reply["limits_enforced"] = {"cpu_seconds": child.MAX_CPU_SECONDS, "address_space_bytes": child.MAX_ADDRESS_SPACE_BYTES}
    return worker._validate_reply(json.dumps(reply).encode(), raw, "owned-request")


def test_handlers_recover_positive_observations_without_erasing_resource_loss(monkeypatch):
    result = _recovered()
    assert result.semantic_authority
    monkeypatch.setattr(worker, "parse_captured_python", lambda source: result)
    def exhausted(*args, **kwargs):
        raise RecursionError()
    monkeypatch.setattr(ast, "parse", exhausted)
    losses = []
    handler, = lang.python_handlers(SOURCE, "actual.py", parse_losses=losses)
    assert handler.file == "actual.py" and handler.enclosing_function == "gate"
    assert handler.is_permissive and handler.parser == "owned-worker-ast"
    assert losses == ["parser-resource-limit"]
    assert lang.python_function_raises(SOURCE, "check", parse_losses=[]) == ["ValueError"]


def test_worker_refusal_is_disclosed_and_never_certifies_empty_analysis(monkeypatch):
    monkeypatch.setattr(worker, "parse_captured_python", lambda source: worker.PythonParseResult("", "", losses=("worker-timeout",)))
    def exhausted(*args, **kwargs):
        raise MemoryError()
    monkeypatch.setattr(ast, "parse", exhausted)
    losses = []
    assert lang.python_handlers(SOURCE, "actual.py", parse_losses=losses) == []
    assert losses == ["parser-resource-limit", "worker-timeout"]


def test_worker_capacity_refuses_without_dispatch(monkeypatch):
    monkeypatch.setattr(worker, "_memory_supported", lambda: True)
    import threading
    monkeypatch.setattr(worker, "_WORKER_SLOTS", threading.BoundedSemaphore(0))
    assert worker.parse_captured_python(SOURCE).losses == ("parser-worker-capacity",)


def test_inventory_worker_definitions_cannot_certify_complete_extraction(monkeypatch):
    from core.inventory import extractors
    result = _recovered()
    monkeypatch.setattr(worker, "parse_captured_python", lambda source: result)
    monkeypatch.setattr(extractors, "_TS_AVAILABLE", False)
    def exhausted(*args, **kwargs):
        raise RecursionError()
    monkeypatch.setattr(ast, "parse", exhausted)
    cache = {}
    items = extractors.extract_items("actual.py", "python", SOURCE, _tree_cache=cache)
    assert {item.name for item in items} == {"gate", "check"}
    assert "python-worker-definitions-only" in cache["source_limitations"]
    assert cache["extraction"]["parse_errors"]


def test_alternate_worker_class_keeps_its_physical_item_kind(monkeypatch):
    from core.inventory import extractors
    result = worker.PythonParseResult("", "", backend="tree-sitter-python", definitions=(
        {"name": "Widget", "kind": "class", "line_start": 1, "line_end": 2, "signature": "class Widget:"},
    ), losses=("alternate-semantic-incompleteness",))
    monkeypatch.setattr(worker, "parse_captured_python", lambda source: result)
    monkeypatch.setattr(extractors, "_TS_AVAILABLE", False)
    def exhausted(*args, **kwargs):
        raise RecursionError()
    monkeypatch.setattr(ast, "parse", exhausted)
    item, = extractors.extract_items("actual.py", "python", "class Widget:\n pass\n", _tree_cache={})
    assert item.kind == "class" and item.name == "Widget"
    assert not isinstance(item, extractors.FunctionInfo)
