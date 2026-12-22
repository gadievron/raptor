"""Physical caller identity from original source spans and scoped body facts."""
import pytest
from core.inventory.call_graph import extract_call_graph_python
from core.inventory.extractors import PythonExtractor
from core.analysis import reachability as reach
from core.testing.reachability_state import isolated_reachability_caches

PATH = "sample.py"
TARGET = reach.ExternalFunction("dep.run")


@pytest.fixture(autouse=True)
def _owned_indexes():
    with isolated_reachability_caches():
        yield


def _inventory(source):
    graph = extract_call_graph_python(source).to_dict()
    items = [item.to_dict() for item in PythonExtractor().extract(PATH, source)]
    return {"files": [{"path": PATH, "language": "python", "items": items, "call_graph": graph}]}


def _assert_owners(inventory, expected, *, unresolved=False):
    expected_callers = tuple(reach.InternalFunction(PATH, "helper", line) for line in sorted(expected))
    result = reach.callers_of(inventory, TARGET)
    assert result.definitive == expected_callers
    if unresolved:
        assert result.uncertain, "unproved caller ownership must remain uncertain"
        assert reach.function_called(inventory, "dep.run").verdict is reach.Verdict.CALLED
    for item in inventory["files"][0]["items"]:
        if item.get("kind") != "function" or item["name"] != "helper":
            continue
        caller = reach.InternalFunction(PATH, "helper", item["line_start"])
        sites = expected.get(caller.line, ())
        assert reach.call_lines_of(inventory, caller, TARGET) == sites
        callees = reach.callees_of(inventory, caller)
        assert (TARGET in callees.definitive) is bool(sites)
        if unresolved:
            assert "dep.run" in callees.uncertain
            assert callees.has_method_dispatch is False


@pytest.mark.parametrize("outer_async", [False, True])
@pytest.mark.parametrize("inner_async", [False, True])
def test_outer_continuation_does_not_belong_to_finished_homonymous_child(outer_async, inner_async):
    source = ("import dep\n" + ("async " if outer_async else "") + "def helper():\n"
              + "    " + ("async " if inner_async else "") + "def helper():\n"
              + "        pass\n    dep.run()\n")
    inv = _inventory(source)
    record = inv["files"][0]
    assert [(it["line_start"], it["line_end"]) for it in record["items"] if it["name"] == "helper"] == [(2, 5), (3, 4)]
    call = next(call for call in record["call_graph"]["calls"] if call["chain"] == ["dep", "run"])
    assert call["caller"] == "helper" and call["line"] == 5
    assert reach.function_called(inv, "dep.run").verdict is reach.Verdict.CALLED
    _assert_owners(inv, {2: (5,)})


def test_actual_inner_body_retains_true_inner_source_owner():
    inv = _inventory("import dep\ndef helper():\n    def helper():\n        dep.run()\n    return helper\n")
    _assert_owners(inv, {3: (4,)})


def test_multilevel_homonyms_restore_each_enclosing_continuation():
    inv = _inventory("import dep\ndef helper():\n    def helper():\n        def helper():\n            pass\n        dep.run()\n    dep.run()\n")
    _assert_owners(inv, {2: (7,), 3: (6,)})


def test_sibling_homonyms_keep_distinct_body_source_lines():
    inv = _inventory("import dep\ndef helper():\n    dep.run()\ndef helper():\n    dep.run()\n")
    _assert_owners(inv, {2: (3,), 4: (5,)})


def test_same_bare_methods_use_each_class_body_span():
    inv = _inventory("import dep\nclass A:\n    def helper(self):\n        dep.run()\nclass B:\n    def helper(self):\n        dep.run()\n")
    methods = [it for it in inv["files"][0]["items"] if it["name"] == "helper"]
    assert [it["metadata"]["class_name"] for it in methods] == ["A", "B"]
    _assert_owners(inv, {3: (4,), 6: (7,)})


def test_same_line_real_inner_body_has_positive_body_receipt():
    inv = _inventory("import dep\ndef helper():\n    def helper(): dep.run()\n    return helper\n")
    _assert_owners(inv, {3: (3,)})


def test_eager_decorator_expression_keeps_enclosing_owner():
    inv = _inventory("import dep\ndef helper():\n    @dep.decorate(dep.run())\n    def helper():\n        pass\n")
    _assert_owners(inv, {2: (3,)})


@pytest.mark.parametrize("inner_async", [False, True])
@pytest.mark.parametrize("header", ["value=dep.run()", "value: dep.run()"])
def test_header_observation_does_not_gain_body_caller_from_containing_span(inner_async, header):
    from core.inventory.call_graph import (
        _normalise_scoped_import_channel, _scoped_import_rows_match,
    )

    # The qualified module-function default observation stays a positive
    # project-level fact without becoming that function's named-body edge.
    module_default = _inventory("import dep\ndef entry(value=dep.run()):\n    pass\n")
    positive = module_default["files"][0]["call_graph"]
    positive_calls = [(index, call) for index, call in enumerate(positive["calls"])
                      if call["line"] == 2 and call["chain"] == ["dep", "run"]]
    assert len(positive_calls) == 1
    assert positive_calls[0][1].get("python_eager_default_import") == "dep.run"
    positive_sites, positive_receipt, positive_loss = _normalise_scoped_import_channel(positive)
    assert positive_receipt is not None and positive_loss is False
    assert _scoped_import_rows_match(positive_sites, positive["calls"])
    positive_rows = [site for site in positive_sites
                     if site["call_index"] == positive_calls[0][0]]
    assert len(positive_rows) == 1 and positive_rows[0]["import_target"] == ""
    assert reach.function_called(module_default, "dep.run").verdict is reach.Verdict.CALLED
    assert reach.callers_of(module_default, TARGET).definitive == ()
    entry = reach.InternalFunction(PATH, "entry", 2)
    assert reach.call_lines_of(module_default, entry, TARGET) == ()
    assert TARGET not in reach.callees_of(module_default, entry).definitive

    inv = _inventory("import dep\ndef helper():\n    " + ("async " if inner_async else "") + "def helper(" + header + "):\n        pass\n    return helper\n")
    raw = inv["files"][0]["call_graph"]
    calls = [(index, call) for index, call in enumerate(raw["calls"])
             if call["line"] == 3 and call["chain"] == ["dep", "run"]]
    assert len(calls) == 1, "nested header raw call was lost"
    assert calls[0][1]["caller"] == "helper"
    assert "python_eager_default_import" not in calls[0][1]
    sites, receipt, loss = _normalise_scoped_import_channel(raw)
    assert receipt is not None and loss is False
    assert _scoped_import_rows_match(sites, raw["calls"])
    rows = [site for site in sites if site["call_index"] == calls[0][0]]
    assert len(rows) == 1 and rows[0]["import_target"] == ""
    result = reach.function_called(inv, "dep.run")
    assert result.verdict is reach.Verdict.UNCERTAIN
    assert result.evidence == ()
    assert result.uncertain_reasons == ((PATH, "receiver_unbound"),)
    _assert_owners(inv, {})
    assert reach.callers_of(inv, TARGET).uncertain
    for line in (2, 3):
        caller = reach.InternalFunction(PATH, "helper", line)
        callees = reach.callees_of(inv, caller)
        assert "dep.run" in callees.uncertain
        assert callees.has_method_dispatch is False
    # Uncertainty retains the raw source observation. It is not a claim that
    # the eager nested default cannot run or that the annotation is absent.


@pytest.mark.parametrize("expression", ["lambda: dep.run()", "(dep.run() for value in (1,))"])
def test_deferred_anonymous_body_does_not_gain_ordinary_named_owner(expression):
    from core.inventory.call_graph import (
        _normalise_scoped_import_channel, _scoped_import_rows_match,
    )

    inv = _inventory("import dep\ndef helper():\n    def helper():\n        pass\n    lazy = " + expression + "\n")
    raw = inv["files"][0]["call_graph"]
    calls = [(index, call) for index, call in enumerate(raw["calls"])
             if call["line"] == 5 and call["chain"] == ["dep", "run"]]
    assert len(calls) == 1, "deferred anonymous raw call was lost"
    index, call = calls[0]
    assert call["caller"] == "helper"
    assert "python_eager_default_import" not in call
    sites, receipt, loss = _normalise_scoped_import_channel(raw)
    assert receipt is not None and loss is False
    assert _scoped_import_rows_match(sites, raw["calls"])
    rows = [site for site in sites if site["call_index"] == index]
    assert len(rows) == 1 and rows[0]["import_target"] == ""

    result = reach.function_called(inv, "dep.run")
    assert result.verdict is reach.Verdict.UNCERTAIN
    assert result.evidence == ()
    assert result.uncertain_reasons == ((PATH, "receiver_unbound"),)
    _assert_owners(inv, {})
    assert reach.callers_of(inv, TARGET).uncertain
    for line in (2, 3):
        caller = reach.InternalFunction(PATH, "helper", line)
        callees = reach.callees_of(inv, caller)
        assert "dep.run" in callees.uncertain
        assert callees.has_method_dispatch is False


@pytest.mark.parametrize("expression", ["lambda value=dep.run(): value", "(value for value in dep.run())"])
def test_eager_anonymous_header_expression_retains_real_outer_owner(expression):
    inv = _inventory("import dep\ndef helper():\n    def helper():\n        pass\n    lazy = " + expression + "\n")
    _assert_owners(inv, {2: (5,)})


@pytest.mark.parametrize("damage", ["missing", "bool", "crossing", "outside", "cap"])
def test_incomplete_or_inconsistent_spans_do_not_reuse_greatest_start(damage):
    inv = _inventory("import dep\ndef helper():\n    def helper():\n        pass\n    dep.run()\n")
    record = inv["files"][0]
    if damage == "missing":
        record["items"][1].pop("line_end")
    elif damage == "bool":
        record["items"][1]["line_end"] = True
    elif damage == "crossing":
        record["items"][1]["line_end"] = 6
    elif damage == "outside":
        record["items"][0]["line_end"] = 4
    else:
        record["items"] *= 2050
    _assert_owners(inv, {}, unresolved=True)


@pytest.mark.parametrize("damage", ["receipt", "count", "loss", "row", "negative"])
def test_missing_or_unmatched_scoped_observation_cannot_upgrade_outer_owner(damage):
    import copy
    from core.inventory.call_graph import (
        _normalise_scoped_import_channel, _scoped_import_rows_match,
    )

    source = "import dep\ndef helper():\n    def helper():\n        pass\n    dep.run()\n"
    pristine = _inventory(source)
    assert reach.function_called(pristine, "dep.run").verdict is reach.Verdict.CALLED
    _assert_owners(pristine, {2: (5,)})

    inv = _inventory(source)
    graph = inv["files"][0]["call_graph"]
    raw_calls = copy.deepcopy(graph["calls"])
    if damage == "receipt":
        graph.pop("scoped_import_receipt")
    elif damage == "count":
        graph["scoped_import_receipt"]["count"] += 1
    elif damage == "loss":
        graph["scoped_import_loss"] = True
    elif damage == "row":
        graph["scoped_import_calls"][0]["caller"] = "different"
    else:
        graph["scoped_import_calls"][0]["import_target"] = ""
    assert graph["calls"] == raw_calls
    calls = [(index, call) for index, call in enumerate(graph["calls"])
             if call["line"] == 5 and call["chain"] == ["dep", "run"]]
    assert len(calls) == 1, "unproved binding erased its raw call observation"
    sites, receipt, loss = _normalise_scoped_import_channel(graph)
    if damage == "negative":
        assert receipt is not None and loss is False
        assert _scoped_import_rows_match(sites, graph["calls"])
        rows = [site for site in sites if site["call_index"] == calls[0][0]]
        assert len(rows) == 1 and rows[0]["import_target"] == ""
    else:
        assert receipt is None or loss or not _scoped_import_rows_match(sites, graph["calls"])

    result = reach.function_called(inv, "dep.run")
    assert result.verdict is reach.Verdict.UNCERTAIN
    assert result.evidence == ()
    assert result.uncertain_reasons == ((PATH, "receiver_unbound"),)
    _assert_owners(inv, {})
    assert reach.callers_of(inv, TARGET).uncertain
    for line in (2, 3):
        caller = reach.InternalFunction(PATH, "helper", line)
        callees = reach.callees_of(inv, caller)
        assert "dep.run" in callees.uncertain
        assert callees.has_method_dispatch is False
    assert graph["calls"] == raw_calls


def test_legacy_missing_end_spans_are_not_new_caller_proof():
    inv = _inventory("import dep\ndef helper():\n    def helper():\n        dep.run()\n    return helper\n")
    for item in inv["files"][0]["items"]:
        item.pop("line_end", None)
    _assert_owners(inv, {}, unresolved=True)


def test_homonymous_nonimport_call_without_body_channel_remains_unqualified():
    inv = _inventory("def target():\n    pass\ndef helper():\n    def helper():\n        pass\n    target()\n")
    result = reach.callers_of(inv, reach.InternalFunction(PATH, "target", 1))
    assert result.definitive == ()
    assert {caller.line for caller in result.uncertain} >= {3, 4}
    for line in (3, 4):
        caller = reach.InternalFunction(PATH, "helper", line)
        assert "target" in reach.callees_of(inv, caller).uncertain


def test_old_persisted_greatest_start_index_cannot_supply_new_caller_proof(monkeypatch):
    inv = _inventory("import dep\ndef helper():\n    def helper():\n        pass\n    dep.run()\n")
    loaded = []
    def forbidden(_inventory):
        raise AssertionError("old source-only fingerprint cannot prove new caller spans")
    def disabled_only(fingerprint):
        loaded.append(fingerprint)
        assert fingerprint is None
        return None
    monkeypatch.setattr(reach._reach_cache, "compute_fingerprint", forbidden)
    monkeypatch.setattr(reach._reach_cache, "load_index", disabled_only)
    _assert_owners(inv, {2: (5,)})
    assert loaded == [None]



def test_duplicate_raw_span_rows_do_not_gain_uniqueness_after_key_collapse():
    inv = _inventory("import dep\ndef helper():\n    def helper():\n        pass\n    dep.run()\n")
    items = inv["files"][0]["items"]
    items[0]["line_start"] = items[1]["line_start"]
    _assert_owners(inv, {}, unresolved=True)



def test_legacy_null_function_kind_has_same_span_and_cache_guard_contract(monkeypatch):
    inv = _inventory("import dep\ndef helper():\n    def helper():\n        pass\n    dep.run()\n")
    for item in inv["files"][0]["items"]:
        item["kind"] = None  # Explicitly accepted by original pass1.
    loaded = []
    def forbidden(_inventory):
        raise AssertionError("accepted null-kind homonyms still require caller-span cache bypass")
    def disabled_only(fingerprint):
        loaded.append(fingerprint)
        assert fingerprint is None
        return None
    monkeypatch.setattr(reach._reach_cache, "compute_fingerprint", forbidden)
    monkeypatch.setattr(reach._reach_cache, "load_index", disabled_only)
    caller = reach.InternalFunction(PATH, "helper", 2)
    assert reach.callers_of(inv, TARGET).definitive == (caller,)
    assert reach.call_lines_of(inv, caller, TARGET) == (5,)
    assert TARGET in reach.callees_of(inv, caller).definitive
    assert loaded == [None]


def test_null_kind_duplicate_row_cannot_bypass_physical_key_collision_refusal():
    inv = _inventory("import dep\ndef helper():\n    def helper():\n        pass\n    dep.run()\n")
    items = inv["files"][0]["items"]
    items[0]["kind"] = None
    items[0]["line_start"] = items[1]["line_start"]
    result = reach.callers_of(inv, TARGET)
    assert result.definitive == ()
    assert result.uncertain
    collapsed = reach.InternalFunction(PATH, "helper", 3)
    assert reach.call_lines_of(inv, collapsed, TARGET) == ()
    assert "dep.run" in reach.callees_of(inv, collapsed).uncertain
    assert reach.callees_of(inv, collapsed).has_method_dispatch is False
