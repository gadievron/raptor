"""Scoped Python import facts constrain public call reachability queries."""

from copy import deepcopy

import pytest

from core.analysis.reachability import Verdict, function_called
from core.inventory.call_graph import extract_call_graph_python
from core.testing.reachability_state import isolated_reachability_caches


@pytest.fixture(autouse=True)
def _owned_reachability_state():
    with isolated_reachability_caches():
        yield


def _inv(source):
    graph = extract_call_graph_python(source).to_dict()
    return {"files": [{"path": "src/consumer.py", "language": "python", "call_graph": graph}]}


def _query(payload, target="pkg.alpha.run"):
    original = deepcopy(payload)
    result = function_called(payload, target)
    assert payload == original, "query must not rewrite producer facts"
    return result


def test_formal_shadow_does_not_borrow_flat_module_import():
    payload = _inv("from pkg.alpha import run\ndef caller(run):\n    run()\n")
    graph = payload["files"][0]["call_graph"]
    assert graph["imports"] == {"run": "pkg.alpha.run"}
    assert graph["calls"] == [{"line": 3, "chain": ["run"], "caller": "caller"}]
    assert graph["scoped_import_calls"] == [{
        "call_index": 0, "line": 3, "caller": "caller", "chain": ["run"],
        "import_target": "",
    }]
    assert graph["scoped_import_receipt"] == {"version": 1, "count": 1}
    # The original serializer omits its default False loss flag.
    assert graph.get("scoped_import_loss", False) is False
    result = _query(payload)
    assert result.verdict == Verdict.UNCERTAIN, "formal argument borrowed flat imported identity"
    assert result.evidence == ()
    assert result.uncertain_reasons


@pytest.mark.parametrize("source,line", [
    ("from pkg.alpha import run\ndef caller():\n    run()\n", 3),
    ("import pkg.alpha as local\ndef caller():\n    local.run()\n", 3),
    ("from pkg.alpha import run as invoke\ndef caller():\n    invoke()\n", 3),
])
def test_closed_module_import_positive_retains_exact_evidence(source, line):
    result = _query(_inv(source))
    assert result.verdict == Verdict.CALLED
    assert result.evidence == (("src/consumer.py", line),)


def test_shadowed_and_genuine_sibling_calls_retain_only_genuine_evidence():
    payload = _inv("from pkg.alpha import run\ndef shadow(run):\n    run()\n"
                   "def genuine():\n    run()\n")
    result = _query(payload)
    assert result.verdict == Verdict.CALLED
    assert result.evidence == (("src/consumer.py", 5),)


def test_competing_local_import_cannot_borrow_last_flat_binding():
    payload = _inv("def first():\n    from pkg.alpha import run\n    run()\n"
                   "def second():\n    from pkg.beta import run\n    run()\n")
    graph = payload["files"][0]["call_graph"]
    assert graph["imports"] == {"run": "pkg.beta.run"}
    result = _query(payload, "pkg.beta.run")
    assert result.verdict == Verdict.CALLED
    assert result.evidence == (("src/consumer.py", 6),)


@pytest.mark.parametrize("damage", ["missing-receipt", "loss", "malformed-sites", "call-mismatch"])
def test_explicit_incomplete_scoped_channel_cannot_supply_exact_import_evidence(damage):
    payload = _inv("from pkg.alpha import run\ndef caller():\n    run()\n")
    graph = payload["files"][0]["call_graph"]
    if damage == "missing-receipt":
        graph.pop("scoped_import_receipt", None)
    elif damage == "loss":
        graph["scoped_import_loss"] = True
    elif damage == "malformed-sites":
        graph["scoped_import_calls"] = "not a site table"
    else:
        graph["calls"][0]["line"] += 1
    result = _query(payload)
    assert result.verdict == Verdict.UNCERTAIN
    assert result.evidence == ()


@pytest.mark.parametrize("channel", ["imports", "calls"])
def test_existing_scoped_validation_caps_refuse_exact_import_evidence(channel):
    payload = _inv("from pkg.alpha import run\ndef caller():\n    run()\n")
    graph = payload["files"][0]["call_graph"]
    if channel == "imports":
        graph["imports"].update({"extra_" + str(n): "other.module" for n in range(65536)})
    else:
        graph["calls"] = [dict(graph["calls"][0]) for _ in range(65537)]
    result = _query(payload)
    assert result.verdict == Verdict.UNCERTAIN
    assert result.evidence == ()


def test_absent_channel_retains_explicit_legacy_protocol_behavior():
    payload = _inv("from pkg.alpha import run\ndef caller(run):\n    run()\n")
    graph = payload["files"][0]["call_graph"]
    for key in ("scoped_import_calls", "scoped_import_receipt", "scoped_import_loss"):
        graph.pop(key, None)
    result = _query(payload)
    assert result.verdict == Verdict.CALLED
    assert result.evidence == (("src/consumer.py", 3),)


def test_unrelated_target_and_test_file_roles_remain_unchanged():
    payload = _inv("from pkg.alpha import run\ndef caller():\n    run()\n")
    assert _query(payload, "other.module.work").verdict == Verdict.NOT_CALLED
    payload["files"][0]["path"] = "tests/test_consumer.py"
    assert _query(payload).verdict == Verdict.NOT_CALLED
    result = function_called(payload, "pkg.alpha.run", exclude_test_files=False)
    assert result.verdict == Verdict.CALLED
    assert result.evidence == (("tests/test_consumer.py", 3),)
