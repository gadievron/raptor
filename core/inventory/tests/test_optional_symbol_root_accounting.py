"""Optional retained symbol roots keep complete byte accounting."""
from dataclasses import replace
import sys

import pytest
from core.inventory.call_graph import CallSite, FileCallGraph, _estimate_call_graph_bytes


def _estimate(calls):
    return _estimate_call_graph_bytes(FileCallGraph(calls=calls))


def _fact():
    return {
        "schema": 1,
        "source_sha256": "a" * 64,
        "source_bytes": 256,
        "caller_id": "b" * 64,
        "target_id": "c" * 64,
        "target_name": "worker",
        "alias": "local_worker",
        "alias_start": 8,
        "alias_end": 20,
        "call_start": 32,
        "call_end": 44,
    }


def test_ordinary_call_with_no_optional_target_is_still_budgeted():
    call = CallSite(line=1, chain=["run"])
    assert call.go_local_function_target is None
    assert _estimate([call]) > 0


def test_present_target_charges_its_dictionary_and_value_bytes():
    fact = _fact()
    plain = CallSite(line=1, chain=["run"])
    retained = replace(plain, go_local_function_target=fact)
    lower_bound = sys.getsizeof(fact) + sum(
        sys.getsizeof(fact[key])
        for key in ("source_sha256", "caller_id", "target_id")
    )
    assert _estimate([retained]) - _estimate([plain]) >= lower_bound


def test_shared_target_is_deduplicated_but_distinct_dictionary_is_charged():
    fact = _fact()
    first = CallSite(line=1, chain=["run"], go_local_function_target=fact)
    second = CallSite(line=2, chain=["run"], go_local_function_target=fact)
    distinct = dict(fact)
    copied = replace(second, go_local_function_target=distinct)
    assert _estimate([first, copied]) - _estimate([first, second]) == sys.getsizeof(distinct)


def test_unknown_retained_value_is_refused_without_running_object_hooks():
    observed = []

    class Unknown:
        def __iter__(self):
            observed.append("iter")
            raise AssertionError("unknown metadata must not be iterated")

        def __sizeof__(self):
            observed.append("sizeof")
            raise AssertionError("unknown metadata must not supply a byte charge")

    fact = _fact()
    fact["unknown"] = Unknown()
    call = CallSite(line=1, chain=["run"], go_local_function_target=fact)
    with pytest.raises(TypeError, match="Unsupported nonliteral symbol metadata"):
        _estimate([call])
    assert observed == []
