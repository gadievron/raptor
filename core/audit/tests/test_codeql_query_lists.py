"""A CWE may name several CodeQL queries; each becomes a step of its own."""

import pytest

from core.audit import cwe_dispatch, orchestrator
from core.audit.tests.codeql_catalogue import owned_codeql_catalogue

_CWE = "CWE-190"
_FIRST = "cpp/integer-overflow-tainted"
_SECOND = "cpp/second-overflow-query"


@pytest.fixture
def name_queries(monkeypatch):
    def name(value):
        entry = {**cwe_dispatch.CWE_TO_TOOL_DISPATCH[_CWE], "codeql": value}
        monkeypatch.setitem(cwe_dispatch.CWE_TO_TOOL_DISPATCH, _CWE, entry)
    return name


def _steps(chain):
    return [step["config"]["query"] for step in chain if step["type"] == "codeql"]


@pytest.mark.parametrize(("value", "expected"), [
    (None, []), ("", []), ([], []), (_FIRST, [_FIRST]), ([_FIRST], [_FIRST]), ((_SECOND, _FIRST), [_SECOND, _FIRST]),
    ([_FIRST, None, _SECOND, _FIRST], [_FIRST, _SECOND]),
])
def test_the_field_takes_none_one_or_several(name_queries, value, expected):
    name_queries(value)
    assert cwe_dispatch.codeql_queries_for_cwe(_CWE) == expected
    assert cwe_dispatch.codeql_query_for_cwe(_CWE) == (expected[0] if expected else None)


def test_an_unknown_cwe_has_no_queries():
    assert cwe_dispatch.codeql_queries_for_cwe("CWE-99999") == []


def test_the_warm_up_covers_every_query_of_a_list(name_queries):
    name_queries([_FIRST, _SECOND])
    assert {_FIRST, _SECOND} <= set(cwe_dispatch.codeql_query_ids_by_pack()["cpp"])


@pytest.mark.parametrize("build", [
    lambda: orchestrator._cwe_fallback_chain(_CWE, "the size overflows", "a.c", "c"),
    lambda: orchestrator._hypothesis_to_tool_chain("the size overflows", "a.c", cwe=_CWE),
], ids=["fallback", "whole"])
def test_each_query_is_a_step_in_the_order_of_the_table(tmp_path, name_queries, build):
    name_queries([_SECOND, _FIRST])
    with owned_codeql_catalogue(tmp_path) as files:
        assert _steps(build()) == [str(files[_SECOND]), str(files[_FIRST])]


def test_a_query_that_is_not_installed_leaves_the_others(tmp_path, name_queries):
    name_queries(_FIRST)
    with owned_codeql_catalogue(tmp_path) as files:
        name_queries(["cpp/not-installed", _FIRST, "py/sql-injection"])
        assert _steps(orchestrator._cwe_fallback_chain(_CWE, "the size overflows", "a.c", "c")) == [str(files[_FIRST])]


def test_the_second_builder_adds_every_query(tmp_path, monkeypatch, name_queries):
    name_queries([_FIRST, _SECOND])
    monkeypatch.setattr(orchestrator, "_cwe_fallback_chain", lambda *_args, **_options: [])
    with owned_codeql_catalogue(tmp_path) as files:
        assert _steps(orchestrator._hypothesis_to_tool_chain("the size overflows", "a.c", cwe=_CWE)) == [
            str(files[_FIRST]), str(files[_SECOND])]
