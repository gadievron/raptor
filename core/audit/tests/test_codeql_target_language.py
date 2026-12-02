"""Foreign pack IDs must be rejected before query resolution."""
import pytest
from core.audit import orchestrator as orch


@pytest.mark.parametrize("query,target,hint", [
    ("cpp/command-line-injection", "target.py", None),
    ("cpp/integer-overflow-tainted", "target.go", None),
    ("cpp/invalid-pointer-deref", "target.tsx", None),
    ("py/sql-injection", "target.c", None),
    ("js/sql-injection", "target.java", None),
    ("cpp/command-line-injection", "target.py", "c"),
    ("cpp/command-line-injection", "target.unknown", None),
])
def test_foreign_or_unknown_target_never_resolves(monkeypatch, query, target, hint):
    def unexpected(query):
        pytest.fail("foreign pack reached query resolution")
    monkeypatch.setattr(orch, "_codeql_query_file", unexpected)
    assert orch._resolved_codeql_query(query, file_path=target, language=hint) is None


@pytest.mark.parametrize("query,target,hint", [
    ("cpp/owned", "target.c", None),
    ("c/owned", "target.cpp", None),
    ("py/owned", "target.py", None),
    ("js/owned", "target.tsx", None),
    ("java/owned", "target.kt", None),
    ("go/owned", "target.go", None),
    ("rb/owned", "target.rb", None),
    ("cs/owned", "target.cs", None),
    ("swift/owned", "target.swift", None),
    ("cpp/owned", "target.inc", "c"),
])
def test_matching_pack_uses_existing_resolver(monkeypatch, query, target, hint):
    calls = []
    def resolve(value):
        calls.append(value)
        return "/reviewed/owned.ql"
    monkeypatch.setattr(orch, "_codeql_query_file", resolve)
    assert orch._resolved_codeql_query(query, file_path=target, language=hint) == "/reviewed/owned.ql"
    assert calls == [query]


def test_explicit_query_file_retains_existing_admission(monkeypatch):
    monkeypatch.setattr(orch, "_codeql_query_file", lambda value: value)
    assert orch._resolved_codeql_query("/reviewed/owned.ql", file_path="target.go") == "/reviewed/owned.ql"


@pytest.mark.parametrize("builder", ["fallback", "hypothesis"])
@pytest.mark.parametrize("target", ["target.py", "target.go"])
def test_both_cwe_producers_omit_cpp_before_resolution(monkeypatch, builder, target):
    calls = []
    def resolve(value):
        calls.append(value)
        return "/reviewed/owned.ql"
    monkeypatch.setattr(orch, "_codeql_query_file", resolve)
    if builder == "fallback":
        chain = orch._cwe_fallback_chain("CWE-78", file_path=target)
    else:
        chain = orch._hypothesis_to_tool_chain("", target, cwe="CWE-78")
    assert not any(entry["type"] == "codeql" for entry in chain)
    assert calls == []
