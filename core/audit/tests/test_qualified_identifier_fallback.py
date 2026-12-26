"""Strict qualified-name fallback validates whole names without loading a backend."""

import builtins

import pytest

from core.audit._util import _safe_joern_name, _safe_joern_name_lenient


@pytest.fixture
def missing_optional_escaping(monkeypatch):
    original_import = builtins.__import__
    refused = []

    def without_escaping(name, *args, **kwargs):
        if name == "packages.joern.escaping":
            refused.append(name)
            raise ImportError("optional escaping unavailable in fallback control")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", without_escaping)
    return refused


@pytest.mark.parametrize("name", ["name", "_private", "pkg.MyClass.method", "a.b_c.d9"])
def test_strict_fallback_rejects_terminal_lf_after_valid_name(missing_optional_escaping, name):
    assert _safe_joern_name(name) == name
    assert _safe_joern_name(name + "\n") is None
    assert missing_optional_escaping


@pytest.mark.parametrize("name", [
    "\n", "name\r\n", "name\nextra", "3bad", "pkg.3bad", "λfunc",
    "a..b", "a.", "a b", "a::b", "a;call", "a\0",
])
def test_other_invalid_qualified_names_remain_rejected(missing_optional_escaping, name):
    assert _safe_joern_name(name) is None
    assert missing_optional_escaping


@pytest.mark.parametrize("name", ["3bad", "λfunc"])
def test_lenient_policy_remains_distinct(missing_optional_escaping, name):
    assert _safe_joern_name(name) is None
    assert _safe_joern_name_lenient(name) == name
    assert missing_optional_escaping


@pytest.mark.parametrize("ending", ["\n", "\r\n", "\t"])
def test_control_suffixes_are_rejected_by_both_fallbacks(missing_optional_escaping, ending):
    assert _safe_joern_name("pkg.name" + ending) is None
    assert _safe_joern_name_lenient("pkg.name" + ending) is None
    assert missing_optional_escaping
