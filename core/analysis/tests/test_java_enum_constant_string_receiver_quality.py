"""Prospective enum value-name shadow contract for original indexed folding."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder


@pytest.fixture(autouse=True)
def _original_source():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / "core/analysis/const_fold_java.py"
    pins = tuple(os.environ.get(key) for key in (
        "ANALYSIS_ENUM_STRING_ROOT", "ANALYSIS_ENUM_STRING_SHA256",
    ))
    if any(value is not None for value in pins):
        assert all(pins), "partial enum-String diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


_ENUM = ('enum E {\n String;\n'
         ' java.lang.String valueOf(int x) { return "custom"; }\n')
_FAKE = 'class Fake { java.lang.String valueOf(int x) { return "custom"; } }\n'


@pytest.mark.parametrize("prefix,parameters,expression,expected", [
    (_ENUM, "", "String.valueOf(1)", None),
    # FQN String.valueOf is outside the old folder's identifier-only arm;
    # its existing refusal is retained, not promoted as a new FQN capability.
    (_ENUM, "", "java.lang.String.valueOf(1)", None),
    ('enum E {\n Other;\n java.lang.String valueOf(int x) { return "custom"; }\n',
     "", "String.valueOf(1)", "1"),
    ('enum Other { String; }\nclass C {\n', "", "String.valueOf(1)", "1"),
    ('class C {\n', "", "String.valueOf(1)", "1"),
    (_FAKE + 'class C {\n Fake String = new Fake();\n', "", "String.valueOf(1)", None),
    (_FAKE + 'class C {\n', "Fake String", "String.valueOf(1)", None),
], ids=["enum-value", "qualified-old-unknown", "unrelated-enum-value", "sibling-enum", "ordinary", "field-shadow", "formal-shadow"])
@pytest.mark.parametrize("allow", [False, True])
def test_enum_value_cannot_supply_native_string_receiver_proof(prefix, parameters, expression, expected, allow):
    before = prefix + " java.lang.String caller(" + parameters + ") {\n"
    source = (before + "  java.lang.String result = " + expression + ";\n"
              "  return result;\n }\n}\n")
    line = before.count("\n") + 1
    assert source.split("\n")[line - 1] == "  java.lang.String result = " + expression + ";"
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1))
    assert index.ok, "authentic retained Java grammar/source admission required"
    rhs = index.rhs_at(line, "result")
    assert rhs is not None and rhs.type == "method_invocation"
    assert rhs.text == expression.encode("utf-8") and rhs.start_point[0] == line - 1
    actual = folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=allow)
    if expected is None:
        assert actual is folder.REFUSE
    else:
        assert type(actual) is str and actual == expected
