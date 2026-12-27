"""One indexed int32 mask gather/scatter capability; manual bit-position examples."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder

_PINS = ("ANALYSIS_INT_MASK_ROOT", "ANALYSIS_INT_MASK_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / "core/analysis/const_fold_java.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial int mask diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _source_origin():
    _origin()


def _case(expression, *, imports="import java.lang.Integer;", parameters="", members="", prefix="", extra=""):
    source = (imports + "\nclass C { " + members + " void f(" + parameters + ") {\n"
              + prefix + "\nint result = " + expression + ";\n} }\n" + extra)
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1))
    assert index.ok, "original retained Java parser/source admission required"
    line = source[:source.index("int result")].count("\n") + 1
    rhs = index.rhs_at(line, "result")
    assert rhs is not None and rhs.text == expression.encode("ascii")
    assert rhs.start_point[0] == line - 1
    return index, rhs


def _at(expression, **kwargs):
    index, rhs = _case(expression, **kwargs)
    return folder.fold_expr_at(None, rhs, rhs, index)


def test_original_index_gathers_source_selected_bits_not_just_popcount():
    expression = "Integer.compress(0b10110100, 0b11011010)"
    index, rhs = _case(expression)
    assert rhs.type == "method_invocation"
    assert rhs.child_by_field_name("object").text == b"Integer"
    assert rhs.child_by_field_name("name").text == b"compress"
    args = rhs.child_by_field_name("arguments")
    assert args is not None
    inputs = [n for n in args.named_children if n.type not in {"line_comment", "block_comment"}]
    assert len(inputs) == 2
    assert [n.type for n in inputs] == ["binary_integer_literal", "binary_integer_literal"]
    assert [n.text for n in inputs] == [b"0b10110100", b"0b11011010"]
    # Mask positions 1,3,4,6,7 select 0,0,1,0,1 => low bits10100=20.
    result = folder.fold_expr_at(None, rhs, rhs, index)
    assert result is not folder.REFUSE, "marked closed indexed mask gather refusal"
    assert result == 20
    assert type(result) is int


@pytest.mark.parametrize("expression,expected", [
    ("Integer.expand(21, 218)", 146),
    ("Integer.compress(-2147483648, -2147483648)", 1),
    ("Integer.expand(1, -2147483648)", -2147483648),
    ("Integer.compress(-1, 0x80000005)", 7),
    ("Integer.expand(5, 0x80000005)", -2147483647),
    ("Integer.compress(-1, -1)", -1),
    ("Integer.expand(-1, -1)", -1),
    ("Integer.compress(-1, -2)", 2147483647),
    ("Integer.expand(-1, -2)", -2),
    ("Integer.expand(-2147483648, 1)", 0),
    ("Integer.compress(123, 0)", 0),
    ("Integer.expand(123, 0)", 0),
    ("Integer.compress(/*value*/ (1 << 31), /*mask*/ 0x80000000)", 1),
    ("Integer.expand(0b10101, 0b11011010)", 146),
], ids=["scatter-manual", "gather-sign-bit", "scatter-sign-bit", "gather-negative-mask",
        "scatter-negative-mask", "gather-all", "scatter-all", "gather-mask-minus-two",
        "scatter-mask-minus-two", "ignore-high-input", "gather-zero-mask", "scatter-zero-mask",
        "source-int-expression-comments", "binary-scatter-manual"])
def test_manual_fixed32_neighbors(expression, expected):
    value = _at(expression)
    assert type(value) is int and value == expected


@pytest.mark.parametrize("expression", [
    "Integer.compress()", "Integer.expand(1)", "Integer.compress(1,2,3)",
    "Integer.compress(1L, 3)", "Integer.expand(1, 3L)",
    "Integer.compress('a', 3)", "Integer.expand(1, 'a')",
    "Integer.compress(true, 3)", "Integer.expand(1, false)",
    "Integer.compress(1.0, 3)", "Integer.expand(1, 3.0)",
    'Integer.compress("1", 3)', "Integer.expand(null, 3)",
    "Integer.compress(unknown, 0)", "Integer.expand(unknown, 0)",
    "Integer.compress(0, unknown)", "Integer.expand(0, unknown)",
    "Integer.compress(2147483647 + 1, 0)", "Integer.expand(0, 2147483647 + 1)",
    "Integer.compress((long)1, 3)", "Integer.expand((int)1, 3)",
    "Integer.compress(boxed, 3)", "Integer.expand(1, boxed)",
], ids=["arity-zero", "arity-one", "arity-three", "value-long", "mask-long",
        "value-char", "mask-char", "value-bool", "mask-bool", "value-double", "mask-double",
        "value-string", "value-null", "unknown-value-zero-gather", "unknown-value-zero-scatter",
        "unknown-mask-gather", "unknown-mask-scatter", "overflow-value-zero", "overflow-mask-zero",
        "long-cast", "int-cast", "boxed-value", "boxed-mask"])
def test_incomplete_or_wrong_overload_never_shortcuts_to_a_value(expression):
    # Some negatives are deliberately parse-valid/type-invalid source, not
    # compiler-well-formed programs. No compiler execution is part of this test.
    assert _at(expression, parameters="java.lang.Integer boxed") is folder.REFUSE


@pytest.mark.parametrize("imports", ["", "import p.Integer;", "import java.lang.*;",
    "import java.lang.Integer; import static p.Holder.Integer;",
    "import java.lang.Integer; import static p.Holder.*;"],
    ids=["missing", "custom-owner", "wildcard-type", "static-value", "static-wildcard"])
def test_only_authenticated_indexed_integer_owner_has_authority(imports):
    assert _at("Integer.compress(1, 1)", imports=imports) is folder.REFUSE


@pytest.mark.parametrize("parameters,members,prefix", [
    ("Handler Integer", "", ""), ("", "Handler Integer;", ""),
    ("", "", "Handler Integer = null;")], ids=["parameter", "field", "local"])
def test_value_shadow_cannot_borrow_standard_integer(parameters, members, prefix):
    extra = "class Handler { int compress(int a,int b){return 99;} }"
    assert _at("Integer.compress(1, 1)", parameters=parameters, members=members,
               prefix=prefix, extra=extra) is folder.REFUSE


def test_raw_unindexed_api_does_not_acquire_standard_owner_proof():
    _, rhs = _case("Integer.compress(1, 1)")
    assert folder.fold_expr(rhs, lambda _name, _depth: 1) is folder.REFUSE


@pytest.mark.parametrize("owned", [91, None], ids=["owned-value", "owned-refusal"])
def test_existing_config_owned_verdict_precedes_new_library_arm(owned):
    index, rhs = _case("Integer.compress(1, 1)")
    seen = []
    def resolver(node, depth):
        seen.append((node.start_byte, node.end_byte, depth))
        return folder.REFUSE if owned is None else owned
    result = folder.fold_expr_at(None, rhs, rhs, index, config_resolver=resolver)
    assert result is (folder.REFUSE if owned is None else owned)
    assert seen == [(rhs.start_byte, rhs.end_byte, 1)]


@pytest.mark.parametrize("expression,expected", [
    ("Integer.bitCount(0b10110100)", 4), ("Integer.reverse(1)", -2147483648),
    ("Integer.rotateLeft(1, 3)", 8), ("Integer.highestOneBit(9)", 8),
], ids=["cardinality", "permutation", "rotation", "extreme-mask"])
def test_existing_bit_families_stay_independent(expression, expected):
    assert _at(expression) == expected


def test_existing_depth_cap_applies_even_to_zero_mask():
    nested = "(" * 10 + "1" + ")" * 10
    assert _at("Integer.compress(" + nested + ", 0)") is folder.REFUSE
    assert _at("Integer.expand(1, " + nested + ")") is folder.REFUSE


def test_ordinary_environment_requires_no_task_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")],
                         ids=["root-only", "sha-only", "empty-root", "empty-sha"])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(_PINS, pins):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial int mask diagnostic pins"):
        _origin()
