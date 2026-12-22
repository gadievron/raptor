"""One bounded concrete int-codepoint String search capability, UTF-16 results."""
import pytest
from core.analysis import const_fold_java as folder


def _node(expression, *, prefix=""):
    parser = folder._parser()
    assert parser is not None, "original retained Java grammar required; unavailable not a pass"
    source = prefix + ("class C { void m(String receiver, int point, int offset) {\n"
                       "Object result = " + expression + ";\n} }\n")
    raw = source.encode("utf-8")
    tree = parser.parse(raw)
    assert not tree.root_node.has_error, "authentic source fixture must parse"
    pending = [tree.root_node]
    while pending:
        item = pending.pop()
        if item.type == "variable_declarator":
            name = item.child_by_field_name("name")
            if name is not None and name.text == b"result":
                value = item.child_by_field_name("value")
                assert value is not None
                assert raw[value.start_byte:value.end_byte] == expression.encode("utf-8")
                assert value.start_point[0] == prefix.count("\n") + 1
                return value
        pending.extend(item.named_children)
    pytest.fail("original parser must retain source expression")


def _fold(expression, values=None, *, allow=False, prefix=""):
    bindings = values or {}
    return folder.fold_expr(_node(expression, prefix=prefix),
                            lambda name, _depth: bindings.get(name, folder.REFUSE),
                            allow_taint_free=allow)


@pytest.mark.parametrize("expression,expected", [
    ('"a😀b".indexOf(0x1F600)', 1), ('"a😀b".lastIndexOf(0x1F600)', 1),
    ('"ababa".indexOf(98)', 1), ('"ababa".lastIndexOf(98)', 3),
    ('"ababa".indexOf(100)', -1), ('"".indexOf(0)', -1), ('"".lastIndexOf(0)', -1),
    ('"😀😀".indexOf(0x1F600, 1)', 2), ('"😀😀".lastIndexOf(0x1F600, 1)', 0),
    ('"😀😀".indexOf(0xD83D, 1)', 2), ('"😀😀".lastIndexOf(0xDE00, 2)', 1),
    ('"a😀b".indexOf(0xD83D)', 1), ('"a😀b".indexOf(0xDE00)', 2),
    ('"a😀b".indexOf(-1)', -1), ('"a😀b".lastIndexOf(0x110000)', -1),
    ('"a😀b".indexOf(-2147483648)', -1), ('"a😀b".lastIndexOf(2147483647)', -1),
])
def test_original_literal_source_codepoint_search_returns_utf16_index(expression, expected):
    result = _fold(expression)
    assert type(result) is int and result == expected


@pytest.mark.parametrize("method,offset,expected", [
    ("indexOf", -2147483648, 1), ("indexOf", -1, 1), ("indexOf", 1, 1),
    ("indexOf", 2, 4), ("indexOf", 5, -1), ("indexOf", 2147483647, -1),
    ("lastIndexOf", -2147483648, -1), ("lastIndexOf", -1, -1),
    ("lastIndexOf", 0, -1), ("lastIndexOf", 1, 1), ("lastIndexOf", 3, 1),
    ("lastIndexOf", 4, 4), ("lastIndexOf", 2147483647, 4),
])
def test_shared_fromindex_protocol_uses_utf16_starts_not_python_relative_index(method, offset, expected):
    result = _fold("receiver." + method + "(point, offset)",
                   {"receiver": "A😀B😀C", "point": 0x1F600, "offset": offset})
    assert type(result) is int and result == expected


@pytest.mark.parametrize("receiver,point,expected", [
    ("\ud800X", 0xD800, 0), ("\ud800X", 0x10000, -1),
    ("X\udc00", 0xDC00, 1), ("\ud800\udc00", 0x10000, 0),
    ("\ud800\udc00", 0xD800, 0), ("\ud800\udc00", 0xDC00, 1),
])
def test_known_string_contract_retains_lone_and_paired_surrogate_code_units(receiver, point, expected):
    # Concrete values supplied by the original resolver API may retain any
    # Java String units. Do not insert raw surrogate text/Unicode escapes
    # into the owned program or pretend this callback is a source binder.
    result = _fold("receiver.indexOf(point)", {"receiver": receiver, "point": point})
    assert type(result) is int and result == expected


@pytest.mark.parametrize("expression,expected", [
    ('"a😀b".indexOf(0x1F600) == 1 ? "yes" : missing', "yes"),
    ('"ababa".lastIndexOf(98) + 1', 4),
    ('"a😀b".indexOf("😀")', 1), ('"a😀b".lastIndexOf("😀", 2)', 1),
    ('"abc".indexOf("b", 0)', 1),
])
def test_original_control_arithmetic_and_string_needle_neighbors(expression, expected):
    result = _fold(expression)
    assert type(result) is type(expected) and result == expected


def test_original_const_index_retains_typed_rhs_and_source_positions():
    source = ('class C { void m() {\nString text = "a😀b";\n'
              'int point = 0x1F600;\nint result = text.indexOf(point);\n} }')
    index = folder.JavaConstIndex(source, (1, 5))
    assert index.ok
    receiver = index.rhs_at(2, "text")
    point = index.rhs_at(3, "point")
    call = index.rhs_at(4, "result")
    assert receiver is not None and point is not None and call is not None
    assert call.start_point[0] == 3 and call.text == b"text.indexOf(point)"
    values = {"text": folder.fold_expr(receiver, lambda _name, _depth: folder.REFUSE),
              "point": folder.fold_expr(point, lambda _name, _depth: folder.REFUSE)}
    assert values == {"text": "a😀b", "point": 0x1F600}
    result = folder.fold_expr(call, lambda name, _depth: values.get(name, folder.REFUSE))
    assert type(result) is int and result == 1


class _Int(int):
    pass


class _Text(str):
    pass


@pytest.mark.parametrize("value", [True, False, None, 1.0, "98", folder.TAINT_FREE,
                                    folder._JavaChar("b"), _Int(98), 2147483648, -2147483649])
@pytest.mark.parametrize("allow", [False, True])
def test_noncanonical_point_never_becomes_known_or_abstract(value, allow):
    if type(value) is str:
        assert value == "98"  # Existing parameter case, not an int capability.
        # A plain String value selects the OLD String-needle overload. Use
        # an authentic typed String RHS: a scalar callback is not a source
        # binder and cannot turn an int-declared fixture into a String one.
        source = ('class C { void m() {\nString point = "98";\n'
                  'Object result = "abc".indexOf(point);\n} }')
        index = folder.JavaConstIndex(source, (1, 4))
        assert index.ok
        raw = index.rhs_at(2, "point")
        call = index.rhs_at(3, "result")
        assert raw is not None and call is not None
        assert call.text == b'"abc".indexOf(point)'
        known = folder.fold_expr(raw, lambda _name, _depth: folder.REFUSE)
        assert type(known) is str and known == value
        result = folder.fold_expr(
            call, lambda name, _depth: known if name == "point" else folder.REFUSE,
            allow_taint_free=allow)
        assert type(result) is int and result == -1
        return
    assert _fold('"abc".indexOf(point)', {"point": value}, allow=allow) is folder.REFUSE


@pytest.mark.parametrize("offset", [True, None, 1.0, "0", folder.TAINT_FREE,
                                     folder._JavaChar("a"), _Int(0), 2147483648])
def test_unknown_or_noncanonical_offset_refuses_even_invalid_codepoint(offset):
    assert _fold('"abc".lastIndexOf(-1, offset)', {"offset": offset}, allow=True) is folder.REFUSE


@pytest.mark.parametrize("receiver", [None, folder.TAINT_FREE, folder._JavaChar("a"),
                                       _Text("abc"), True, 1])
def test_unknown_or_non_plain_string_receiver_remains_refused(receiver):
    assert _fold("receiver.indexOf(98)", {"receiver": receiver}, allow=True) is folder.REFUSE


@pytest.mark.parametrize("expression", ['"abc".indexOf(98L)', '"abc".lastIndexOf(true)',
                                         '"abc".indexOf(\'b\')', '"abc".indexOf(98, 0, 1)'])
def test_unmodelled_widening_typing_and_excess_arity_remain_refused(expression):
    assert _fold(expression, allow=True) is folder.REFUSE


@pytest.mark.parametrize("receiver", ["a" * 4097, "😀" * 2049])
def test_full_utf16_receiver_cap_refuses_without_prefix_search(receiver):
    assert _fold("receiver.indexOf(97)", {"receiver": receiver}) is folder.REFUSE


def test_exact_utf16_budget_is_complete_not_truncated():
    assert _fold("receiver.lastIndexOf(0x1F600)", {"receiver": "😀" * 2048}) == 4094


@pytest.mark.parametrize("expression", [r'"a\u0062".indexOf(98)', r'"abc".indexOf(/* \u0039 */98)'])
def test_raw_unicode_unverified_source_never_admits_new_overload(expression):
    assert _fold(expression) is folder.REFUSE


def test_complete_program_bound_is_required_only_for_new_int_subset():
    prefix = "/*" + "x" * 65536 + "*/\n"
    assert _fold('"abc".indexOf(98)', prefix=prefix) is folder.REFUSE
    assert _fold('"abc".indexOf("b")', prefix=prefix) == 1
