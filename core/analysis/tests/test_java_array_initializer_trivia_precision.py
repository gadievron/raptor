"""Array initializer trivia cannot occupy a Java value position."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import cfg_builder_java as cfg_builder
from core.analysis import const_fold_java as folder
from core.analysis import value_set_java as tables

_PINS = ("ANALYSIS_ARRAY_TRIVIA_EXPECTED_ROOT", "ANALYSIS_ARRAY_TRIVIA_TABLE_SHA256")


@pytest.fixture(autouse=True)
def _original_origins_and_grammar():
    root = Path(__file__).resolve().parents[3]
    for module, name in [(tables, "value_set_java.py"), (folder, "const_fold_java.py"), (cfg_builder, "cfg_builder_java.py")]:
        assert Path(module.__file__).resolve() == root / "core/analysis" / name
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty array-trivia diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(Path(tables.__file__).read_bytes()).hexdigest() == pins[1]
    assert cfg_builder._get_parser() is not None, "authentic Java grammar required; unavailable not a pass"


def _walk(root):
    pending = [root]
    while pending:
        node = pending.pop()
        yield node
        pending.extend(reversed(node.children))


def _resolve(initializer, expression="values[2]", *, prefix="", statements="", element_type="String"):
    source = ("class C { void m(String x) {\n" + element_type + "[] values = " + prefix + "{" + initializer + "};\n"
              + statements + "\nObject result = " + expression + ";\n}\nstatic void mutate(Object[] value) {} }")
    tree = cfg_builder._get_parser().parse(source.encode("utf-8"))
    assert not tree.root_node.has_error, "fixture must be authentic complete Java syntax"
    nodes = [node for node in _walk(tree.root_node) if node.type == "variable_declarator"
             and node.child_by_field_name("name").text == b"result"]
    assert len(nodes) == 1
    expr = nodes[0].child_by_field_name("value")
    span = (1, source.count("\n") + 1)
    index = tables.ArrayTableIndex(source, span)
    assert index.ok
    resolver = tables.build_table_resolver(source, span)
    assert resolver is not None
    value = folder.fold_expr(expr, lambda _name, _depth: folder.REFUSE, array_resolver=resolver)
    return value, index, resolver


_INITIALIZERS = [
    '"zero", /* middle */ "one", "two"',
    '/* leading */ "zero", "one", "two"',
    '"zero", // line comment\n "one", "two"',
    '"zero", "one", "two" /* trailing */',
]


@pytest.mark.parametrize("initializer", _INITIALIZERS)
@pytest.mark.parametrize("prefix", ["", "new String[]"])
@pytest.mark.parametrize("position, expected", [(0, "zero"), (1, "one"), (2, "two")])
def test_original_index_and_fold_preserve_actual_array_positions(initializer, prefix, position, expected):
    value, index, resolver = _resolve(initializer, f"values[{position}]", prefix=prefix)
    assert type(value) is str and value == expected
    elements = index.elements("values")
    assert elements is not None and len(elements) == 3
    assert [element.type for element in elements] == ["string_literal"] * 3
    assert resolver.hits == 1


@pytest.mark.parametrize("expression", ["values[1 + 1]", "values[(2)]"])
def test_index_expression_uses_original_folder(expression):
    value, _, _ = _resolve('"zero", /* trivia */ "one", "two"', expression)
    assert type(value) is str and value == "two"


@pytest.mark.parametrize("size", [32, 33])
def test_element_cap_counts_values_not_comments_and_remains_unchanged(size):
    initializer = ", /* gap */ ".join(f'"{number}"' for number in range(size))
    value, index, _ = _resolve(initializer, "values[31]")
    if size == 32:
        assert value == "31"
        assert len(index.elements("values")) == 32
    else:
        assert value is folder.REFUSE
        assert index.elements("values") is None
    assert tables._MAX_ELEMENTS == 32


def test_comment_only_empty_array_does_not_acquire_a_position():
    value, index, resolver = _resolve("/* no elements */", "values[0]")
    assert index.elements("values") == []
    assert value is folder.REFUSE and resolver.hits == 0


@pytest.mark.parametrize("statement", [
    'values[0] = "changed";', "String[] alias = values;", "mutate(values);",
])
def test_mutation_alias_and_escape_refusals_unchanged(statement):
    value, index, resolver = _resolve('"zero", /* trivia */ "one", "two"', statements=statement)
    assert index.elements("values") is None
    assert value is folder.REFUSE and resolver.hits == 0


@pytest.mark.parametrize("element_type, initializer", [
    ("double", "1, /* trivia */ 2"), ("char", "65, /* trivia */ 66"),
])
def test_existing_unmodelled_element_conversion_still_refuses(element_type, initializer):
    value, index, _ = _resolve(initializer, "values[1]", element_type=element_type)
    assert index.elements("values") is None and value is folder.REFUSE


def test_unknown_selected_element_remains_unknown():
    value, _, _ = _resolve('"zero", /* trivia */ x, "two"', "values[1]")
    assert value is folder.REFUSE


def test_real_cfg_branch_keeps_true_target_instead_of_wrong_shifted_element():
    source = ('class C { void m() {\nString[] values={"zero", /* trivia */ "one", "two"};\n'
              'if ("two".equals(values[2])) { actual(); } else { wrong(); }\n'
              '} static void actual() {} static void wrong() {} }')
    cfg = cfg_builder.build_java_intraproc_cfg(source, "m")
    assert cfg is not None
    reachable, pending = set(), [cfg.entry]
    while pending:
        node = pending.pop()
        if node in reachable:
            continue
        reachable.add(node)
        pending.extend(cfg.successors(node))
    assert any("actual" in node.calls for node in reachable)
    assert not any("wrong" in node.calls for node in reachable)


@pytest.mark.parametrize("visibility, expected_known", [("private", True), ("public", False)])
def test_field_visibility_confinement_unchanged(visibility, expected_known):
    source = (f'class C {{ {visibility} static String[] values={{"zero", /* trivia */ "one", "two"}};\n'
              'Object m() { return values[2]; } }')
    tree = cfg_builder._get_parser().parse(source.encode("utf-8"))
    assert not tree.root_node.has_error
    read, = [node for node in _walk(tree.root_node) if node.type == "array_access"]
    resolver = tables.build_table_resolver(source, (1, source.count("\n") + 1))
    assert resolver is not None
    value = folder.fold_expr(read, lambda _name, _depth: folder.REFUSE, array_resolver=resolver)
    if expected_known:
        assert type(value) is str and value == "two"
    else:
        assert value is folder.REFUSE



_UNVERIFIED_INITIALIZERS = [
    r'"zero", //\u000a "one",' + "\n" + '"two"',
    r'"zero", /*\u002a\u002f "one", /* again */ "two"',
    r'"zero", "\\u000a", "two"',
    r'"zero", "one", "two" /* harmless \u0061 */',
]


def _unverified_source(initializer):
    # The first two spellings are valid after Java preprocessing; raw grammar
    # comments hide a real element. The last two also decline conservatively,
    # without trying to prove backslash eligibility or harmlessness.
    return 'class C { void m() {\nString[] values={' + initializer + '};\nObject result=values[1];\n} }'


@pytest.mark.parametrize("initializer", _UNVERIFIED_INITIALIZERS)
def test_unverified_java_translation_cannot_supply_array_positions(initializer):
    source = _unverified_source(initializer)
    span = (1, source.count("\n") + 1)
    index = tables.ArrayTableIndex(source, span)
    assert index.ok is False and index.elements("values") is None
    assert tables.build_table_resolver(source, span) is None
    # A caller may already have raw AST nodes. The original resolver still
    # refuses because the bound table index has no admitted source evidence.
    tree = cfg_builder._get_parser().parse(source.encode("utf-8"))
    reads = [node for node in _walk(tree.root_node) if node.type == "array_access"]
    assert len(reads) == 1
    resolver = tables._make_array_resolver(index, lambda _node, _resolve, _depth: folder.REFUSE)
    assert resolver(reads[0], lambda _name, _depth: folder.REFUSE, 0) is folder.REFUSE
    assert resolver.hits == 0


def test_unicode_admission_refuses_before_table_parser(monkeypatch):
    source = _unverified_source(_UNVERIFIED_INITIALIZERS[0])
    def no_parser_lookup():
        raise AssertionError("unverified source must refuse before parser lookup")
    monkeypatch.setattr(tables, "_parser", no_parser_lookup)
    index = tables.ArrayTableIndex(source, (1, source.count("\n") + 1))
    assert not index.ok and index.elements("values") is None
    assert tables.build_table_resolver(source, (1, source.count("\n") + 1)) is None


def test_direct_unicode_characters_are_ordinary_literal_values():
    value, index, resolver = _resolve('"零", /* ordinary trivia */ "一", "二"', "values[1]")
    assert type(value) is str and value == "一"
    assert index.ok and len(index.elements("values")) == 3 and resolver.hits == 1



_BASE_SOURCE = 'class Base { protected String[] values={"actual"}; }\n'


def _scoped_value(source, tmp_path):
    # Genuine separate public-language source witnesses, not a supplied fake
    # resolver. ArrayTableIndex only receives Caller.java; it cannot infer
    # Base's inherited field value from a later same-spelled local table.
    (tmp_path / "Base.java").write_text(_BASE_SOURCE, encoding="utf-8")
    (tmp_path / "Caller.java").write_text(source, encoding="utf-8")
    tree = cfg_builder._get_parser().parse(source.encode("utf-8"))
    assert not tree.root_node.has_error
    results = [node for node in _walk(tree.root_node) if node.type == "variable_declarator"
               and node.child_by_field_name("name").text == b"result"]
    assert len(results) == 1
    expr = results[0].child_by_field_name("value")
    index = tables.ArrayTableIndex(source, (1, source.count("\n") + 1))
    resolver = tables.build_table_resolver(source, (1, source.count("\n") + 1))
    assert index.ok and resolver is not None
    value = folder.fold_expr(expr, lambda _name, _depth: folder.REFUSE, array_resolver=resolver)
    return value, index


def test_inherited_field_read_cannot_borrow_future_local_table(tmp_path):
    source = ('class Caller extends Base { void m() {\nObject result=values[0];\n'
              'String[] values={"wrong", /* ordinary trivia */ "tail"};\n} }')
    value, index = _scoped_value(source, tmp_path)
    assert value is folder.REFUSE and index.elements("values") is None


def test_inherited_field_read_cannot_borrow_sibling_block_local(tmp_path):
    source = ('class Caller extends Base { void m(boolean flag) {\n'
              'if(flag) { String[] values={"wrong"}; }\nObject result=values[0];\n} }')
    value, index = _scoped_value(source, tmp_path)
    assert value is folder.REFUSE and index.elements("values") is None


def test_nested_inherited_member_cannot_borrow_outer_local(tmp_path):
    source = ('class Caller { void m() { String[] values={"wrong"};\n'
              'class Inner extends Base { Object read() { Object result=values[0]; return result; } }\n} }')
    value, index = _scoped_value(source, tmp_path)
    assert value is folder.REFUSE and index.elements("values") is None


def test_captured_outer_table_remains_unqualified_without_binding_proof(tmp_path):
    source = ('class Caller { void m() { String[] values={"known"};\n'
              'java.util.function.Supplier<Object> f=()->{ Object result=values[0]; return result; };\n} }')
    value, index = _scoped_value(source, tmp_path)
    assert value is folder.REFUSE and index.elements("values") is None


@pytest.mark.parametrize("body", [
    'String[] values={"known"}; Object result=values[0];',
    'String[] values={"known"}; if(true) { Object result=values[0]; }',
    'for(String[] values={"known"}; values[0].isEmpty();) { Object result=values[0]; break; }',
    'String[] values={"known"}, copy={values[0]}; Object result=values[0];',
    'java.util.function.Supplier<Object> f=()->{ String[] values={"known"}; Object result=values[0]; return result; };',
    'class Inner extends Base { Object read() { String[] values={"known"}; Object result=values[0]; return result; } }',
])
def test_actual_postdeclaration_owner_keeps_ordinary_constant(body, tmp_path):
    source = 'class Caller extends Base { void m() {\n' + body + '\n} }'
    value, index = _scoped_value(source, tmp_path)
    assert type(value) is str and value == "known"
    assert index.elements("values") is not None


def test_unproved_parent_depth_refuses_without_increasing_bound(tmp_path):
    source = ('class Caller { void m() { String[] values={"known"};\n'
              + '{' * 80 + 'Object result=values[0];' + '}' * 80 + '\n} }')
    value, index = _scoped_value(source, tmp_path)
    assert value is folder.REFUSE and index.elements("values") is None


def test_cfg_unknown_inherited_read_keeps_both_paths(tmp_path):
    source = ('class Caller extends Base { void m() {\n'
              'if("wrong".equals(values[0])) { wrong(); } else { actual(); }\n'
              'String[] values={"wrong"};\n}\nstatic void wrong() {} static void actual() {} }')
    (tmp_path / "Base.java").write_text(_BASE_SOURCE, encoding="utf-8")
    (tmp_path / "Caller.java").write_text(source, encoding="utf-8")
    cfg = cfg_builder.build_java_intraproc_cfg(source, "m")
    assert cfg is not None
    reached, pending = set(), [cfg.entry]
    while pending:
        node = pending.pop()
        if node in reached:
            continue
        reached.add(node)
        pending.extend(cfg.successors(node))
    assert any("wrong" in node.calls for node in reached)
    assert any("actual" in node.calls for node in reached)



@pytest.mark.parametrize("nested", [
    'class Inner extends Base { Object read() { Object result=values[0]; return result; } }',
    'Base receiver=new Base() { Object read() { Object result=values[0]; return result; } };',
])
def test_nested_inherited_field_cannot_borrow_enclosing_private_table(nested, tmp_path):
    source = ('class Caller { private String[] values={"wrong"};\nvoid m() {\n' + nested + '\n} }')
    value, index = _scoped_value(source, tmp_path)
    assert value is folder.REFUSE and index.elements("values") is None


@pytest.mark.parametrize("body", [
    'void m() { Object result=values[0]; }',
    'void m() { java.util.function.Supplier<Object> f=()->{ Object result=values[0]; return result; }; }',
    'Caller() { Object result=values[0]; }',
])
def test_private_table_read_by_its_own_methods_lambdas_constructor_stays_known(body, tmp_path):
    source = 'class Caller { private String[] values={"known"};\n' + body + '\n}'
    value, index = _scoped_value(source, tmp_path)
    assert type(value) is str and value == "known"
    assert index.elements("values") is not None


def test_nested_class_own_private_table_retains_its_own_read(tmp_path):
    source = ('class Caller { class Inner extends Base { private String[] values={"known"};\n'
              'Object read() { Object result=values[0]; return result; } } }')
    value, index = _scoped_value(source, tmp_path)
    assert type(value) is str and value == "known"
    assert index.elements("values") is not None
