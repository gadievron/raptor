"""Named declaration identities survive real parser scope and binding shapes."""

import pytest

from core.inventory import extract_items
from core.inventory.extractors import (
    KIND_CLASS,
    KIND_DECLARATION,
    KIND_GLOBAL,
    CodeItem,
    _ts_parser_for,
)


def _items(language, source):
    parser = _ts_parser_for(language)
    if parser is None:
        pytest.skip(f'{language} grammar not installed')
    assert not parser.parse(source.encode()).root_node.has_error
    return extract_items('example', language, source)


@pytest.mark.parametrize('language', ['javascript', 'typescript', 'tsx'])
def test_exported_destructured_globals_name_bindings_not_rhs(language):
    source = (
        'export const LIMIT = external;\n'
        'export const {plain, property: alias, nested: {child}, ...rest} = source;\n'
        'const [first, , second = fallback, ...tail] = values;\n'
        'function f() { const {local} = other; }\n'
    )
    globals_ = [item for item in _items(language, source) if item.kind == KIND_GLOBAL]
    assert {item.name for item in globals_} == {
        'LIMIT', 'plain', 'alias', 'child', 'rest', 'first', 'second', 'tail',
    }
    assert len(globals_) == 8


def test_java_nested_fields_and_plural_bindings_exclude_method_locals():
    source = (
        'class Outer {\n'
        '  static int TOP = source;\n'
        '  static class Inner {\n'
        '    static int LEFT = source, RIGHT = other;\n'
        '    void f() { int local = source; }\n'
        '  }\n'
        '}\n'
    )
    globals_ = [item for item in _items('java', source) if item.kind == KIND_GLOBAL]
    assert {item.name for item in globals_} == {'TOP', 'LEFT', 'RIGHT'}
    assert len(globals_) == 3
    assert {item.scope for item in globals_ if item.name in {'LEFT', 'RIGHT'}} == {'Outer::Inner'}


@pytest.mark.parametrize('language,source,expected', [
    ('c', '#if ENABLED\nstruct Api { int count; };\nint STATE = 1;\n#endif\n'
     'void f(void) { int local = 2; }\n', {'Api', 'STATE'}),
    ('cpp', 'namespace App {\nstruct Api { int count; };\nint STATE = 1;\n'
     'void f() { int local = 2; }\n}\n', {'Api', 'STATE'}),
    ('cpp', 'extern "C" {\nstruct Api { int count; };\nextern int STATE;\n}\n'
     'void f() { int local = 2; }\n', {'Api', 'STATE'}),
    ('cpp', 'namespace App {\n#if ENABLED\nstruct Api { int count; };\n'
     'int STATE = 1;\n#endif\n}\n', {'Api', 'STATE'}),
], ids=['c-conditional', 'cpp-namespace', 'cpp-linkage', 'cpp-nested-conditional'])
def test_c_declaration_wrappers_retain_names_without_promoting_locals(language, source, expected):
    declarations = [item for item in _items(language, source)
                    if item.kind in {KIND_CLASS, KIND_GLOBAL, KIND_DECLARATION}]
    assert {item.name for item in declarations} == expected
    assert len(declarations) == len(expected)
    api, = [item for item in declarations if item.name == 'Api']
    assert api.declaration_role == 'layout'


def test_c_plural_typedefs_and_mixed_prototype_variable_declaration():
    source = 'typedef int Count, *CountPtr;\nint fn(void), value;\n'
    items = _items('c', source)
    aliases = [item for item in items if item.kind == KIND_CLASS]
    assert {item.name for item in aliases} == {'Count', 'CountPtr'}
    assert all(item.declaration_role == 'alias' for item in aliases)
    assert {item.name for item in items if item.kind in {KIND_GLOBAL, KIND_DECLARATION}} == {'value'}


def test_rust_foreign_statics_are_named_and_function_locals_are_not_globals():
    source = (
        'unsafe extern "C" {\n'
        '    pub static mut errno: i32;\n'
        '    pub static VERSION: u32;\n'
        '}\n'
        'fn f() { static LOCAL: u32 = 1; }\n'
    )
    globals_ = [item for item in _items('rust', source) if item.kind == KIND_GLOBAL]
    assert {item.name for item in globals_} == {'errno', 'VERSION'}
    assert {(item.line_start, item.line_end) for item in globals_} == {(2, 2), (3, 3)}


@pytest.mark.parametrize('language,source,expected', [
    ('ruby', 'if condition\n  LIMIT = external\nelse\n  $state = other\nend\n'
     'def f\n  local = external\nend\n', {'LIMIT', '$state'}),
    ('php', '<?php\nif ($condition) { $state = external(); }\n'
     'else { $other = source(); }\n'
     'function f() { $local = source(); }\n', {'$state', '$other'}),
], ids=['ruby', 'php'])
def test_conditional_file_scope_bindings_remain_addressable(language, source, expected):
    globals_ = [item for item in _items(language, source) if item.kind == KIND_GLOBAL]
    assert {item.name for item in globals_} == expected
    assert len(globals_) == len(expected)


def test_rust_module_and_impl_twins_have_distinct_names_and_unique_names_stay_compatible():
    source = (
        'mod a { pub const LIMIT: usize = 1; pub struct Api; }\n'
        'mod b { pub const LIMIT: usize = 2; pub struct Api; }\n'
        'struct First;\nstruct Second;\n'
        'impl First { const FLAG: bool = true; }\n'
        'impl Second { const FLAG: bool = false; }\n'
        'const UNIQUE: usize = 3;\n'
    )
    declarations = [item for item in _items('rust', source)
                    if item.kind in {KIND_CLASS, KIND_GLOBAL}]
    assert {item.name for item in declarations} == {
        'a::LIMIT', 'b::LIMIT', 'a::Api', 'b::Api',
        'First', 'Second', 'First::FLAG', 'Second::FLAG', 'UNIQUE',
    }
    assert len(declarations) == 9
    by_name = {item.name: item for item in declarations}
    assert by_name['a::Api'].scope == by_name['a::LIMIT'].scope == 'a'
    assert by_name['b::Api'].line_start == 2
    assert by_name['First::FLAG'].scope == 'First'


@pytest.mark.parametrize('language,source,roles', [
    ('go', 'package example\ntype Api struct { Count int }\n'
     'type Access interface { Read() int }\ntype Handle = int\ntype ID int\n',
     {'Api': 'layout', 'Access': 'contract', 'Handle': 'alias', 'ID': 'layout'}),
    ('csharp', 'struct Api { public int Count; }\nenum Mode { Read, Write }\n'
     'class Shell { void F() {} }\n',
     {'Api': 'layout', 'Mode': 'layout', 'Shell': 'container'}),
    ('kotlin', 'typealias Handle = Long\ndata class Api(val count: Int)\n'
     'enum class Mode { READ, WRITE }\nclass Shell {\nfun f() {}\n}\n',
     {'Handle': 'alias', 'Api': 'layout', 'Mode': 'layout', 'Shell': 'container'}),
    ('swift', '@frozen public struct Api { var count: Int }\ntypealias Handle = Int\n'
     'class Shell { func f() {} }\n',
     {'Api': 'layout', 'Handle': 'alias', 'Shell': 'container'}),
    ('typescript', 'export interface Api { count: number }\n'
     'export type Handle = number;\nclass Shell { f() {} }\n',
     {'Api': 'contract', 'Handle': 'alias', 'Shell': 'container'}),
    ('cpp', 'using Count = int;\nclass Shell { void f() {} };\n'
     'class State { int count; };\n',
     {'Count': 'alias', 'Shell': 'container', 'State': 'layout'}),
], ids=['go', 'csharp', 'kotlin', 'swift', 'typescript', 'cpp'])
def test_named_type_roles_distinguish_layouts_aliases_contracts_and_shells(language, source, roles):
    types = [item for item in _items(language, source) if item.kind == KIND_CLASS]
    assert {item.name: item.declaration_role for item in types} == roles
    assert len(types) == len(roles)


def test_named_declaration_round_trip_preserves_role_and_scope_without_becoming_function():
    original = CodeItem(name='a::Api', kind=KIND_CLASS, line_start=2, line_end=4,
                        declaration_role='layout', scope='a')
    restored = CodeItem.from_dict(original.to_dict())
    assert type(restored) is CodeItem
    assert restored == original
    legacy = CodeItem(name='Api', kind=KIND_CLASS, line_start=1, line_end=1)
    assert 'declaration_role' not in legacy.to_dict()
    assert 'scope' not in legacy.to_dict()
    assert CodeItem.from_dict(legacy.to_dict()) == legacy


@pytest.mark.parametrize('language', ['c', 'cpp'])
def test_function_pointer_variables_are_not_lost_with_prototypes(language):
    source = ('void (*callback)(int);\nint prototype(void), value;\n'
              'int *factory(void);\nint (*returning_factory(void))(int);\n')
    items = _items(language, source)
    variables = {i.name for i in items if i.kind in {KIND_GLOBAL, KIND_DECLARATION}}
    assert variables == {'callback', 'value'}


def test_cpp_callback_layout_and_nested_alias_are_independently_named():
    items = _items('cpp', 'class Api { int (*callback)(int); };\n'
                   'class Shell { public: using Callback = void (*)(int); };\n')
    types = {i.name: i for i in items if i.kind == KIND_CLASS}
    assert types['Api'].declaration_role == 'layout'
    assert types['Shell'].declaration_role == 'container'
    assert types['Callback'].declaration_role == 'alias' and types['Callback'].scope == 'Shell'
    assert not [i for i in items if i.kind in {KIND_GLOBAL, KIND_DECLARATION}]


def test_additive_identity_fields_preserve_function_positional_constructor():
    from core.inventory.extractors import FunctionInfo, FunctionMetadata
    metadata = FunctionMetadata(class_name='Api')
    original = FunctionInfo('read', 'function', 1, 2, [], 'read()', metadata,
                            scope='Api')
    assert original.signature == 'read()' and original.metadata is metadata
    assert FunctionInfo.from_dict(original.to_dict()) == original


@pytest.mark.parametrize('language', ['javascript', 'typescript', 'tsx'])
def test_class_field_initializers_are_globals_without_promoting_method_locals(language):
    items = _items(language, 'class Api { state = eval(input); run() { let local = source(); } }')
    fields = [i for i in items if i.kind == KIND_GLOBAL]
    assert {i.name for i in fields} == {'state'}
    assert fields[0].scope == 'Api'
