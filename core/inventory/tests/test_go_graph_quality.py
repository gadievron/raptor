"""Recovered Go tokens cannot manufacture shorter source identities."""
from __future__ import annotations

import pytest

from core.inventory._go_names import go_declaration_name, go_token_name
from core.inventory.extractors import TreeSitterExtractor, _ts_parser_for


def _parse(source: str):
    parser = _ts_parser_for('go')
    if parser is None:
        pytest.skip('Go grammar required for recovered token controls')
    return parser.parse(source.encode())


def _declarations(tree):
    return [child for child in tree.root_node.named_children
            if child.type in ('function_declaration', 'method_declaration')]


@pytest.mark.parametrize('header', [
    'func \u037aName()', 'func Name\u037a()',
    'func (r *\u037aReceiver) Name()', 'func (r *Receiver\u037a) Name()',
], ids=['prefix', 'suffix', 'receiver-prefix', 'receiver-suffix'])
def test_shared_header_guard_refuses_recovered_identity(header):
    source = 'package owned\n' + header + '{}\nfunc Clean(){}\n'
    declarations = _declarations(_parse(source))
    assert go_declaration_name(declarations[0], source.encode()) is None
    assert go_declaration_name(declarations[-1], source.encode()) == 'Clean'
    extractor = TreeSitterExtractor('go')
    assert [item.name for item in extractor.extract('owned.go', source)] == ['Clean']


def test_body_error_preserves_truthful_header():
    source = 'package owned\nfunc Caller(){ \u037aTarget() }\n'
    tree = _parse(source)
    assert tree.root_node.has_error
    declaration, = _declarations(tree)
    assert go_declaration_name(declaration, source.encode()) == 'Caller'
    assert [item.name for item in TreeSitterExtractor('go').extract('owned.go', source)] == ['Caller']


def test_supplied_node_cannot_bind_different_captured_bytes():
    source = 'package owned\nfunc Name(){}\n'
    declaration, = _declarations(_parse(source))
    name = declaration.child_by_field_name('name')
    assert go_token_name(name, source.encode()) == 'Name'
    changed = source.replace('Name', 'Else').encode()
    assert go_token_name(name, changed) is None
    assert go_declaration_name(declaration, changed) is None


def test_token_guard_checks_unicode_boundaries_not_just_node_text():
    source = 'package owned\nfunc Caller(){ Name\u037a() }\n'
    tree = _parse(source)
    pending = [tree.root_node]
    fragments = []
    while pending:
        node = pending.pop()
        if node.type == 'identifier' and node.text == b'Name':
            fragments.append(node)
        pending.extend(node.named_children)
    assert fragments, 'control must reach an actual recovered ASCII token'
    assert all(go_token_name(node, source.encode()) is None for node in fragments)


def test_clean_unicode_tokens_keep_exact_spelling():
    source = 'package owned\nfunc Δοκιμή(){}\nfunc Ｎame(){}\n'
    declarations = _declarations(_parse(source))
    names = [go_declaration_name(node, source.encode()) for node in declarations]
    assert names == ['Δοκιμή', 'Ｎame']
    assert names[0] != 'Δοκιμη'
