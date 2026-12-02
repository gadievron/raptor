"""Go declaration identity remains unavailable across header parse errors."""

import pytest

from core.inventory import build_inventory
from core.inventory.extractors import TreeSitterExtractor, _ts_parser_for


@pytest.fixture
def go_extractor():
    if _ts_parser_for('go') is None:
        pytest.skip('Go grammar unavailable')
    return TreeSitterExtractor('go')


@pytest.mark.parametrize('header', [
    'func \u037aName()',
    'func Name\u037a()',
    'func (r *\u037aReceiver) Name()',
], ids=['name-prefix', 'name-suffix', 'receiver-prefix'])
def test_go_error_header_does_not_emit_a_partial_name(go_extractor, header):
    source = 'package owned\n' + header + ' {}\nfunc Clean() {}\n'
    cache = {}
    items = go_extractor.extract('owned.go', source, _tree_cache=cache)
    assert [item.name for item in items] == ['Clean']
    assert cache['tree'].root_node.has_error
    with pytest.raises(RuntimeError, match='Named function span was refused'):
        go_extractor.extract('owned.go', source, raise_on_error=True)


def test_go_body_error_retains_truthful_declaration_and_error_tree(go_extractor):
    source = 'package owned\nfunc Caller() { \u037aTarget() }\n'
    cache = {}
    items = go_extractor.extract('owned.go', source, _tree_cache=cache)
    assert [item.name for item in items] == ['Caller']
    assert cache['tree'].root_node.has_error


def test_go_refused_header_remains_inventory_residue(go_extractor, tmp_path):
    source = 'package owned\nfunc \u037aName() {}\nfunc Clean() {}\n'
    root = tmp_path / 'target'
    root.mkdir()
    (root / 'owned.go').write_text(source)
    result = build_inventory(str(root), str(tmp_path / 'inventory'), parallel=False)
    items = next(entry['items'] for entry in result['files'] if entry['path'] == 'owned.go')
    assert not any(item['kind'] == 'function' and item['name'] == 'Name' for item in items)
    assert any(item['kind'] == 'interstitial' and item['line_start'] <= 2 <= item['line_end']
               for item in items)
