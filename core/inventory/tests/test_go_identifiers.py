"""Go fallback identifiers retain language spelling and lexical validity."""

import pytest

from core.inventory import build_inventory, extractors
from core.inventory.extractors import GoExtractor, TreeSitterExtractor, _ts_parser_for


_CASES = [
    pytest.param('Δοκιμή', None, 'exported', id='greek-export'),
    pytest.param('δοκιμή', None, None, id='greek-private'),
    pytest.param('处理', None, None, id='chinese'),
    pytest.param('f١', None, None, id='decimal-continuation'),
    pytest.param('ǅelta', None, None, id='titlecase-private'),
    pytest.param('Μέθοδος', '(δ *Δομή) ', 'exported', id='unicode-receiver'),
    pytest.param('_private', None, None, id='underscore'),
    pytest.param('len', None, None, id='shadowed-predeclared'),
]


@pytest.mark.parametrize('name,receiver,visibility', _CASES)
def test_go_fallback_preserves_valid_identifiers(name, receiver, visibility):
    source = 'func ' + (receiver or '') + name + '() {}\n'
    items = GoExtractor().extract('caller.go', source)
    assert len(items) == 1
    assert items[0].name == name
    assert items[0].metadata.visibility == visibility
    assert items[0].metadata.class_name == ('Δομή' if receiver else None)


@pytest.mark.parametrize('source', [
    'func 9bad() {}\n',
    'func ١bad() {}\n',
    'func f²() {}\n',
    'func fⅢ() {}\n',
    'func e\u0301() {}\n',
    'func f\u200d() {}\n',
    'func\u00a0Good() {}\n',
    'func Good\u00a0() {}\n',
    'func (9s *Server) Good() {}\n',
    'func (s *9Server) Good() {}\n',
    'func (if *Server) Good() {}\n',
    'func (s *type) Good() {}\n',
    'func type() {}\n',
], ids=['digit-first', 'unicode-digit-first', 'superscript', 'letter-number',
        'combining-mark', 'joiner', 'non-go-space-before', 'non-go-space-after',
        'invalid-receiver', 'invalid-receiver-type', 'keyword-receiver',
        'keyword-type', 'keyword-name'])
def test_go_fallback_does_not_mint_invalid_identifiers(source):
    assert GoExtractor().extract('caller.go', source) == []


def test_go_fallback_keeps_confusable_spellings_distinct():
    source = 'func K() {}\nfunc K() {}\nfunc Pay() {}\nfunc Рay() {}\n'
    assert [item.name for item in GoExtractor().extract('caller.go', source)] == [
        'K', 'K', 'Pay', 'Рay',
    ]


@pytest.mark.parametrize('name,receiver,visibility', _CASES)
def test_go_fallback_metadata_agrees_with_grammar(name, receiver, visibility):
    if _ts_parser_for('go') is None:
        pytest.skip('Go grammar unavailable')
    source = 'package owned\nfunc ' + (receiver or '') + name + '() {}\n'
    fallback = GoExtractor().extract('caller.go', source)
    parsed = TreeSitterExtractor('go').extract('caller.go', source)
    assert len(fallback) == len(parsed) == 1
    assert fallback[0].name == parsed[0].name == name
    assert fallback[0].metadata.visibility == parsed[0].metadata.visibility == visibility
    assert fallback[0].metadata.class_name == parsed[0].metadata.class_name


def test_unicode_go_inventory_without_optional_grammar(tmp_path, monkeypatch):
    monkeypatch.setattr(extractors, '_TS_AVAILABLE', False)
    root = tmp_path / 'source'
    root.mkdir()
    (root / 'caller.go').write_text('package owned\nfunc Δοκιμή() {}\n')
    result = build_inventory(str(root), str(tmp_path / 'inventory'), parallel=False)
    entry = next(file for file in result['files'] if file['path'] == 'caller.go')
    caller = next(item for item in entry['items'] if item['name'] == 'Δοκιμή')
    assert caller['kind'] == 'function'
    assert caller['metadata']['visibility'] == 'exported'


def test_go_fallback_accepts_language_whitespace():
    source = '\t func\tGood\r() {}\n'
    items = GoExtractor().extract('caller.go', source)
    assert len(items) == 1
    assert items[0].name == 'Good'
