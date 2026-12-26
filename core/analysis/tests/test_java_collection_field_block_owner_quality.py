"""A collection field cannot borrow the block that creates its anonymous owner."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import java_collection_index as collections
from core.analysis import const_fold_java as folder


@pytest.fixture(autouse=True)
def _origin_and_native_parser():
    root = Path(__file__).resolve().parents[3]
    actual = Path(collections.__file__).resolve()
    assert actual == root / 'core/analysis/java_collection_index.py'
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_COLLECTION_OWNER_ROOT', 'ANALYSIS_COLLECTION_OWNER_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial collection owner diagnostics'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]
    assert collections._parser() is not None, 'authentic Java grammar required'
    assert folder._parser() is not None, 'authentic constant index required'


def _index(source, marker='void m() {'):
    tree = collections._parser().parse(source.encode('utf-8'))
    assert not tree.root_node.has_error, 'complete original Java parse required'
    start = source[:source.index(marker)].count('\n') + 1
    end = source[:source.index('// end')].count('\n') + 1
    index = collections.build_local_collection_index(source, (start, end))
    assert index is not None and index.ok
    native = folder.JavaConstIndex(source, (start, end))
    assert native.ok
    row = source[:source.index('String result =')].count('\n') + 1
    rhs = native.rhs_at(row, 'result')
    assert rhs is not None
    assert rhs.start_point[0] == row - 1
    return index, native, rhs


def _fold(index, native, rhs):
    return folder.fold_expr_at(None, rhs, rhs, native,
        conduit_resolver=collections.CollectionFoldResolver(index))


@pytest.mark.parametrize('kind,write,read', [
    ('ArrayList<String>', 'add("fake")', 'get(0)'),
    ('HashMap<String,String>', 'put("k", "fake")', 'get("k")'),
])
def test_anonymous_field_does_not_vouch_inherited_outer_receiver(kind, write, read):
    base_write = write.replace('fake', 'real')
    source = ('import java.util.ArrayList;\nimport java.util.HashMap;\n'
        'class Base {\n ' + kind + ' items = new ' + kind + '();\n'
        ' Base() { items.' + base_write + '; }\n}\n'
        'class C extends Base {\n void m() {\n'
        '  Object box = new Object() {\n   ' + kind + ' items = new ' + kind + '();\n'
        '   { items.' + write + '; }\n  };\n'
        '  String result = items.' + read + ';\n } // end\n}\n')
    index, native, rhs = _index(source)
    assert not index.tracked('items')
    assert index.get_site(rhs.start_point[0] + 1, rhs.start_point[1]) is None
    assert _fold(index, native, rhs) is folder.REFUSE
    # Base owns the real outer receiver; no JVM, constructor or target code
    # executes here. The old index borrowed only the anonymous field's fake.


@pytest.mark.parametrize('owner', ['method', 'constructor', 'lambda', 'anonymous_method'])
def test_owned_local_blocks_keep_their_literal_collection_roundtrip(owner):
    statements = ('ArrayList<String> items = new ArrayList<>();\n'
                  'items.add("local");\nString result = items.get(0);\n')
    if owner == 'method':
        source = 'import java.util.ArrayList;\nclass C { void m() {\n' + statements + '} // end\n}'
        marker = 'void m() {'
    elif owner == 'constructor':
        source = 'import java.util.ArrayList;\nclass C { C() {\n' + statements + '} // end\n}'
        marker = 'C() {'
    elif owner == 'lambda':
        source = ('import java.util.ArrayList;\nclass C { void m() {\n'
            'java.util.function.Supplier<String> task = () -> {\n' + statements + 'return result; };\n} // end\n}')
        marker = 'void m() {'
    else:
        source = ('import java.util.ArrayList;\nclass C { void m() {\n'
            'Object box = new Object() { String inner() {\n' + statements + 'return result; } };\n} // end\n}')
        marker = 'void m() {'
    index, native, rhs = _index(source, marker)
    assert index.tracked('items')
    assert _fold(index, native, rhs) == 'local'


def test_unused_anonymous_field_is_not_reported_as_a_tracked_local():
    source = ('import java.util.ArrayList;\nclass C { void m() {\n'
        'Object box = new Object() { ArrayList<String> items = new ArrayList<>(); };\n'
        'String result = "literal";\n} // end\n}')
    index, native, rhs = _index(source)
    assert not index.tracked('items')
    assert _fold(index, native, rhs) == 'literal'
