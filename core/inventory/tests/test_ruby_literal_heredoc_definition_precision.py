"""One proved single-quoted Ruby heredoc cannot define physical methods."""
from pathlib import Path
import pytest
from core.inventory import extractors
from core.inventory.builder import _process_single_file


@pytest.fixture(autouse=True)
def _original_fallback(monkeypatch):
    root = Path(__file__).resolve().parents[3]
    assert Path(extractors.__file__).resolve() == root/'core/inventory/extractors.py'
    monkeypatch.setattr(extractors, '_TS_AVAILABLE', False)


def _rows(source, mode, tmp_path):
    path = tmp_path/'sample.rb'
    if mode == 'builder':
        path.write_text(source, encoding='utf-8')
        record = _process_single_file(path, tmp_path, [], skip_generated=False)
        assert record is not None and record['language'] == 'ruby'
        assert path.read_bytes() == source.encode('utf-8')
        return [row for row in record['items'] if row['kind'] == 'function']
    if mode == 'factory':
        return [row.to_dict() for row in extractors.extract_functions(str(path),'ruby',source)]
    return [row.to_dict() for row in extractors.RubyExtractor().extract(str(path),source)]


@pytest.mark.parametrize('mode',['direct','factory','builder'])
@pytest.mark.parametrize('literal_name',['ghost','real'])
def test_literal_method_is_not_definition_and_cannot_take_real_seen_name(mode,literal_name,tmp_path):
    source="note = <<'TEXT'\ndef "+literal_name+'\nend\nTEXT\ndef real\n return 1\nend\n'
    rows=_rows(source,mode,tmp_path)
    assert [(row['name'],row['line_start']) for row in rows]==[('real',5)]
    row=rows[0]
    assert row['signature']=='def real' and row['line_end'] is None
    assert row.get('metadata') is None and 'span_hash' not in row
    assert extractors.FunctionInfo.from_dict(row).to_dict()==row
    assert source.split('\n')[row['line_start']-1]=='def real'


@pytest.mark.parametrize('mode',['direct','factory','builder'])
def test_physical_crlf_comments_before_after_and_literal_content(mode,tmp_path):
    source="def before\r\nend\r\n  note = <<'DOC' # explicit literal\r\n# def fake\r\ndef ghost\r\n'quoted' / %q{ } << OTHER\r\nend\r\nDOC\r\ndef self.real!\r\nend\r\n"
    rows=_rows(source,mode,tmp_path)
    assert [(row['name'],row['line_start']) for row in rows]==[('before',1),('real!',9)]
    assert all(row['line_end'] is None for row in rows)


@pytest.mark.parametrize('prefix',[
    'text="unknown"\n','text=`unknown`\n','text=/pattern/\n','text=%q{unknown}\n',
    '=begin\nunknown\n=end\n','text=<<OTHER\nOTHER\n','text=é\n',
    "other = <<'OTHER'\nOTHER\n",'# harmless\n__END__\n',
])
def test_unknown_source_preserves_entire_legacy_observations(prefix,tmp_path):
    source=prefix+"note = <<'TEXT'\ndef ghost\nend\nTEXT\ndef real\nend\n"
    rows=_rows(source,'factory',tmp_path)
    if prefix == '# harmless\n__END__\n':
        assert rows == []  # Existing proved data boundary remains authoritative.
    else:
        assert 'ghost' in [row['name'] for row in rows]
        assert 'real' in [row['name'] for row in rows]


@pytest.mark.parametrize('opener,close',[
    ("note = <<'TEXT'",' TEXT'),("note = <<'TEXT'",'TEXT # tail'),
    ("note = <<-'TEXT'",'TEXT'),("note = <<~'TEXT'",'TEXT'),
    ('note = <<"TEXT"','TEXT'),("note = <<'TEXT'; other",'TEXT'),
])
def test_nonexact_opener_or_terminator_does_not_make_partial_filter(opener,close,tmp_path):
    source=opener+'\ndef ghost\nend\n'+close+'\ndef real\nend\n'
    names=[row['name'] for row in _rows(source,'factory',tmp_path)]
    assert 'ghost' in names and 'real' in names


def test_no_partial_filter_source_caps_and_old_operator_receiver_contract(tmp_path):
    source="note = <<'TEXT'\ndef ghost\nend\n"
    assert [row['name'] for row in _rows(source,'factory',tmp_path)]==['ghost']
    source='//'+'x'*65536+"\nnote = <<'TEXT'\ndef ghost\nend\nTEXT\n"
    assert 'ghost' in [row['name'] for row in _rows(source,'factory',tmp_path)]
    source="note = <<'TEXT'\ndef ghost\nend\nTEXT\ndef +(other)\nend\ndef other.real\nend\ndef real\nend\n"
    # Original operator route still sees the original quote/heredoc source;
    # filtering named-method lines cannot authorize a new operator row.
    assert [(row['name'],row['line_start']) for row in _rows(source,'factory',tmp_path)]==[('real',9)]
    assert [row['name'] for row in _rows('def real\nend\n','factory',tmp_path)]==['real']
