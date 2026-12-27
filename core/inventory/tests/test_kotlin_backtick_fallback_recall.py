"""Kotlin-only closed raw backtick declaration fallback capability."""
import pytest
from core.inventory import extractors
from core.inventory.builder import _process_single_file


def _rows(source, mode, tmp_path, monkeypatch, suffix=".kt"):
    monkeypatch.setattr(extractors,"_TS_AVAILABLE",False)
    path=tmp_path/("sample"+suffix)
    if mode=="builder":
        path.write_text(source)
        record=_process_single_file(path,tmp_path,[],skip_generated=False)
        assert record is not None
        return [r for r in record["items"] if r["kind"]=="function"]
    if mode=="factory":
        return [r.to_dict() for r in extractors.extract_functions(str(path),"kotlin",source)]
    return [r.to_dict() for r in extractors.GenericExtractor().extract(str(path),source)]


@pytest.mark.parametrize("mode",["direct","factory","builder"])
@pytest.mark.parametrize("suffix",[".kt",".kts"])
@pytest.mark.parametrize("name",["`when`","`two words`","`x`"])
def test_raw_backtick_declaration_name_physical_row_and_unknown_metadata(name,mode,suffix,tmp_path,monkeypatch):
    header="fun "+name+"(value: Int): Int { return value }"
    source=header+"\nfun ordinary(): Int { return 1 }\n"
    rows=_rows(source,mode,tmp_path,monkeypatch,suffix)
    assert [(r["name"],r["line_start"]) for r in rows]==[(name,1),("ordinary",2)]
    row=rows[0]
    assert row["signature"] is None and row["line_end"] is None
    assert "metadata" not in row
    assert source.split("\n")[row["line_start"]-1]==header
    assert extractors.FunctionInfo.from_dict(row).to_dict()==row


def test_ordinary_comments_quotes_modifiers_and_source_order(tmp_path,monkeypatch):
    source='// fun `ghost`() {}\nval text = "fun `ghost`() {}"\nfun ordinary() {}\nprivate suspend fun `when`(value: Int) { return }\n'
    assert [(r["name"],r["line_start"]) for r in _rows(source,"factory",tmp_path,monkeypatch)]==[("ordinary",3),("`when`",4)]


@pytest.mark.parametrize("source",[
    'val text = """\nfun `ghost`() {}\n"""\n',
    'val text = "dollar $value"\nfun `ghost`() {}\n',
    '/* nested /* comment */\nfun `ghost`() {}\n*/\n',
    'fun `ghost`() {}\nfun caller() { `ghost`() }\n',
    'fun `ghost() {}\n', 'fun `ghost`part() {}\n',
    'fun prefix`ghost`() {}\n', 'fun ``() {}\n',
    'fun `dotted.name`() {}\n', 'fun `slash/name`() {}\n',
    'fun `ghost`<T>() {}\n', 'fun Receiver.`ghost`() {}\n',
    'fun `ghost`(): List<Int> {}\n',
    '#! unknown\nfun `ghost`() {}\n',
    r'// \u000a source'+'\nfun `ghost`() {}\n',
])
def test_unsupported_or_partial_context_gains_no_new_raw_name(source,tmp_path,monkeypatch):
    assert not any("`" in r["name"] for r in _rows(source,"direct",tmp_path,monkeypatch))


def test_caps_decline_only_new_route_and_non_kotlin_paths_unchanged(tmp_path,monkeypatch):
    source="// "+"x"*65536+"\nfun `when`() {}\nfun ordinary() {}\n"
    assert [r["name"] for r in _rows(source,"direct",tmp_path,monkeypatch)]==["ordinary"]
    source="fun `when`() {}\nfun ordinary() {}\n"
    assert [r["name"] for r in _rows(source,"direct",tmp_path,monkeypatch,".inc")]==["ordinary"]
    assert [r["name"] for r in _rows(source,"direct",tmp_path,monkeypatch,".cs")]==["ordinary"]


def test_escaped_name_does_not_replace_distinct_ordinary_raw_name(tmp_path,monkeypatch):
    source="fun `ordinary`() {}\nfun ordinary() {}\n"
    assert [(r["name"],r["line_start"]) for r in _rows(source,"factory",tmp_path,monkeypatch)]==[("`ordinary`",1),("ordinary",2)]
