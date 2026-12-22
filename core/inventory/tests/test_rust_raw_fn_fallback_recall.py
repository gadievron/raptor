"""Closed Rust raw-identifier declaration fallback; no target execution."""
import pytest
from core.inventory import extractors
from core.inventory.builder import _process_single_file


def _rows(source, mode, tmp_path, monkeypatch, suffix=".rs"):
    monkeypatch.setattr(extractors,"_TS_AVAILABLE",False)
    path=tmp_path/("sample"+suffix)
    if mode=="builder":
        path.write_text(source)
        record=_process_single_file(path,tmp_path,[],skip_generated=False)
        assert record is not None
        return [r for r in record["items"] if r["kind"]=="function"]
    if mode=="factory":
        return [r.to_dict() for r in extractors.extract_functions(str(path),"rust",source)]
    return [r.to_dict() for r in extractors.GenericExtractor().extract(str(path),source)]


@pytest.mark.parametrize("mode",["direct","factory","builder"])
@pytest.mark.parametrize("name",["r#type","r#match","r#async"])
def test_raw_rust_declaration_keeps_raw_name_and_physical_header(name,mode,tmp_path,monkeypatch):
    header="pub fn "+name+"(value: i32) -> i32 { value }"
    source=header+"\nfn ordinary() {}\n"
    rows=_rows(source,mode,tmp_path,monkeypatch)
    assert [(r["name"],r["line_start"]) for r in rows]==[(name,1),("ordinary",2)]
    row=rows[0]
    assert row["signature"] is None and row["line_end"] is None
    assert "metadata" not in row
    assert source.split("\n")[row["line_start"]-1]==header
    assert extractors.FunctionInfo.from_dict(row).to_dict()==row


def test_line_comment_noncode_never_becomes_raw_function(tmp_path,monkeypatch):
    source="// fn r#ghost() {}\nfn r#type() {} // trailing comment\nfn ordinary() {}\n"
    assert [(r["name"],r["line_start"]) for r in _rows(source,"factory",tmp_path,monkeypatch)]==[("r#type",2),("ordinary",3)]


@pytest.mark.parametrize("name",["r#self","r#Self","r#super","r#crate","r#_","r#1type","r##type","r#type.more","r#typeα"])
def test_forbidden_or_partial_raw_identifiers_do_not_gain_authority(name,tmp_path,monkeypatch):
    source="fn "+name+"() {}\nfn ordinary() {}\n"
    assert not any("#" in r["name"] for r in _rows(source,"direct",tmp_path,monkeypatch))


@pytest.mark.parametrize("source",[
    'let text = "fn r#ghost() {}";\n',
    'let text = r"fn r#ghost() {}";\n',
    'let text = r###"\nfn r#ghost() {}\n"###;\n',
    "let value = 'x';\nfn r#ghost() {}\n",
    "fn ordinary<'a>(value: &'a str) {}\nfn r#ghost() {}\n",
    "/* outer /* nested */\nfn r#ghost() {}\n*/\n",
    "#[test]\nfn r#ghost() {}\n",
    "fn r#ghost() {}\nfn caller() { r#ghost(); }\n",
    r"// \u0061 unknown"+"\nfn r#ghost() {}\n",
])
def test_unsupported_lexical_or_hash_context_declines_only_new_route(source,tmp_path,monkeypatch):
    assert not any("#" in r["name"] for r in _rows(source,"direct",tmp_path,monkeypatch))


@pytest.mark.parametrize("header",[
    "fn r#type<T>() {}", "fn r#type(value: &i32) {}", "fn r#type(value: i32) where T: Copy {}",
    "fn r#type();", "pub(crate) fn r#type() {}", "fn r#type(value = 1) {}",
])
def test_unsupported_header_is_not_a_raw_definition(header,tmp_path,monkeypatch):
    assert not any("#" in r["name"] for r in _rows(header,"direct",tmp_path,monkeypatch))


def test_async_zero_params_and_ordinary_name_remain_distinct_raw_rows(tmp_path,monkeypatch):
    source="async fn r#type() {}\nfn type_name() {}\n"
    assert [(r["name"],r["line_start"]) for r in _rows(source,"factory",tmp_path,monkeypatch)]==[("r#type",1),("type_name",2)]


def test_caps_and_other_extensions_preserve_legacy_ordinary_rows(tmp_path,monkeypatch):
    source="// "+"x"*65536+"\nfn r#type() {}\nfn ordinary() {}\n"
    assert [r["name"] for r in _rows(source,"direct",tmp_path,monkeypatch)]==["ordinary"]
    source="fn r#type() {}\nfn ordinary() {}\n"
    assert [r["name"] for r in _rows(source,"direct",tmp_path,monkeypatch,".inc")]==["ordinary"]


@pytest.mark.parametrize("mode",["direct","factory","builder"])
@pytest.mark.parametrize("macro_source",[
    "macro_rules! sample {\n () => {\n fn r#ghost() {}\n };\n}\n",
    "sample! {\n fn r#ghost() {}\n}\n",
    "macro_rules! sample {\n () => {\n fn r#type() {}\n };\n}\nfn r#type() {}\n",
])
def test_macro_token_trees_do_not_gain_raw_declaration_authority(macro_source,mode,tmp_path,monkeypatch):
    source=macro_source+"fn ordinary() {}\n"
    rows=_rows(source,mode,tmp_path,monkeypatch)
    assert not any("#" in r["name"] for r in rows)
    assert any(r["name"]=="ordinary" for r in rows)


def test_code_bang_and_macro_keyword_decline_only_new_route(tmp_path,monkeypatch):
    for prefix in ("fn check() { let value = !true; }\n", "macro sample() {}\n"):
        rows=_rows(prefix+"fn r#type() {}\nfn ordinary() {}\n","direct",tmp_path,monkeypatch)
        assert not any("#" in r["name"] for r in rows)
        assert any(r["name"]=="ordinary" for r in rows)


def test_macro_markers_in_line_comment_do_not_poison_closed_real_declaration(tmp_path,monkeypatch):
    source="// macro_rules! not code\nfn r#type(value: i32) -> i32 {\n let next = value + 1;\n next\n}\nfn ordinary() {}\n"
    assert [(r["name"],r["line_start"]) for r in _rows(source,"factory",tmp_path,monkeypatch)]==[("r#type",2),("ordinary",6)]
