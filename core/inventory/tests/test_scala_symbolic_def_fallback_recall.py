"""Closed Scala symbolic def-name fallback; no target Scala execution."""
import pytest
from core.inventory import extractors
from core.inventory.builder import _process_single_file


def _rows(source,mode,tmp_path,monkeypatch,suffix=".scala"):
    monkeypatch.setattr(extractors,"_TS_AVAILABLE",False)
    path=tmp_path/("sample"+suffix)
    if mode=="builder":
        path.write_text(source)
        record=_process_single_file(path,tmp_path,[],skip_generated=False)
        assert record is not None
        return [r for r in record["items"] if r["kind"]=="function"]
    if mode=="factory":
        return [r.to_dict() for r in extractors.extract_functions(str(path),"scala",source)]
    return [r.to_dict() for r in extractors.GenericExtractor().extract(str(path),source)]


@pytest.mark.parametrize("mode",["direct","factory","builder"])
@pytest.mark.parametrize("name",["+","++","==","::"])
def test_symbolic_def_keeps_raw_name_and_physical_header(name,mode,tmp_path,monkeypatch):
    header=" def "+name+"(other: Vec): Vec = this"
    source="class Vec {\n"+header+"\n def ordinary(): Vec = this\n}\n"
    rows=_rows(source,mode,tmp_path,monkeypatch)
    assert [(r["name"],r["line_start"]) for r in rows]==[(name,2),("ordinary",3)]
    row=rows[0]
    assert row["signature"] is None and row["line_end"] is None
    assert "metadata" not in row
    assert source.split("\n")[row["line_start"]-1]==header
    if mode=="builder":
        # Original stamping requires an integer end >= start. This raw
        # fallback has unknown end, so no complete span hash is fabricated.
        assert "span_hash" not in row
    assert extractors.FunctionInfo.from_dict(row).to_dict()==row


def test_line_comment_def_is_noncode_and_real_definition_retains_order(tmp_path,monkeypatch):
    source="// def +(other: Vec): Vec = this\nclass Vec {\n private def +(other: Vec): Vec = this // valid\n def ordinary(): Vec = this\n}\n"
    assert [(r["name"],r["line_start"]) for r in _rows(source,"factory",tmp_path,monkeypatch)]==[("+",3),("ordinary",4)]


@pytest.mark.parametrize("source",[
    'val text = "def +(other: Vec): Vec = this"\n',
    'val text = """\ndef +(other: Vec): Vec = this\n"""\n',
    'val text = s"value $name"\ndef +(other: Vec): Vec = this\n',
    "/* outer /* nested */\ndef +(other: Vec): Vec = this\n*/\n",
    "val text = <node>\ndef +(other: Vec): Vec = this\n</node>\n",
    "val symbol = 'token\ndef +(other: Vec): Vec = this\n",
    "def `word`() = 1\ndef +(other: Vec): Vec = this\n",
    r"// \u0061 unknown"+"\ndef +(other: Vec): Vec = this\n",
])
def test_unsupported_lexical_context_gains_no_symbolic_definition(source,tmp_path,monkeypatch):
    assert not any(r["name"]=="+" for r in _rows(source,"direct",tmp_path,monkeypatch))


@pytest.mark.parametrize("name",[":","=","=>",">:","+word","word+","+/","+α","+"*17])
def test_reserved_partial_or_outside_symbol_domain_is_not_a_shorter_alias(name,tmp_path,monkeypatch):
    source="def "+name+"(other: Vec): Vec = this\n"
    assert not any(r["name"]==name or r["name"]=="+" for r in _rows(source,"direct",tmp_path,monkeypatch))


@pytest.mark.parametrize("header",[
    "def +(other: Vec): Vec", "def +[T](other: T): T = other",
    "def +(other: Vec = this): Vec = this", "def +(other: List[Vec]): Vec = this",
    "def this(other: Vec) = this()", "val result = left + right",
    "def +(other: Vec): Vec = // absent body",
])
def test_unknown_generic_type_default_constructor_or_no_body_header_is_not_new_symbolic_row(header,tmp_path,monkeypatch):
    assert not any(r["name"]=="+" for r in _rows(header,"direct",tmp_path,monkeypatch))


def test_repeated_symbolic_name_preserves_first_raw_fallback_seen_choice(tmp_path,monkeypatch):
    source="class Vec {\n def +(other: Vec): Vec = this\n def +(other: Other): Vec = this\n def ordinary(): Vec = this\n}\n"
    assert [(r["name"],r["line_start"]) for r in _rows(source,"factory",tmp_path,monkeypatch)]==[("+",2),("ordinary",4)]


def test_caps_otherextensions_and_ordinary_legacy_behavior(tmp_path,monkeypatch):
    source="// "+"x"*65536+"\ndef +(other: Vec): Vec = this\ndef ordinary(): Vec = this\n"
    assert [r["name"] for r in _rows(source,"direct",tmp_path,monkeypatch)]==["ordinary"]
    source="def +(other: Vec): Vec = this\ndef ordinary(): Vec = this\n"
    for suffix in (".inc",".sc",".kt"):
        assert [r["name"] for r in _rows(source,"direct",tmp_path,monkeypatch,suffix)]==["ordinary"]
