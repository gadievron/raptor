"""Complete PHP keyword tokens cannot swallow distinct identifier calls."""
from copy import deepcopy
import pytest
from core.inventory.builder import _process_single_file
from core.inventory.script_handler import (
    _php_interstitial_is_handler, stamp_script_handler_items,
    script_handler_stamp, _interstitial_is_handler,
)

_KEYWORDS=("include","include_once","require","require_once","use","declare")


def _main(name):
    return "<?php\ninclude 'library.php';\n"+name+"('a.php');\n"


def _defined_library(name):
    # Inert public source only: never load/run PHP. The non-ASCII character
    # is part of this actual function token, not whitespace/keyword syntax.
    return "<?php\nfunction "+name+"($value) { echo $value; }\n"


@pytest.mark.parametrize("keyword",_KEYWORDS)
@pytest.mark.parametrize("continuation",["\u00a0","\x85"])
def test_distinct_nonascii_identifier_call_is_handler_not_keyword_wiring(keyword,continuation):
    name=keyword+continuation
    assert name+"($value)" in _defined_library(name)
    source=_main(name)
    assert source.split("\n")[2]==name+"('a.php');"
    assert _php_interstitial_is_handler(source) is True
    item={"kind":"interstitial","name":"interstitial:3-3","line_start":3,"line_end":3}
    assert stamp_script_handler_items([item],"php",source) is True
    assert script_handler_stamp(item) is True
    assert (item["line_start"],item["line_end"])==(3,3)


@pytest.mark.parametrize("keyword",_KEYWORDS)
def test_original_builder_stamps_complete_source_span_and_heals_existing_false_stamp(keyword,tmp_path):
    name=keyword+"\u00a0"
    library=_defined_library(name);(tmp_path/"library.php").write_text(library,encoding="utf-8")
    path=tmp_path/"main.php";source=_main(name);path.write_text(source,encoding="utf-8")
    record=_process_single_file(path,tmp_path,[],skip_generated=False)
    assert record is not None and record["language"]=="php"
    spans=[row for row in record["items"] if row.get("kind")=="interstitial" and row.get("line_start")==1 and row.get("line_end")==3]
    assert len(spans)==1 and script_handler_stamp(spans[0]) is True
    assert isinstance(spans[0].get("span_hash"),str) and len(spans[0]["span_hash"])==12
    assert source.split("\n")[spans[0]["line_end"]-1]==name+"('a.php');"
    old=deepcopy(record)
    for row in old["items"]:
        if row.get("kind")=="interstitial":row["script_handler"]=False
    reused=_process_single_file(path,tmp_path,[],skip_generated=False,old_files={"main.php":old})
    assert reused is not None
    repaired=[row for row in reused["items"] if row.get("kind")=="interstitial" and row.get("line_start")==1 and row.get("line_end")==3]
    assert len(repaired)==1 and script_handler_stamp(repaired[0]) is True
    assert path.read_text(encoding="utf-8")==source
    assert (tmp_path/"library.php").read_text(encoding="utf-8")==library


@pytest.mark.parametrize("statement",[
    "include 'library.php';", "include_once('library.php');",
    "require 'library.php';", "require_once('library.php');",
    "use Vendor\\Thing;", "use Vendor\\{One,Two};",
    "declare(strict_types=1);", "global $value, $other;",
    "namespace App;", "namespace App { use Vendor\\Thing;",
])
def test_genuine_ascii_keyword_wiring_and_namespace_controls_unchanged(statement):
    assert _php_interstitial_is_handler("<?php\n"+statement+"\n") is False


@pytest.mark.parametrize("name",["includeMore","require_once_extra","useValue","declareMore","namespaceCall"])
def test_existing_ascii_identifier_prefix_calls_remain_handler_code(name):
    assert _php_interstitial_is_handler(_main(name)) is True


@pytest.mark.parametrize("source",[
    "<?php\ninclude $_GET['page'];\n", "<?php\nuse\u00a0('x');\n",
    "<?php\nnamespace App { echo $_GET['q'];\n",
    "<?php\ninclude 'x'; // comment ?>output\n",
    "<?php\n/* use fake */ echo 'include';\n",
])
def test_dynamic_output_and_namespace_body_remain_inclusion_biased(source):
    assert _php_interstitial_is_handler(source) is True


def test_comments_and_literal_keyword_bytes_do_not_create_handler_logic():
    source="<?php\n// include\u00a0('x');\n/* use\u00a0('x'); */\ninclude 'include\u00a0.php';\n"
    assert _php_interstitial_is_handler(source) is False


def test_other_language_and_span_coordinates_unchanged():
    source=_main("include\u00a0")
    item={"kind":"interstitial","name":"interstitial:3-3","line_start":3,"line_end":3}
    assert _interstitial_is_handler("python",source) is False
    assert stamp_script_handler_items([item],"python",source) is False
    assert "script_handler" not in item
    assert (item["line_start"],item["line_end"])==(3,3)


@pytest.mark.parametrize("prefix",["\u00a0","\x85"])
@pytest.mark.parametrize("keyword",["include","use","declare"])
@pytest.mark.parametrize("context",["line","after_tag","after_comment","after_semicolon","namespace_body"])
def test_identifier_prefix_is_not_unicode_whitespace(prefix,keyword,context):
    name=prefix+keyword
    call=name+"('a.php');"
    head="<?php\ninclude 'library.php';\n"
    source={
        "line":head+call+"\n",
        "after_tag":"<?php include 'library.php'; ?><?php "+call+"\n",
        "after_comment":head+"/* closed */ "+call+"\n",
        "after_semicolon":"<?php include 'library.php'; "+call+"\n",
        "namespace_body":"<?php namespace { include 'library.php'; "+call+" }\n",
    }[context]
    assert name+"($value)" in _defined_library(name)
    assert _php_interstitial_is_handler(source) is True
    item={"kind":"interstitial","line_start":1,"line_end":len(source.split("\n"))-1}
    assert stamp_script_handler_items([item],"php",source) is True
    assert script_handler_stamp(item) is True


@pytest.mark.parametrize("prefix",["\u00a0","\x85"])
def test_original_builder_identifier_prefix_and_physical_call_row(prefix,tmp_path):
    name=prefix+"include";source=_main(name);library=_defined_library(name)
    (tmp_path/"library.php").write_text(library,encoding="utf-8")
    path=tmp_path/"main.php";path.write_text(source,encoding="utf-8")
    record=_process_single_file(path,tmp_path,[],skip_generated=False)
    assert record is not None and record["language"]=="php"
    rows=[row for row in record["items"] if row.get("kind")=="interstitial" and row.get("line_start")==1 and row.get("line_end")==3]
    assert len(rows)==1 and script_handler_stamp(rows[0]) is True
    assert source.split("\n")[2]==name+"('a.php');"
    assert path.read_text(encoding="utf-8")==source
    assert (tmp_path/"library.php").read_text(encoding="utf-8")==library


@pytest.mark.parametrize("name",["\u00a0","\x85"])
@pytest.mark.parametrize("argument",["{name}('a.php')","({name}('a.php'))","'prefix'.{name}('a.php')"])
def test_include_argument_keeps_highbyte_callable_token_dynamic(name,argument):
    from core.inventory.script_handler import _classify_include_argument
    expression=argument.format(name=name)
    assert name+"($value)" in _defined_library(name)
    assert _classify_include_argument(expression).shape=="dynamic"
    assert _php_interstitial_is_handler("<?php\ninclude "+expression+";\n") is True


def test_original_builder_dynamic_include_argument_is_handler(tmp_path):
    name="\u00a0";library=_defined_library(name)
    (tmp_path/"library.php").write_text(library,encoding="utf-8")
    source="<?php\ninclude 'library.php';\ninclude "+name+"('a.php');\n"
    path=tmp_path/"main.php";path.write_text(source,encoding="utf-8")
    record=_process_single_file(path,tmp_path,[],skip_generated=False)
    assert record is not None
    rows=[row for row in record["items"] if row.get("kind")=="interstitial" and row.get("line_start")==1 and row.get("line_end")==3]
    assert len(rows)==1 and script_handler_stamp(rows[0]) is True
    assert path.read_text(encoding="utf-8")==source


@pytest.mark.parametrize("char",["\u00a0","\x85"])
def test_quoted_literal_data_is_not_trimmed_or_excluded(char):
    from core.inventory.script_handler import _classify_include_argument
    value=char+"path"+char
    result=_classify_include_argument(" ('"+value+"') ")
    assert result.shape=="literal" and result.literal_tail==value
    if char=="\u00a0":
        assert _php_interstitial_is_handler("<?php include '"+value+"';\n") is False


def test_historical_display_split_inclusion_bias_is_preserved():
    # This is deliberately extra review evidence, not a claim that code after
    # FF/NEL inside a PHP line comment executes. Preserve the old policy.
    assert _php_interstitial_is_handler("<?php\n// note\fdispatch();\n") is True
    assert _php_interstitial_is_handler("<?php\n// note\x85dispatch();\n") is True
    assert _php_interstitial_is_handler("<?php\n/* note\x85include('a'); */\ninclude 'library.php';\n") is False
