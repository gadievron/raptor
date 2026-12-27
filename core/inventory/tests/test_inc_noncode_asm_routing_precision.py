"""Noncode assembler directives cannot override authentic C .inc evidence."""
import hashlib
from pathlib import Path
import pytest
from core.inventory import extractors, languages
from core.inventory.builder import _process_single_file


@pytest.fixture(autouse=True)
def _real_fallback_and_origin(monkeypatch):
    root=Path(__file__).resolve().parents[3]
    assert Path(languages.__file__).resolve()==root/"core/inventory/languages.py"
    # Select the actual existing C regex fallback, no substituted extractor.
    # No native C/C++/assembler parser or target compilation is qualification.
    monkeypatch.setattr(extractors,"_TS_AVAILABLE",False)


def _source(marker=".text"):
    return "/*\n"+marker+"\n*/\n#define VALUE 1\nint actual(void) {\n return VALUE;\n}\n"


@pytest.mark.parametrize("marker",[".text",".data",".macro save","%macro save 1"])
def test_refine_requires_asm_signal_code_origin_before_overriding_c(marker):
    source=_source(marker)
    assert languages.detect_language("sample.inc")=="inc"
    assert languages.refine_language("inc","sample.inc",source)=="c"
    rows=extractors.extract_functions("sample.inc",languages.refine_language("inc","sample.inc",source),source)
    functions=[row for row in rows if row.kind=="function"]
    assert [(row.name,row.line_start,row.line_end) for row in functions]==[("actual",5,7)]
    assert source.split("\n")[4:7]==["int actual(void) {"," return VALUE;","}"]


def test_original_builder_retains_actual_c_function_and_exact_file_span(tmp_path):
    source=_source();path=tmp_path/"sample.inc";path.write_text(source,encoding="utf-8")
    record=_process_single_file(path,tmp_path,[],skip_generated=False)
    assert record is not None and record["language"]=="c"
    assert record["sha256"]==hashlib.sha256(source.encode()).hexdigest()
    functions=[row for row in record["items"] if row["kind"]=="function"]
    assert len(functions)==1
    row=functions[0]
    assert (row["name"],row["line_start"],row["line_end"])==("actual",5,7)
    assert isinstance(row.get("span_hash"),str) and len(row["span_hash"])==12
    assert path.read_text(encoding="utf-8")==source


@pytest.mark.parametrize("source",[
    ".text\n.globl actual\nactual:\n ret\n",
    "#define REG eax\n.text\nactual:\n ret\n",
    "/* #define VALUE 1 */\n.text\nactual:\n ret\n",
    "/*\n.text\n*/\njust text\n",
])
def test_real_asm_mixed_priority_or_absent_c_evidence_stays_legacy_asm(source):
    assert languages.refine_language("inc","sample.inc",source)=="asm"


@pytest.mark.parametrize("extra",[
    "\\\n", "??/\n", 'const char *text=R"(raw)";\n',
    "/* unclosed\n", 'const char *text="unclosed\n',
    "/* nested /* uncertain */\n", "// nonascii é\n", "// bare\rbreak\n",
])
def test_unproved_translation_or_incomplete_lexical_context_preserves_legacy_route(extra):
    source=_source()+extra
    assert languages.refine_language("inc","sample.inc",source)=="asm"


def test_truncated_head_is_not_a_complete_source_proof():
    source=_source()+" "*16384
    assert languages.refine_language("inc","sample.inc",source)=="asm"


def test_closed_quotes_comments_and_c_evidence_keep_offsets():
    source=_source()+"// quote inside comment: \" ignored\n"+'const char *header=".text";\n'
    assert languages.refine_language("inc","sample.INC",source)=="c"


def test_plain_c_asm_php_and_other_suffix_precedence_is_unchanged():
    assert languages.refine_language("inc","sample.inc","#define VALUE 1\n")=="c"
    assert languages.refine_language("inc","sample.inc","int actual(void) { return 1; }\n")=="c"
    assert languages.refine_language("inc","sample.inc",".macro save\n.endm\n")=="asm"
    assert languages.refine_language("inc","sample.inc","<?php\n.text\n")=="php"
    assert languages.refine_language("inc","sample.inc","just text\n")=="inc"
    assert languages.refine_language("c","sample.h",_source())=="c"
    assert languages.refine_language("python","sample.py",_source())=="python"


@pytest.mark.parametrize("tail",['"prefix" #define NOT_A_RAW_C_MARKER 1\n','"prefix" int invented(void) { return 1; }\n'])
def test_masking_a_prefix_cannot_manufacture_authentic_c_marker(tail):
    # No raw code-context C marker: one lives in the comment and another
    # could appear only after quoted-prefix blanking. This is unknown source,
    # not a new clean-language or valid-C causal witness.
    source="/*\n.text\n#define COMMENT_ONLY 1\n*/\n"+tail
    assert languages.refine_language("inc","sample.inc",source)=="asm"


@pytest.mark.parametrize("directive",[".p2align 4",".byte 1",'.ascii "text"',"db 1"])
def test_preprocessor_plus_unknown_assembler_directive_is_not_c_function_evidence(directive):
    source="/*\n.text\n*/\n#define VALUE 1\n"+directive+"\n"
    assert languages.refine_language("inc","sample.inc",source)=="asm"


def test_assembler_macro_tokens_cannot_supply_a_fake_c_function():
    source="/*\n.text\n*/\n#define VALUE 1\n%imacro example 0\nint actual(void) { return VALUE; }\n%endmacro\n"
    assert languages.refine_language("inc","sample.inc",source)=="asm"


def test_function_cue_must_have_complete_file_scope_body():
    source="/*\n.text\n*/\n#define VALUE 1\nint actual(void) {\n return VALUE;\n"
    assert languages.refine_language("inc","sample.inc",source)=="asm"
    source="/*\n.text\n*/\n#define VALUE 1\nclass C { int actual(void) { return VALUE; } };\n"
    assert languages.refine_language("inc","sample.inc",source)=="asm"


def test_real_c_function_without_preprocessor_cue_still_proves_the_override():
    source="/*\n.text\n*/\nint actual(void) {\n return 1;\n}\n"
    assert languages.refine_language("inc","sample.inc",source)=="c"
    rows=extractors.extract_functions("sample.inc","c",source)
    assert [(row.name,row.line_start,row.line_end) for row in rows if row.kind=="function"]==[("actual",4,6)]
    assert source.split("\n")[3:6]==["int actual(void) {"," return 1;","}"]
