"""Objective-C headers remain bounded review context, not selector authority."""
from copy import deepcopy

import pytest

from core.audit.context import _extract_metadata, format_context_for_prompt
from core.inventory import build_inventory, save_checklist
from core.inventory.extractors import FunctionInfo, ObjCExtractor, extract_items

pytestmark = pytest.mark.fresh_process(whole_file=True)

_SHARED_PREFIX = (
    "- (void)load:(int)value\n"
    "         from:(int)source\n"
    "{\n}\n"
    "- (void)load:(int)value\n"
    "         with:(int)option\n"
    "{\n}\n"
)


def _checklist(source):
    return {"files": [{"path": "owned.m", "language": "objc", "items": [
        fn.to_dict() for fn in ObjCExtractor().extract("owned.m", source)
    ]}]}


def test_multiline_selector_components_reach_occurrence_specific_review_context():
    checklist = _checklist(_SHARED_PREFIX)
    first = _extract_metadata(checklist, "owned.m", "load", 1)
    second = _extract_metadata(checklist, "owned.m", "load", 5)
    assert first["signature"] == "- (void)load:(int)value\n         from:(int)source"
    assert second["signature"] == "- (void)load:(int)value\n         with:(int)option"
    assert _extract_metadata(checklist, "owned.m", "load") == {}
    for metadata, expected, absent, line in ((first, "from:", "with:", 1),
                                              (second, "with:", "from:", 5)):
        prompt = format_context_for_prompt({
            "file": "owned.m", "function": "load", "line_start": line,
            "language": "objc", "source": "- (void)load:(int)value {}",
            "metadata": metadata,
        })
        signature_line, = [part for part in prompt.splitlines() if part.startswith("**Signature:**")]
        assert expected in signature_line and absent not in signature_line


def test_class_and_instance_headers_keep_their_distinct_signs_and_spans():
    functions = ObjCExtractor().extract("owned.m", "+ (id)shared\n{\n}\n- (id)shared\n{\n}\n")
    assert [(fn.name, fn.line_start, fn.line_end, fn.signature) for fn in functions] == [
        ("shared", 1, 3, "+ (id)shared"), ("shared", 4, 6, "- (id)shared")]


def test_declarations_and_literal_headers_do_not_supply_signature_context():
    source = (
        "@interface A\n- (void)declared:(int)x\n from:(int)y;\n@end\n"
        "/*\n- (void)phantom:(int)x\n from:(int)y {}\n*/\n"
        "- (void)real:(int)x\n from:(int)y\n{\n const char *s = \"- (void)phantom { }\";\n}\n"
    )
    fn, = ObjCExtractor().extract("owned.m", source)
    assert fn.name == "real"
    assert fn.signature == "- (void)real:(int)x\n from:(int)y"
    assert (fn.line_start, fn.line_end) == (9, 13)


def test_long_raw_header_is_bounded_and_explicitly_truncated():
    source = "- (void)load:(int)" + "value" * 200 + "\n from:(int)source\n{\n}\n"
    fn, = ObjCExtractor().extract("owned.m", source)
    assert len(fn.signature) == 512
    assert fn.signature.endswith(" … [truncated]")
    assert "from:" not in fn.signature
    assert (fn.line_start, fn.line_end) == (1, 4)


@pytest.mark.parametrize("padding", [" " * 1000, "\n" * 1000])
def test_whitespace_before_body_does_not_falsely_report_signature_truncation(padding):
    source = "- (void)load:(int)value" + padding + "{\n}\n"
    fn, = ObjCExtractor().extract("owned.m", source)
    assert fn.signature == "- (void)load:(int)value"


def test_crlf_unicode_header_keeps_captured_text_and_physical_lines():
    source = "// café\r\n- (void)load:(NSString *)value\r\n from:(NSString *)café\r\n{\r\n}\r\n"
    fn, = ObjCExtractor().extract("owned.mm", source)
    assert fn.signature == "- (void)load:(NSString *)value\r\n from:(NSString *)café"
    assert (fn.line_start, fn.line_end) == (2, 5)


def test_literal_braces_inside_the_header_do_not_end_captured_context():
    source = "- (void)load:(int)value /* { literal } */\n from:(int)source\n{\n}\n"
    fn, = ObjCExtractor().extract("owned.m", source)
    assert fn.signature == "- (void)load:(int)value /* { literal } */\n from:(int)source"


def test_signature_roundtrip_does_not_mint_namespace_or_definition_identity():
    fn, = ObjCExtractor().extract("owned.m", "- (void)load:(int)value\n from:(int)source\n{\n}\n")
    restored = FunctionInfo.from_dict(fn.to_dict())
    assert restored.signature == fn.signature
    assert restored.name == "load"
    assert fn.definition_id == restored.definition_id == ""
    assert fn.qualified_name == restored.qualified_name == ""
    assert fn.metadata is None
    assert "definition_id" not in fn.to_dict()
    cache = {}
    extract_items("owned.m", "objc", _SHARED_PREFIX, _tree_cache=cache)
    assert cache["source_limitations"] == ["objc-regex-only"]


def test_unchanged_source_rebuilds_old_first_line_signature_inventory(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "owned.m").write_text(_SHARED_PREFIX)
    output = tmp_path / "inventory"
    before = build_inventory(str(root), str(output), parallel=False)
    old = deepcopy(before)
    assert "|objc-signature=1|" in old["parse_fingerprint"]
    old["parse_fingerprint"] = old["parse_fingerprint"].replace("|objc-signature=1", "")
    for item in old["files"][0]["items"]:
        if item["kind"] == "function":
            item["signature"] = item["signature"].splitlines()[0][:200]
    save_checklist(str(output), old)
    after = build_inventory(str(root), str(output), parallel=False)
    assert before["files"][0]["sha256"] == after["files"][0]["sha256"]
    signatures = [item["signature"] for item in after["files"][0]["items"] if item["kind"] == "function"]
    assert signatures == ["- (void)load:(int)value\n         from:(int)source",
                          "- (void)load:(int)value\n         with:(int)option"]
    assert after["files"][0]["source_limitations"] == ["objc-regex-only"]


def test_multiline_header_comment_cannot_forge_a_prompt_heading():
    source = "- (void)load:(int)value /*\n## INJECTED\n*/\n from:(int)source\n{\n}\n"
    checklist = _checklist(source)
    metadata = _extract_metadata(checklist, "owned.m", "load", 1)
    assert "\n## INJECTED\n" in metadata["signature"]
    prompt = format_context_for_prompt({
        "file": "owned.m", "function": "load", "line_start": 1,
        "language": "objc", "source": "- (void)load {}", "metadata": metadata,
    })
    assert not any(line.startswith("## INJECTED") for line in prompt.splitlines())
    signature_line, = [line for line in prompt.splitlines() if line.startswith("**Signature:**")]
    assert "from:" in signature_line
