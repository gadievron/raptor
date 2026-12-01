"""Objective-C fallback keeps physical definitions despite selector collisions."""
from copy import deepcopy

from core.inventory import build_inventory, save_checklist
from core.inventory.extractors import ObjCExtractor, extract_items


def _methods(source):
    return [(f.name, f.line_start, f.line_end) for f in ObjCExtractor().extract("owned.m", source)]


def test_same_method_name_in_different_implementations_is_retained():
    source = "@implementation A\n- (void)load {\n}\n@end\n@implementation B\n- (void)load {\n}\n@end\n"
    assert _methods(source) == [("load", 2, 3), ("load", 6, 7)]


def test_class_and_instance_methods_are_separate_physical_units():
    assert _methods("+ (void)load {\n}\n- (void)load {\n}\n") == [("load", 1, 2), ("load", 3, 4)]


def test_selectors_with_shared_first_component_do_not_hide_each_other():
    source = "- (void)load:(int)x from:(int)y {\n}\n- (void)load:(int)x with:(int)y {\n}\n"
    assert _methods(source) == [("load", 1, 2), ("load", 3, 4)]


def test_method_name_does_not_hide_a_plain_c_function():
    source = "- (void)load {\n}\nstatic int load(void) {\n return 1;\n}\n"
    assert _methods(source) == [("load", 1, 2), ("load", 3, 5)]


def test_multiline_declaration_cannot_borrow_an_implementation_body():
    source = "@interface A\n- (void)load:(int)x\n from:(int)y;\n@end\n@implementation A\n- (void)load:(int)x\n from:(int)y\n{\n}\n@end\n"
    assert _methods(source) == [("load", 6, 9)]


def test_unterminated_header_cannot_borrow_next_method_body():
    assert _methods("- (void)broken\n- (void)real {\n}\n") == [("real", 2, 3)]


def test_unterminated_header_cannot_cross_end_directive():
    assert _methods("- (void)broken\n@end\nstatic int real(void) {\n}\n") == [("real", 3, 4)]


def test_literal_method_headers_stay_excluded_and_literal_braces_do_not_shift_spans():
    source = '/*\n- (void)phantom { }\n*/\n- (void)real {\n const char *s = "}";\n}\n- (void)real {\n}\n'
    assert _methods(source) == [("real", 4, 6), ("real", 7, 8)]


def test_multiline_body_and_crlf_keep_original_signature_and_lines():
    source = "- (void)load:(int)x\r\n from:(int)y\r\n{\r\n}\r\n"
    method, = ObjCExtractor().extract("owned.mm", source)
    assert (method.name, method.line_start, method.line_end) == ("load", 1, 4)
    assert method.signature == "- (void)load:(int)x\r\n from:(int)y"


def test_heuristic_limit_remains_explicit_for_repeated_methods():
    cache = {}
    items = extract_items("owned.m", "objc", "+ (void)load {}\n- (void)load {}\n", _tree_cache=cache)
    assert len([i for i in items if i.kind == "function"]) == 2
    assert cache["source_limitations"] == ["objc-regex-only"]


def test_unchanged_source_rebuilds_an_inventory_from_the_older_producer(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "owned.m").write_text("+ (void)load {}\n- (void)load {}\n")
    output = tmp_path / "inventory"
    before = build_inventory(str(root), str(output), parallel=False)
    old = deepcopy(before)
    old["parse_fingerprint"] = old["parse_fingerprint"].replace("|objc-physical=2", "")
    old["files"][0]["items"] = old["files"][0]["items"][:1]
    save_checklist(str(output), old)
    after = build_inventory(str(root), str(output), parallel=False)
    assert before["files"][0]["sha256"] == after["files"][0]["sha256"]
    assert len([i for i in after["files"][0]["items"] if i["kind"] == "function"]) == 2
    assert after["files"][0]["source_limitations"] == ["objc-regex-only"]



def test_unfinished_method_header_cannot_borrow_a_plain_c_function_body():
    assert _methods("- (void)broken\nstatic int real(void) {\n}\n") == [("real", 2, 3)]


def test_unfinished_method_header_cannot_borrow_a_multiline_c_function_body():
    assert _methods("- (void)broken\nstatic int real(void)\n{\n}\n") == [("real", 2, 4)]


def test_valid_method_body_can_still_contain_c_call_syntax():
    source = "- (void)real\n{\n int result = helper();\n}\nstatic int helper(void) {\n return 1;\n}\n"
    assert _methods(source) == [("real", 1, 4), ("helper", 5, 7)]
