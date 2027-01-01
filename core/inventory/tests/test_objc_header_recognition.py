"""Physical Objective-C header recognition stays bounded and non-semantic."""
from dataclasses import FrozenInstanceError, replace

import pytest

from core.inventory.objc_headers import ObjCHeaderLimits, recognise_objc_headers
from core.source.strip import blank_c_noncode


def _recognise(source, **kwargs):
    return recognise_objc_headers(blank_c_noncode(source), **kwargs)


def test_nested_block_return_and_parameter_types_preserve_full_selector():
    source = (
        "- (int (^)(int))handlerFor:(void (^)(int, void (^)(id)))block\n"
        "                    other:(NSArray<NSString *> *)values\n"
        "{ return 0; }\n"
    )
    result = _recognise(source)
    method, = result.headers
    assert (method.name, method.selector, method.kind) == ("handlerFor", "handlerFor:other:", "-")
    assert method.header_start == 0 and method.line_start == 1
    assert source[method.brace_offset] == "{"
    assert result.losses == ()


def test_repeated_class_and_instance_methods_keep_physical_occurrences():
    source = "+ (id)shared { return nil; }\n- (id)shared { return nil; }\n"
    first, second = _recognise(source).headers
    assert (first.kind, first.line_start) == ("+", 1)
    assert (second.kind, second.line_start) == ("-", 2)
    assert first.brace_offset != second.brace_offset
    with pytest.raises(FrozenInstanceError):
        first.name = "changed"


def test_categories_are_bounded_display_observations_only():
    source = (
        "@implementation Widget (Loading)\n"
        "- (id)load { return nil; }\n"
        "@end\n"
        "- (id)outside { return nil; }\n"
    )
    first, second = _recognise(source).headers
    assert first.container_display == "Widget (Loading)"
    assert second.container_display == ""
    assert not hasattr(first, "definition_id")
    assert not hasattr(first, "qualified_name")
    assert not hasattr(first, "class_name")


def test_declarations_and_blanked_literals_do_not_acquire_bodies():
    source = (
        "@interface Widget\n- (void)declared:(id)value;\n@end\n"
        "/*\n- (void)commented { }\n*/\n"
        "const char *text = \"- (void)quoted { }\";\n"
        "- (void)real { }\n"
    )
    assert [header.name for header in _recognise(source).headers] == ["real"]


@pytest.mark.parametrize("broken", [
    "- (void)broken:(id)value\n",
    "- (void (^)(int)broken\n",
    "- (void)broken:(id)\n",
])
def test_malformed_header_cannot_borrow_next_methods_body(broken):
    source = broken + "- (void)real { }\n"
    result = _recognise(source)
    assert [header.name for header in result.headers] == ["real"]
    assert result.losses


def test_unfinished_method_cannot_borrow_plain_c_function_body():
    source = "- (void)broken:(id)value\nvoid plain(void) { }\n"
    result = _recognise(source, c_function_starts=(source.index("void plain"),))
    assert result.headers == ()
    assert "objc-header-boundary" in result.losses
    # The recogniser also refuses unknown trailing identifiers without a
    # supplied boundary; it never searches past them for an opening brace.
    assert _recognise(source).headers == ()


def test_crlf_unicode_positions_are_character_offsets():
    source = "// café\r\n- (id)café:(id)τιμή\r\n from:(id)value { }\r\n"
    method, = _recognise(source).headers
    assert method.line_start == 2
    assert method.header_start == source.index("- (id)")
    assert method.brace_offset == source.index("{")
    assert method.selector == "café:from:"


def test_untyped_parameters_and_variadic_tail_remain_reviewable():
    first, second = _recognise("- (id)old:value other:second {}\n- (void)log:(id)value, ... {}\n").headers
    assert first.selector == "old:other:"
    assert second.selector == "log:"


def test_known_balanced_header_attribute_does_not_hide_method():
    method, = _recognise("- (void)work NS_SWIFT_NAME(work()) {}\n").headers
    assert method.name == "work" and method.selector == "work"


def test_nesting_and_header_work_refusals_are_explicit():
    limits = replace(ObjCHeaderLimits(), nesting=2)
    result = _recognise("- (int (((*))))tooDeep {}\n", limits=limits)
    assert result.headers == ()
    assert "objc-header-nesting-limit" in result.losses
    result = _recognise("- (void)work" + " " * 100 + "{}\n",
                       limits=replace(ObjCHeaderLimits(), header_chars=32))
    assert result.headers == ()
    assert "objc-header-work-limit" in result.losses


def test_selector_display_truncation_cannot_be_semantic_identity():
    source = "- (void)first:(id)a second:(id)b third:(id)c {}\n"
    result = _recognise(source, limits=replace(ObjCHeaderLimits(), selector_chars=16))
    method, = result.headers
    assert method.name == "first" and method.selector_truncated
    assert len(method.selector) <= 16
    assert "objc-selector-display-limit" in result.losses


def test_later_event_or_output_limits_retain_proven_prefix_only():
    source = "- (void)one {}\n- (void)two {}\n- (void)three {}\n"
    result = _recognise(source, limits=replace(ObjCHeaderLimits(), events=2))
    assert [header.name for header in result.headers] == ["one", "two"]
    assert "objc-header-event-limit" in result.losses
    result = _recognise(source, limits=replace(ObjCHeaderLimits(), output_chars=7))
    assert [header.name for header in result.headers] == ["one"]
    assert "objc-header-output-limit" in result.losses


def test_invalid_boundaries_and_whole_source_limit_refuse_without_offsets():
    source = "- (void)work {}\n"
    assert _recognise(source, c_function_starts=(10, 2)).losses == ("objc-header-invalid-boundaries",)
    assert _recognise(source, limits=replace(ObjCHeaderLimits(), source_chars=2)).headers == ()


def test_malformed_header_flood_keeps_bounded_event_budget():
    result = _recognise("- (void)broken:\n" * 20000,
                       limits=replace(ObjCHeaderLimits(), events=128))
    assert result.headers == ()
    assert "objc-header-event-limit" in result.losses


def test_physical_line_budget_precedes_event_scanning():
    limits = replace(ObjCHeaderLimits(), physical_lines=4)
    admitted = "\n" * 3 + "- (id)real {}"
    method, = _recognise(admitted, limits=limits).headers
    assert method.line_start == 4
    result = _recognise("\n" + admitted, limits=limits)
    assert result.headers == () and result.losses == ("objc-header-line-limit",)
    assert _recognise("", limits=replace(limits, physical_lines=True)).losses == ("objc-header-invalid-limits",)
