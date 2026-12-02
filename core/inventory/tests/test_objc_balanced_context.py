"""Balanced physical Objective-C headers reach bounded defended review context."""
from copy import deepcopy

import pytest

from core.audit.context import _extract_metadata, _read_source, format_context_for_prompt
from core.inventory import build_inventory, save_checklist
from core.inventory.extractors import FunctionInfo, ObjCExtractor, extract_items


SOURCE = (
    "@implementation Widget (Loading)\n"
    "- (int (^)(int))handlerFor:(void (^)(int))block\n"
    "                    other:(id)value\n"
    "{\n return 0;\n}\n"
    "- (id)next { return nil; }\n@end\n"
)


def test_balanced_header_and_container_reach_actual_review_context(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "owned.m").write_text(SOURCE)
    inv = build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)
    record, = inv["files"]
    method, = [item for item in record["items"] if item["name"] == "handlerFor"]
    assert (method["line_start"], method["line_end"]) == (2, 6)
    assert method.get("definition_id", "") == method.get("qualified_name", "") == ""
    assert method.get("metadata", {}).get("class_name") is None
    metadata = _extract_metadata(inv, "owned.m", "handlerFor", 2)
    assert metadata["source_display"] == {
        "objc_selector": "handlerFor:other:", "objc_method_kind": "-", "objc_container": "Widget (Loading)",
    }
    selected = _read_source(root, "owned.m", method["line_start"], method["line_end"])
    assert "return 0" in selected and "next" not in selected
    prompt = format_context_for_prompt({"file": "owned.m", "function": "handlerFor", "line_start": 2,
                                        "language": "objc", "source": selected, "metadata": metadata})
    assert "**Selector:** `handlerFor:other:`" in prompt
    assert "**Source container:** `Widget (Loading)`" in prompt
    assert record["source_limitations"] == ["objc-regex-only"]


def test_exact_body_brace_owns_span_after_anonymous_struct_type():
    source = "- (struct { int field; } *)value\n{\n return 0;\n}\n- (id)next {}\n"
    first, second = ObjCExtractor().extract("owned.m", source)
    assert (first.name, first.line_start, first.line_end) == ("value", 1, 4)
    assert (second.name, second.line_start, second.line_end) == ("next", 5, 5)


def test_display_roundtrip_does_not_supply_class_or_namespace_authority():
    method, = [m for m in ObjCExtractor().extract("owned.m", SOURCE) if m.name == "handlerFor"]
    restored = FunctionInfo.from_dict(method.to_dict())
    assert restored.display_context == method.display_context
    assert restored.metadata is None and restored.definition_id == restored.qualified_name == ""
    raw = method.to_dict()
    raw["display_context"]["class_name"] = "ForgedAuthority"
    raw["display_context"]["objc_container"] = "x" * 513
    restored = FunctionInfo.from_dict(raw)
    assert "class_name" not in restored.display_context and "objc_container" not in restored.display_context


def test_display_renderer_defends_hostile_manual_metadata():
    prompt = format_context_for_prompt({"file": "owned.m", "function": "f", "line_start": 1,
        "language": "objc", "source": "- (id)f {}", "metadata": {"source_display": {
            "objc_selector": "f`\n## INJECTED", "objc_container": "X\n## CONTAINER", "objc_method_kind": "+",
        }}})
    assert not any(line.startswith(("## INJECTED", "## CONTAINER")) for line in prompt.splitlines())


def test_header_refusal_is_persisted_without_losing_real_plain_c():
    cache = {}
    items = extract_items("owned.m", "objc", "- (void)broken:(id)\nvoid plain(void) {}\n", _tree_cache=cache)
    assert [item.name for item in items if item.kind == "function"] == ["plain"]
    assert "objc-regex-only" in cache["source_limitations"]
    assert any(reason.startswith("objc-header-") for reason in cache["source_limitations"])


def test_balanced_header_semantic_salt_rebuilds_stale_inventory(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    (root / "owned.m").write_text(SOURCE)
    output = tmp_path / "inventory"
    first = build_inventory(str(root), str(output), parallel=False)
    old = deepcopy(first)
    old["parse_fingerprint"] = old["parse_fingerprint"].replace("|objc-header=3", "")
    old["files"][0]["items"] = [item for item in old["files"][0]["items"] if item["name"] != "handlerFor"]
    save_checklist(str(output), old)
    second = build_inventory(str(root), str(output), parallel=False)
    assert second["files"][0]["sha256"] == first["files"][0]["sha256"]
    assert any(item["name"] == "handlerFor" for item in second["files"][0]["items"])
    third = build_inventory(str(root), str(output), parallel=False)
    assert third["files"][0]["items"] == second["files"][0]["items"]


def test_source_limit_refuses_before_full_source_helpers(monkeypatch):
    from core.inventory import objc_headers
    from core.source import strip
    from dataclasses import replace
    limits = replace(objc_headers.ObjCHeaderLimits(), source_chars=16)
    monkeypatch.setattr(objc_headers, "ObjCHeaderLimits", lambda: limits)
    def forbidden(*args, **kwargs):
        raise AssertionError("oversized input reached full-source scan")
    monkeypatch.setattr(strip, "blank_c_noncode", forbidden)
    assert ObjCExtractor().extract_with_limitations("owned.m", " " * 17) == ([], ("objc-header-source-limit",))


def test_line_flood_refuses_before_blank_and_plain_c_passes(monkeypatch):
    from core.inventory import objc_headers, extractors
    from core.source import strip
    from dataclasses import replace
    limits = replace(objc_headers.ObjCHeaderLimits(), physical_lines=4)
    monkeypatch.setattr(objc_headers, "ObjCHeaderLimits", lambda: limits)
    def forbidden(*args, **kwargs):
        raise AssertionError("line flood reached allocating source helper")
    monkeypatch.setattr(strip, "blank_c_noncode", forbidden)
    monkeypatch.setattr(extractors.CExtractor, "extract", forbidden)
    assert ObjCExtractor().extract_with_limitations("owned.m", "\n" * 4) == ([], ("objc-header-line-limit",))


@pytest.mark.parametrize("separator", ["\n", "\r\n"])
@pytest.mark.parametrize("trailing", [False, True])
def test_physical_line_boundary_and_inventory_loss_are_exact(tmp_path, monkeypatch, separator, trailing):
    from core.inventory import objc_headers
    from dataclasses import replace
    limits = replace(objc_headers.ObjCHeaderLimits(), physical_lines=4)
    monkeypatch.setattr(objc_headers, "ObjCHeaderLimits", lambda: limits)
    prefix = 2 if trailing else 3
    admitted = separator * prefix + "- (id)real {}" + (separator if trailing else "")
    method, = ObjCExtractor().extract("owned.m", admitted)
    assert (method.line_start, method.line_end) == (prefix + 1, prefix + 1)
    root = tmp_path / "source"
    root.mkdir()
    (root / "owned.m").write_text(separator + admitted)
    inv = build_inventory(str(root), str(tmp_path / "inventory"), parallel=False)
    record, = inv["files"]
    assert not any(item["kind"] == "function" for item in record["items"])
    assert "objc-header-line-limit" in record["source_limitations"]
    assert "objc-regex-only" in record["source_limitations"]
