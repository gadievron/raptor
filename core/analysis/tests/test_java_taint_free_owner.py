"""Bare Java helper calls must resolve inside the summarized owner."""

from __future__ import annotations

import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_java")

from core.analysis.java_taint_freedom import (  # noqa: E402
    _derive_tf_helpers,
    make_tf_helper_resolver,
)


def _calls(source, resolver):
    from core.analysis.cfg_builder_java import _get_parser

    tree = _get_parser().parse(source.encode())
    assert not tree.root_node.has_error
    found = []
    pending = [tree.root_node]
    while pending:
        node = pending.pop()
        if node.type == "method_invocation" and node.text == b"value()":
            found.append((node.start_byte, resolver(node, None, 0)))
        pending.extend(node.children)
    return [result for _, result in sorted(found)]


def test_unrelated_class_cannot_borrow_private_literal_helper():
    from core.analysis.const_fold_java import TAINT_FREE

    source = (
        'class A { private static String value() { return "safe"; }\n'
        "  void local() { sink(value()); } }\n"
        "class B extends Remote { void consume() { sink(value()); } }\n"
    )
    index = _derive_tf_helpers(source)
    assert index.ok
    assert ("value", 0) in index.taint_free  # Genuine positive summary exists.
    resolver = make_tf_helper_resolver(source, member_check=lambda _: True)
    assert resolver is not None
    # B's inherited value() can return remote input. A's private static body
    # has no bearing on the value dispatched in B, despite a unique name.
    assert _calls(source, resolver) == [TAINT_FREE, None]


def test_inner_class_inherited_method_does_not_borrow_outer_helper():
    from core.analysis.const_fold_java import TAINT_FREE

    source = (
        'class Outer { private String value() { return "safe"; }\n'
        "  void local() { sink(value()); }\n"
        "  class Inner extends Remote { void consume() { sink(value()); } }\n"
        "}\n"
    )
    resolver = make_tf_helper_resolver(source, member_check=lambda _: True)
    assert resolver is not None
    assert _calls(source, resolver) == [TAINT_FREE, None]


def test_anonymous_owner_does_not_borrow_named_class_summary():
    from core.analysis.const_fold_java import TAINT_FREE

    source = (
        'class Outer { private String value() { return "safe"; }\n'
        "  void local() { sink(value()); }\n"
        "  Object make() { return new Remote() {\n"
        "    void consume() { sink(value()); } }; }\n"
        "}\n"
    )
    resolver = make_tf_helper_resolver(source, member_check=lambda _: True)
    assert resolver is not None
    assert _calls(source, resolver) == [TAINT_FREE, None]
