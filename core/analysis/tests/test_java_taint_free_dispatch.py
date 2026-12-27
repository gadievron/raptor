"""A taint-free Java helper summary must describe the dispatched body."""

from __future__ import annotations

import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_java")

from core.analysis.java_taint_freedom import (  # noqa: E402
    _derive_tf_helpers,
    make_tf_helper_resolver,
)


def _source(modifier: str, *, owner: str = "class Base") -> str:
    return (
        f"{owner} {{\n"
        f'  {modifier} String source() {{ return "safe"; }}\n'
        "  void consume() { sink(source()); }\n"
        "}\n"
    )


@pytest.mark.parametrize("modifier", ["", "public", "protected"])
def test_virtual_constant_body_does_not_claim_taint_freedom(modifier):
    # An out-of-file subclass can override source(), and inherited consume()
    # then dispatches to that attacker-derived return, not this literal body.
    source = _source(modifier)
    index = _derive_tf_helpers(source)
    assert index.ok  # A parser refusal would make the negative vacuous.
    assert ("source", 0) not in index.taint_free
    assert index.refused.get("overridable-instance-method") == 2
    assert make_tf_helper_resolver(source, member_check=lambda _: True) is None


@pytest.mark.parametrize(
    "modifier,owner",
    [
        ("private", "class Base"),
        ("public static", "class Base"),
        ("protected final", "class Base"),
        ("", "final class Base"),
        ("public", "final class Base"),
    ],
)
def test_fixed_dispatch_retains_real_bare_call_summary(modifier, owner):
    from core.analysis.cfg_builder_java import _get_parser
    from core.analysis.const_fold_java import TAINT_FREE

    source = _source(modifier, owner=owner)
    index = _derive_tf_helpers(source)
    assert index.ok
    assert ("source", 0) in index.taint_free
    resolver = make_tf_helper_resolver(source, member_check=lambda _: True)
    assert resolver is not None
    tree = _get_parser().parse(source.encode())
    pending = [tree.root_node]
    call = None
    while pending:
        node = pending.pop()
        if node.type == "method_invocation" and node.text == b"source()":
            call = node
        pending.extend(node.children)
    assert call is not None
    assert resolver(call, None, 0) is TAINT_FREE


def test_final_dispatch_does_not_sanitize_parameter_return():
    source = (
        "final class Base {\n"
        "  public String source(String request) { return request; }\n"
        "}\n"
    )
    index = _derive_tf_helpers(source)
    assert index.ok
    assert ("source", 1) not in index.taint_free
    assert index.refused.get("return-not-taint-free") == 1
