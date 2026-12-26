"""Visible C type macros must not become raw builtin-width source proofs.

These ordinary tests need no task-only environment variables. Diagnostic
module-origin pins belong to the separately supplied qualification hook.
No C program is compiled or executed here.
"""

import pytest

from core.audit import sweep
from core.audit.arithmetic_operation import bind_arithmetic_operation
from core.audit.condition_extraction import _get_parser
from core.audit.probe_function_scope import source_for_function


CLAIM = "integer overflow in `Value + 1`"
FUNCTION = (
    "int F(int Value) {\n"
    "    if (Value == 2147483647) return Value + 1;\n"
    "    return 0;\n"
    "}\n"
)
TYPE_MACROS = [
    pytest.param("#define int long long\n", id="preceding-object-macro"),
    pytest.param(
        "#if ENABLE_WIDE\n#define int long long\n#endif\n",
        id="conditional-definition-unknown",
    ),
]
UNAFFECTED_CONTEXTS = [
    pytest.param("", "", id="ordinary-source"),
    pytest.param("#define OTHER long long\n", "", id="unrelated-name"),
    pytest.param("", "#define int long long\n", id="definition-after-function"),
    pytest.param("/* #define int long long */\n", "", id="comment-only"),
]


def bind(text, language="c"):
    return bind_arithmetic_operation(
        text, ["Value", "1"], "+", language=language, integer_abi="lp64"
    )


def observe(text):
    return sweep._run_smt_verb_inner(
        file_path="numeric.c",
        function_name="F",
        verb="check-overflow",
        source=text,
        hypothesis=CLAIM,
        integer_abi="lp64",
    )


@pytest.mark.parametrize("prefix", TYPE_MACROS)
def test_original_grammar_accepts_the_unexpanded_type_macro_source(prefix):
    parser = _get_parser("c")
    assert parser is not None
    root = parser.parse((prefix + FUNCTION).encode()).root_node
    assert not root.has_error
    assert any(node.type.startswith("preproc_") for node in root.named_children)
    assert any(node.type == "function_definition" for node in root.named_children)


@pytest.mark.parametrize("prefix", TYPE_MACROS)
def test_raw_binding_refuses_a_builtin_type_with_unresolved_visible_macro(prefix):
    operation = bind(prefix + FUNCTION)
    assert operation.status == "unavailable", operation


@pytest.mark.parametrize("prefix", TYPE_MACROS)
def test_function_selection_cannot_erase_the_only_type_context_warning(prefix):
    scope, selected = source_for_function(prefix + FUNCTION, "numeric.c", "F")
    assert scope.status == "unavailable"
    assert selected is None


@pytest.mark.parametrize("prefix", TYPE_MACROS)
def test_real_scoped_arithmetic_query_cannot_confirm_the_wrong_integer_width(prefix):
    # With the visible object macro active, 2147483647 + 1 fits long long.
    # With an unresolved conditional definition, the active width is unknown.
    result = observe(prefix + FUNCTION)
    assert result.outcome == "inconclusive", result
    assert result.matches == []
    assert not result.errors


@pytest.mark.parametrize("prefix,suffix", UNAFFECTED_CONTEXTS)
def test_unaffected_type_context_keeps_original_builtin_binding(prefix, suffix):
    text = prefix + FUNCTION + suffix
    operation = bind(text)
    assert operation.status == "bound", operation
    assert operation.type_status == "bound", operation
    assert operation.profile == "int32"
    assert operation.premises == ("Value == 2147483647",)
    scope, selected = source_for_function(text, "numeric.c", "F")
    assert scope.status == "selected" and selected is not None
    assert selected.count("\n") == text.count("\n")
    assert selected.index("int F") == text.index("int F")


@pytest.mark.parametrize("prefix,suffix", UNAFFECTED_CONTEXTS)
def test_unaffected_context_retains_the_original_real_overflow_witness(prefix, suffix):
    result = observe(prefix + FUNCTION + suffix)
    assert result.outcome == "confirmed", result
    assert result.matches
    assert not result.errors


def test_macro_for_an_unused_type_word_does_not_change_explicit_long_long():
    text = "#define int long long\n" + FUNCTION.replace("int F(int Value)", "long long F(long long Value)")
    operation = bind(text)
    assert operation.status == "bound", operation
    assert operation.type_status == "bound", operation
    assert operation.profile == "int64"
    scope, selected = source_for_function(text, "numeric.c", "F")
    assert scope.status == "selected" and selected is not None


def test_ordinary_Cpp_builtin_binding_is_unchanged():
    operation = bind(FUNCTION, language="cpp")
    assert operation.status == "bound", operation
    assert operation.type_status == "bound", operation
    assert operation.profile == "int32"
