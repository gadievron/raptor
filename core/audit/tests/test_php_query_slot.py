"""Captured-byte parser observations only; never PHP/compiler/provider execution."""
from hashlib import sha256
from pathlib import Path

import pytest

from core.audit._php_query_slot import _matches_captured_source, _observe_numeric_query_slot

_DATA = Path(__file__).parent / "data" / "php_query_slot"


@pytest.fixture
def php_grammar():
    from core.inventory.extractors import _ts_language
    grammar = _ts_language("php")
    if grammar is None:
        pytest.skip("actual declared PHP grammar is not installed")
    return grammar


def _parsed(grammar, source):
    parsermodule = pytest.importorskip("tree_sitter")
    return parsermodule.Parser(grammar).parse(source)


def _function(tree, name=b"deleteUser"):
    pending = [tree.root_node]
    while pending:
        node = pending.pop()
        if node.type in ("method_declaration", "function_definition"):
            ident = node.child_by_field_name("name")
            if ident is not None and ident.text == name:
                return node
        pending.extend(reversed(node.children))
    raise AssertionError("the real grammar did not expose the expected declaration")


def _observe(grammar, source, *, expected=None, tree=None):
    parsed = _parsed(grammar, source)
    function = _function(parsed)
    return _observe_numeric_query_slot(
        source, file="unit.php", expected_sha256=expected or sha256(source).hexdigest(),
        qualified_function="A.deleteUser", function_span=(function.start_byte, function.end_byte),
        tree=tree if tree is not None else parsed,
    )


def test_exact_preserved_program_pair_discriminates_query_operand(php_grammar):
    numeric = (_DATA / "assigned_length.php").read_bytes()
    direct = (_DATA / "direct_string.php").read_bytes()
    assert sha256(numeric).hexdigest() == "54c118766f5afbc64296526d8b24d93e85a4b09d1e6f75b296db32653cbcf339"
    fact = _observe(php_grammar, numeric)
    assert fact is not None
    assert _observe(php_grammar, direct) is None
    record = fact._record()
    assert numeric[slice(*fact.controlled_operand_span)] == b"$userId2"
    assert numeric[slice(*fact.helper_call_span)] == b"strlen($userId)"
    assert numeric[slice(*fact.query_argument_span)] == b'"delete from users where user_id = " . $userId2'
    assert record["controlled_operand_domain"] == "nonnegative-integer"
    assert record["cwe_scope"] == "CWE-89"
    assert record["status_authority"] is record["negative_authority"] is False
    assert record["verified_cfg"] is record["verified_types"] is False
    assert record["conditions"] and record["limitations"]
    assert _matches_captured_source(fact, numeric)
    assert not _matches_captured_source(fact, numeric.replace(b"strlen", b"strrev"))


def test_private_fresh_parser_path_uses_actual_declared_php_grammar(php_grammar):
    source = (_DATA / "assigned_length.php").read_bytes()
    function = _function(_parsed(php_grammar, source))
    fact = _observe_numeric_query_slot(source, file="unit.php",
        expected_sha256=sha256(source).hexdigest(), qualified_function="A.deleteUser",
        function_span=(function.start_byte, function.end_byte))
    assert fact is not None


@pytest.mark.parametrize("replacement", [
    b"$userId2 = $userId;",  # No numeric transformation.
    b"$userId2 = $this->strlen($userId);",
    b"$userId2 = Helpers::strlen($userId);",
    b"$userId2 = Vendor\\strlen($userId);",
    b"$userId2 = ($userId);",
    b"$userId2 = strlen($userId); $userId2 = $userId;",
    b"$userId2 = strlen($userId); $userId2 .= $userId;",
    b"$userId2 =& $userId;",
    b"if ($userId) { $userId2 = strlen($userId); }",
    b"$userId2 = strlen($userId); unknown($userId2);",
    b"$userId2 = strlen($pdo->exec($userId));",
    b"$userId2 = strlen(value: $userId);",
])
def test_unsupported_assignment_or_call_shapes_refuse_fact(php_grammar, replacement):
    source = (_DATA / "assigned_length.php").read_bytes().replace(
        b"$userId2 = strlen($userId);", replacement)
    assert _observe(php_grammar, source) is None


@pytest.mark.parametrize("declaration", [
    b"namespace Application;",
    b"use function Vendor\\strlen;",
    b"use function Vendor\\length as strlen;",
    b"function strlen($v) { return $v; }",
    b"function change($name) { $$name = 1; }",
    b"require 'helpers.php';",
])
def test_whole_file_binding_unknowns_refuse_fact(php_grammar, declaration):
    source = (_DATA / "assigned_length.php").read_bytes().replace(
        b"<?php", b"<?php\n" + declaration, 1)
    assert _observe(php_grammar, source) is None


@pytest.mark.parametrize("old,new", [
    (b"string $userId)", b"string &$userId)"),
    (b"deleteUser(PDO", b"&deleteUser(PDO"),
    (b"$userId2 = strlen", b"$userId = strlen"),  # Parameter is not a fresh local.
    (b' . $userId2)', b' . $userId2 . $userId)'),
    (b'$pdo->exec(', b'$pdo?->exec('),
    (b'$pdo->exec(', b'$this->exec('),
    (b'$pdo->exec(', b'$pdo->$method('),
])
def test_aliases_extra_query_operands_and_indirect_receivers_refuse(php_grammar, old, new):
    source = (_DATA / "assigned_length.php").read_bytes()
    assert old in source
    assert _observe(php_grammar, source.replace(old, new)) is None


def test_physical_ambiguity_stale_capture_and_grammar_errors_refuse(php_grammar):
    source = (_DATA / "assigned_length.php").read_bytes()
    parsed = _parsed(php_grammar, source)
    assert _observe(php_grammar, source, expected="0" * 64) is None
    assert _observe(php_grammar, source.replace(b"strlen", b"strrev"), tree=parsed) is None
    broken = source.replace(b"strlen($userId)", b"strlen($userId")
    original_function = _function(parsed)
    assert _observe_numeric_query_slot(broken, file="unit.php",
        expected_sha256=sha256(broken).hexdigest(), qualified_function="A.deleteUser",
        function_span=(original_function.start_byte, original_function.end_byte),
        tree=_parsed(php_grammar, broken)) is None
    duplicate = source + b"\nclass B { public function deleteUser(PDO $pdo, string $s) { $n = strlen($s); $pdo->exec('DELETE FROM t WHERE id=' . $n); } }"
    # The explicit physical span still selects A; a second A declaration is
    # ambiguous and must not be resolved by a convenient first match.
    duplicate = duplicate.replace(b"class B", b"class A")
    assert _observe(php_grammar, duplicate) is None


def test_actual_foreign_grammar_and_source_budget_refuse(php_grammar):
    from core.inventory.extractors import _ts_language
    from tree_sitter import Parser
    source = (_DATA / "assigned_length.php").read_bytes()
    c = _ts_language("c")
    if c is None:
        pytest.skip("actual C grammar needed for foreign-tree identity control")
    assert _observe(php_grammar, source, tree=Parser(c).parse(source)) is None
    huge = source + b"\n" * 65536
    function = _function(_parsed(php_grammar, source))
    assert _observe_numeric_query_slot(huge, file="unit.php",
        expected_sha256=sha256(huge).hexdigest(), qualified_function="A.deleteUser",
        function_span=(function.start_byte, function.end_byte)) is None


def test_renamed_locals_and_interstatement_comment_preserve_only_observation(php_grammar):
    source = (_DATA / "assigned_length.php").read_bytes()
    source = source.replace(b"$userId2", b"$lengthValue").replace(b"$userId", b"$requestValue")
    source = source.replace(b"strlen($requestValue);", b"strlen($requestValue); /* no operation */")
    fact = _observe(php_grammar, source)
    assert fact is not None
    assert fact.assigned_local == "$lengthValue" and fact.input_parameter == "$requestValue"


@pytest.mark.parametrize("owner,method", [(b"a", b"deleteUser"), (b"A", b"DELETEUSER")])
def test_case_insensitive_physical_collision_refuses(php_grammar, owner, method):
    source = (_DATA / "assigned_length.php").read_bytes()
    source += (b"\nclass " + owner + b" { public function " + method
               + b"(PDO $pdo, string $s) { $n = strlen($s); $pdo->exec('DELETE FROM t WHERE id=' . $n); } }")
    assert _observe(php_grammar, source) is None


@pytest.mark.parametrize("argument", [
    b"query: \"delete from users where user_id = \" . $userId2",
    b"...$userId2", b"&$userId2",
])
def test_named_unpack_or_byref_query_arguments_refuse(php_grammar, argument):
    source = (_DATA / "assigned_length.php").read_bytes().replace(
        b'"delete from users where user_id = " . $userId2', argument)
    assert _observe(php_grammar, source) is None


def test_custom_pdo_and_override_only_observe_argument_not_callee(php_grammar):
    source = (_DATA / "assigned_length.php").read_bytes()
    source += b"\nclass PDO { public function exec($s) { unknown($s); } }"
    fact = _observe(php_grammar, source)
    assert fact is not None
    record = fact._record()
    assert not record["negative_authority"] and not record["verified_types"]
    assert any("overridden callee" in text for text in record["limitations"])


@pytest.mark.parametrize("limit", ["_MAX_NODES", "_MAX_DEPTH", "_MAX_PARAMETERS"])
def test_actual_tree_resource_limits_refuse(php_grammar, monkeypatch, limit):
    import core.audit._php_query_slot as producer
    source = (_DATA / "assigned_length.php").read_bytes()
    monkeypatch.setattr(producer, limit, 1)
    assert _observe(php_grammar, source) is None


def test_native_timeout_unavailable_or_expired_refuses(php_grammar, monkeypatch):
    import core.audit._php_query_slot as producer
    import tree_sitter
    source = (_DATA / "assigned_length.php").read_bytes()
    function = _function(_parsed(php_grammar, source))
    kwargs = dict(file="unit.php", expected_sha256=sha256(source).hexdigest(),
                  qualified_function="A.deleteUser",
                  function_span=(function.start_byte, function.end_byte))
    real_parser = tree_sitter.Parser
    class NoTimeout:
        __slots__ = ()
        def __init__(self, _grammar):
            pass
    with monkeypatch.context() as scoped:
        scoped.setattr(tree_sitter, "Parser", NoTimeout)
        assert producer._observe_numeric_query_slot(source, **kwargs) is None
    times = iter((0, producer._PARSE_TIMEOUT_MICROS * 1000 + 1))
    monkeypatch.setattr(producer, "monotonic_ns", lambda: next(times))
    assert producer._observe_numeric_query_slot(source, **kwargs) is None
    assert tree_sitter.Parser is real_parser


def test_forged_dto_freshness_is_not_authentication(php_grammar):
    from dataclasses import replace
    source = (_DATA / "assigned_length.php").read_bytes()
    fact = _observe(php_grammar, source)
    assert fact is not None
    forged = replace(fact, query_call_span=(0, 1))
    # Deliberately demonstrates the helper's narrow comparison-only contract.
    assert _matches_captured_source(forged, source)
    assert forged._record()["status_authority"] is False


def test_foreign_digest_field_never_calls_equality(php_grammar):
    from dataclasses import replace
    source = (_DATA / "assigned_length.php").read_bytes()
    fact = _observe(php_grammar, source)
    assert fact is not None
    calls = []
    class ForeignDigest:
        def __eq__(self, _other):
            calls.append(True)
            raise AssertionError("foreign equality must not execute")
    assert not _matches_captured_source(replace(fact, source_sha256=ForeignDigest()), source)
    assert calls == []


def test_actual_fresh_parser_budget_refuses_large_captured_source(php_grammar, monkeypatch):
    from core.audit import _php_query_slot as slot
    original = (_DATA / "assigned_length.php").read_bytes()
    function = _function(_parsed(php_grammar, original))
    kwargs = dict(file="unit.php", qualified_function="A.deleteUser",
        function_span=(function.start_byte, function.end_byte))
    # Establish the actual grammar/source positive before exercising a tighter
    # real native parser budget. No parser or produced observation is mocked.
    assert slot._observe_numeric_query_slot(original,
        expected_sha256=sha256(original).hexdigest(), **kwargs) is not None
    larger = original + b"\n/*" + b"x" * 59990 + b"*/"
    # The SAME larger source must yield a fact at the normal bound: otherwise
    # a grammar/root-span refusal could masquerade as budget enforcement.
    assert slot._observe_numeric_query_slot(larger,
        expected_sha256=sha256(larger).hexdigest(), **kwargs) is not None
    monkeypatch.setattr(slot, "_PARSE_TIMEOUT_MICROS", 1)
    assert slot._observe_numeric_query_slot(larger,
        expected_sha256=sha256(larger).hexdigest(), **kwargs) is None
