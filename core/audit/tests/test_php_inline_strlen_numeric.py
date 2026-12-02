"""Builtin numeric operands only, never inferred assignment domination."""
import pytest
from core.audit.prefilter import _php_sql_additions


@pytest.mark.parametrize("operand", ["strlen($id)", "STRLEN($id)",
    "strlen ( $id )", "(strlen($id))", "strlen(trim($id))"])
def test_inline_strlen_result_does_not_seed_sql_addition(operand):
    source = 'function f($pdo, $id) {\n $pdo->exec("DELETE FROM t WHERE id=" . ' + operand + ');\n}'
    assert _php_sql_additions(source, 1) == set()


@pytest.mark.parametrize("prefix,operand", [
    ("", "$obj->strlen($id)"), ("", "C::strlen($id)"),
    ("", r"Vendor\strlen($id)"),
    ("namespace App;\n", "strlen($id)"),
    ("namespace App;\nfunction strlen($v) { return $v; }\n", "strlen($id)"),
    (r"use function Vendor\strlen;" + "\n", "strlen($id)"),
    (r"use function Vendor\raw as strlen;" + "\n", "strlen($id)"),
    ("", "strlen($id) . $raw"), ("", "strlen($id) + $raw"),
    ("", "strlen($id) ? 1 : $raw"),
])
def test_strlen_nonbuiltin_and_mixed_operands_keep_candidate(prefix, operand):
    source = prefix + 'function f($pdo, $id, $raw) {\n $pdo->exec("DELETE FROM t WHERE id=" . ' + operand + ');\n}'
    assert _php_sql_additions(source, 1)


def test_actual_assigned_strlen_scope_is_explicitly_not_suppressed():
    # The paid negative's dataflow is a different problem. This inline
    # change must not pretend to establish a prior variable definition.
    source = 'function deleteUser(PDO $pdo, string $userId): void {\n $userId2 = strlen($userId);\n $pdo->exec("delete from users where user_id = " . $userId2);\n}'
    assert _php_sql_additions(source, 1) == {3}


def test_raw_string_and_nested_sql_candidates_remain():
    assert _php_sql_additions('function f($pdo, $id) {\n $pdo->exec("DELETE FROM t WHERE id=" . $id);\n}', 1) == {2}
    source = 'function f($pdo, $id) {\n $pdo->exec("DELETE FROM t WHERE id=" . strlen($pdo->exec("SELECT " . $id)));\n}'
    assert _php_sql_additions(source, 1) == {2}
