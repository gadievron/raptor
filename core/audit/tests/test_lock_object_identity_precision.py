"""Lock-object text must retain identity through redundant parentheses."""

import hashlib
import os
from pathlib import Path

import pytest

from core.audit import condition_smt


def assert_optional_source_pins():
    root = os.environ.get("RAPTOR_TEST_EXPECTED_SOURCE")
    expected = os.environ.get("RAPTOR_SMT_EXPECTED_SHA256")
    if root is None and expected is None:
        return
    assert root and expected, "optional source diagnostics require both root and SHA"
    actual = Path(condition_smt.__file__).resolve()
    assert actual == Path(root).resolve() / "core/audit/condition_smt.py"
    assert hashlib.sha256(actual.read_bytes()).hexdigest() == expected


@pytest.mark.parametrize("acquire,release,violation", [
    pytest.param('&a', '&b', True, id='plain-different'),
    pytest.param('&a', '&a', False, id='plain-same'),
    pytest.param('&a', '(&b)', True, id='wrapped-release-different'),
    pytest.param('&a', '(&a)', False, id='wrapped-release-same'),
    pytest.param('&a', '((&b))', True, id='multiple-release-different'),
    pytest.param('&a', '((&a))', False, id='multiple-release-same'),
    pytest.param('(&a)', '&b', True, id='wrapped-acquire-different'),
    pytest.param('((&a))', '((&b))', True, id='multiple-both-different'),
    pytest.param('((&a))', '((&a))', False, id='multiple-both-same'),
    pytest.param('&ctx->a', '(&ctx->b)', True, id='member-different'),
    pytest.param('&ctx->a', '(&ctx->a)', False, id='member-same'),
    pytest.param('(&ctx->a)', '(&ctx->b)', True, id='member-both-different'),

])
def test_mutex_object_identity(acquire, release, violation):
    assert_optional_source_pins()
    source = ("void inspect(struct context *ctx) {\n"
              f"    mutex_lock({acquire});\n"
              f"    mutex_unlock({release});\n"
              "    return;\n"
              "}\n")
    result = condition_smt.check_lock_discipline(source)
    assert result.applicable is True, result
    assert result.violation_found is violation, result


@pytest.mark.parametrize("release,violation", [
    pytest.param("    rcu_read_unlock();\n", False, id="balanced"),
    pytest.param("", True, id="missing-release"),
])
def test_no_argument_rcu_control(release, violation):
    assert_optional_source_pins()
    source = ("void inspect(void) {\n"
              "    rcu_read_lock();\n"
              + release +
              "    return;\n"
              "}\n")
    result = condition_smt.check_lock_discipline(source)
    assert result.applicable is True, result
    assert result.violation_found is violation, result


@pytest.mark.fresh_process  # Launches a guarded child, which seals this process.
@pytest.mark.parametrize("release,violation", [
    pytest.param("(&a)", False, id="same-parenthesized-object"),
    pytest.param("(&b)", True, id="different-parenthesized-object"),
])
def test_original_sweep_consumer(release, violation):
    assert_optional_source_pins()
    from core.audit.sweep import run_smt_verb_direct
    source = ("void Read(void) {\n"
              "    mutex_lock(&a);\n"
              f"    mutex_unlock({release});\n"
              "    return;\n"
              "}\n")
    result = run_smt_verb_direct(file_path="sample.c", function_name="Read",
                                 verb="check-lock-discipline", source=source,
                                 hypothesis="return while mutex a remains held")
    assert result.outcome == ("confirmed" if violation else "inconclusive"), result
    assert result.details["violation_found"] is violation, result
    assert result.rule_id == "smt:check-lock-discipline", result
