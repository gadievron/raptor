"""Finite standalone release sequences retain object-specific lexical warnings."""

import hashlib
import os
from pathlib import Path

import pytest

from core.audit import condition_smt


def optional_source_pins():
    root = os.environ.get("RAPTOR_TEST_EXPECTED_SOURCE")
    expected = os.environ.get("RAPTOR_SMT_EXPECTED_SHA256")
    if root is None and expected is None:
        return
    assert root and expected, "optional diagnostics require both root and source SHA"
    path = Path(condition_smt.__file__).resolve()
    assert path == Path(root).resolve() / "core/audit/condition_smt.py"
    assert hashlib.sha256(path.read_bytes()).hexdigest() == expected


def function_source(acquires, releases):
    return ("void Read(struct context *ctx, int flag) {\n"
            + "".join(f"    mutex_lock({obj});\n" for obj in acquires)
            + "    " + releases + "\n"
            + "    return;\n}\n")


@pytest.mark.parametrize("acquires,releases,violation", [
    pytest.param(['&a', '&b'], 'mutex_unlock(&b); mutex_unlock(&a);', False, id='linear-b-then-a'),
    pytest.param(['&a', '&b'], 'mutex_unlock(&a); mutex_unlock(&b);', False, id='reversed-a-then-b'),
    pytest.param(['&a'], 'mutex_unlock(&b); mutex_unlock(&c);', True, id='missing-a'),
    pytest.param(['&a', '&b'], 'mutex_unlock(&b); mutex_unlock(((&a)));', False, id='parenthesized-a'),
    pytest.param(['&ctx->a', '&ctx->b'], 'mutex_unlock(&ctx->b); mutex_unlock((&ctx->a));', False, id='member-b-then-a'),
    pytest.param(['&a', '&b'], 'mutex_unlock(&b); mutex_unlock(&a);', False, id='multiple-acquisitions'),
    pytest.param(['&a', '&b'], 'mutex_unlock(&a); mutex_unlock(&b);', False, id='multiple-acquisitions-reversed'),
    pytest.param(['&a'], 'mutex_unlock(&b); if (flag) mutex_unlock(&a);', True, id='conditional-later'),
    pytest.param(['&a'], 'if (flag) mutex_unlock(&b); mutex_unlock(&a);', True, id='conditional-prefix'),
    pytest.param(['&a'], 'consume(mutex_unlock(&b)); mutex_unlock(&a);', True, id='nested-prefix'),
    pytest.param(['&a'], 'sizeof(mutex_unlock(&b)); sizeof(mutex_unlock(&a));', True, id='unevaluated-sizeof'),
    pytest.param(['&a'], 'return; mutex_unlock(&b); mutex_unlock(&a);', True, id='early-return-prefix'),
    pytest.param(['&a'], 'ignored = mutex_unlock(&b); mutex_unlock(&a);', True, id='assignment-prefix'),
    pytest.param(['&a'], 'out: mutex_unlock(&b); mutex_unlock(&a);', True, id='label-prefix'),
    pytest.param(['&a'], 'print("mutex_unlock(&b);"); mutex_unlock(&a);', True, id='string-prefix'),
    pytest.param(['&a'], '/* mutex_unlock(&b); */ mutex_unlock(&a);', True, id='comment-prefix'),
    pytest.param(['&a'], 'mutex_unlock(&b); flag && mutex_unlock(&a);', True, id='short-circuit-later'),
    pytest.param(['&a'], 'mutex_unlock(&b); { mutex_unlock(&a); }', True, id='braces-later'),
    pytest.param(['&a'], 'mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&a);', False, id='call-budget-accepted'),
    pytest.param(['&a'], 'mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&b); mutex_unlock(&a);', True, id='call-budget-refused'),
    pytest.param(['&a'], 'mutex_unlock(&b);                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                mutex_unlock(&a);', True, id='line-budget-refused'),
    pytest.param(['&a'], 'mutex_unlock(&b); mutex_unlock((((((((((((((((((((((((((((((((((&a))))))))))))))))))))))))))))))))));', True, id='nest-budget-refused'),
    pytest.param(['&a'], 'mutex_unlock(&b); mutex_unlock(&a); trailing', True, id='trailing-nonstatement'),
    pytest.param(['&a'], 'mutex_unlock(&b); mutex_unlock(&a;', True, id='malformed-last-call'),
    pytest.param(['&a'], 'mutex_unlock(&b); mutex_unlock(get_lock(&a));', True, id='nested-operand'),

])
def test_original_lock_api_multicall(acquires, releases, violation):
    """Budget/refusal stress cases test lexical admission, not full C executions."""
    optional_source_pins()
    result = condition_smt.check_lock_discipline(function_source(acquires, releases))
    assert result.applicable is True, result
    assert result.violation_found is violation, result


@pytest.mark.fresh_process  # Launches a guarded child, which seals this process.
@pytest.mark.parametrize("releases,violation", [
    pytest.param("mutex_unlock(&b); mutex_unlock(&a);", False, id="linear-b-then-a"),
    pytest.param("mutex_unlock(&a); mutex_unlock(&b);", False, id="reversed-a-then-b"),
    pytest.param("mutex_unlock(&b); mutex_unlock(&c);", True, id="missing-a"),
    pytest.param("mutex_unlock(&b); if (flag) mutex_unlock(&a);", True, id="conditional-later"),
])
def test_original_sweep_multicall(releases, violation):
    optional_source_pins()
    from core.audit.sweep import run_smt_verb_direct
    result = run_smt_verb_direct(file_path="sample.c", function_name="Read",
                                 verb="check-lock-discipline",
                                 source=function_source(["&a", "&b"], releases),
                                 hypothesis="return while mutex a remains held")
    assert result.outcome == ("confirmed" if violation else "inconclusive"), result
    assert result.details["violation_found"] is violation, result
    assert result.details["oracle_scope"] == "lexical-lock-discipline", result
