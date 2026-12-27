"""Token-spacing equivalences require the standalone release-sequence gate.

Source fixtures assume external declarations for the mutex operations and a
struct context with mutex fields lock/other, an array locks, and a value child
member with a mutex lock field. Pointer-context Read receives a valid context
whose relevant mutex is initialized by its caller; plain a/b controls assume
initialized external mutex objects. Dot-member Read instead declares a local
value context and calls mutex_init on its lock before acquiring it. Operation
prototypes stay outside these scanned fragments to avoid lexical call matches.
No fixture asserts compiler, ABI, alias, or full-C validity for refusal stress.
"""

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


def function_source(context_kind, acquire, release):
    if context_kind == "value":
        opening = ("void Read(void) {\n"
                   "    struct context ctx = {0};\n"
                   "    mutex_init(&ctx.lock);\n")
    else:
        assert context_kind == "pointer"
        opening = "void Read(struct context *ctx, int flag) {\n"
    return (opening
            + f"    mutex_lock({acquire});\n"
            + f"    {release}\n"
            + "    return;\n}\n")



@pytest.mark.parametrize("context_kind,acquire,release,violation", [
    pytest.param('pointer', '&a', 'mutex_unlock(&a);', False, id='plain-same'),
    pytest.param('pointer', '&a', 'mutex_unlock(&b);', True, id='plain-different'),
    pytest.param('pointer', '&ctx->lock', 'mutex_unlock(&ctx->lock);', False, id='compact-member-same'),
    pytest.param('pointer', '&ctx -> lock', 'mutex_unlock(&ctx -> lock);', False, id='spaced-member-same'),
    pytest.param('pointer', '&ctx -> lock', 'mutex_unlock(&ctx->lock);', False, id='spaced-acquire-compact-release'),
    pytest.param('pointer', '&ctx->lock', 'mutex_unlock(&ctx -> lock);', False, id='compact-acquire-spaced-release'),
    pytest.param('value', '&ctx . lock', 'mutex_unlock(&ctx.lock);', False, id='dot-spaced-acquire'),
    pytest.param('value', '&ctx.lock', 'mutex_unlock(&ctx . lock);', False, id='dot-spaced-release'),
    pytest.param('pointer', '((&ctx -> lock))', 'mutex_unlock((&ctx->lock));', False, id='wrappers-spaced-acquire'),
    pytest.param('pointer', '&(ctx->lock)', 'mutex_unlock(((&ctx -> lock)));', False, id='wrappers-spaced-release'),
    pytest.param('pointer', '&ctx -> child . lock', 'mutex_unlock(&ctx->child.lock);', False, id='chain-spaced-acquire'),
    pytest.param('pointer', '&ctx->child.lock', 'mutex_unlock(&ctx -> child . lock);', False, id='chain-spaced-release'),
    pytest.param('pointer', '&ctx\t->\tlock', 'mutex_unlock(&ctx->lock);', False, id='tab-member-spacing'),
    pytest.param('pointer', '&ctx -> lock', 'mutex_unlock(&ctx->other);', True, id='different-member'),
    pytest.param('pointer', '&ctx -> lock', 'mutex_unlock(&ctx->lock_extra);', True, id='member-prefix'),
    pytest.param('pointer', '&ctx -> lock', 'mutex_unlock(&ctx->Lock);', True, id='member-case'),
    pytest.param('pointer', '&Ctx -> lock', 'mutex_unlock(&ctx->lock);', True, id='object-case'),
    pytest.param('pointer', '&ctx -> lock', 'mutex_unlock_extra(&ctx->lock);', True, id='release-name-prefix'),
    pytest.param('pointer', '&ctx -> lock', 'if (flag) mutex_unlock(&ctx->lock);', True, id='conditional-mixed'),
    pytest.param('pointer', '&ctx -> lock', 'consume(mutex_unlock(&ctx->lock));', True, id='nested-mixed'),
    pytest.param('pointer', '&ctx -> lock', 'sizeof(mutex_unlock(&ctx->lock));', True, id='sizeof-mixed'),
    pytest.param('pointer', '&ctx -> lock', 'print("mutex_unlock(&ctx->lock);");', True, id='string-mixed'),
    pytest.param('pointer', '&ctx -> lock', 'return; mutex_unlock(&ctx->lock);', True, id='early-return-mixed'),
    pytest.param('pointer', '&ctxlock', 'mutex_unlock(&ctx lock);', True, id='identifier-interior'),
    pytest.param('pointer', '&ctx->lock', 'mutex_unlock(&ctx->lo ck);', True, id='member-identifier-interior'),
    pytest.param('pointer', '&ctx->lock', 'mutex_unlock(&ctx - > lock);', True, id='split-arrow'),
    pytest.param('pointer', '&ctx -> locks[0]', 'mutex_unlock(&ctx->locks[0]);', True, id='opaque-array'),
    pytest.param('pointer', 'get_lock(ctx)', 'mutex_unlock(get_lock( ctx ));', True, id='opaque-call'),
    pytest.param('pointer', '&ctx -> lock', 'mutex_unlock((struct mutex *)&ctx->lock);', True, id='opaque-cast'),
    pytest.param('pointer', '&ctx -> lock', 'mutex_unlock(&ctx /* gap */ ->lock);', True, id='raw-comment-operand'),
    pytest.param('pointer', '&ctx -> lock', '/* prefix */ mutex_unlock(&ctx->lock);', True, id='raw-comment-prefix'),
    pytest.param('pointer', '&ctx -> lock', 'mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->lock);', False, id='call-budget-accepted'),
    pytest.param('pointer', '&ctx -> lock', 'mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->other);mutex_unlock(&ctx->lock);', True, id='call-budget-refused'),
    pytest.param('pointer', '&ctx -> lock', '                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                mutex_unlock(&ctx->lock);', True, id='line-budget-refused'),
    pytest.param('pointer', '&ctx -> lock', 'mutex_unlock((((((((((((((((((((((((((((((((&ctx->lock))))))))))))))))))))))))))))))));', False, id='depth-budget-accepted'),
    pytest.param('pointer', '&ctx -> lock', 'mutex_unlock((((((((((((((((((((((((((((((((((&ctx->lock))))))))))))))))))))))))))))))))));', True, id='depth-budget-refused'),

])
def test_original_lock_api_token_spacing(context_kind, acquire, release, violation):
    """Budget/opaque/refusal fixtures test lexical admission, not C executions."""
    optional_source_pins()
    result = condition_smt.check_lock_discipline(function_source(context_kind, acquire, release))
    assert result.applicable is True, result
    assert result.violation_found is violation, result


@pytest.mark.fresh_process  # Launches a guarded child, which seals this process.
@pytest.mark.parametrize("context_kind,acquire,release,violation", [
    pytest.param('pointer', '&ctx -> lock', 'mutex_unlock(&ctx->lock);', False, id='spaced-acquire-compact-release'),
    pytest.param('pointer', '&ctx->lock', 'mutex_unlock(&ctx -> lock);', False, id='compact-acquire-spaced-release'),
    pytest.param('pointer', '&(ctx->lock)', 'mutex_unlock(((&ctx -> lock)));', False, id='wrappers-spaced-release'),
    pytest.param('pointer', '&ctx->child.lock', 'mutex_unlock(&ctx -> child . lock);', False, id='chain-spaced-release'),
    pytest.param('pointer', '&ctx -> lock', 'if (flag) mutex_unlock(&ctx->lock);', True, id='conditional-mixed'),
    pytest.param('pointer', '&ctx -> lock', 'consume(mutex_unlock(&ctx->lock));', True, id='nested-mixed'),
    pytest.param('pointer', '&ctx -> lock', 'sizeof(mutex_unlock(&ctx->lock));', True, id='sizeof-mixed'),
    pytest.param('pointer', '&ctx -> lock', 'print("mutex_unlock(&ctx->lock);");', True, id='string-mixed'),
    pytest.param('pointer', '&ctx -> lock', 'return; mutex_unlock(&ctx->lock);', True, id='early-return-mixed'),
    pytest.param('pointer', '&ctx->lock', 'mutex_unlock(&ctx - > lock);', None, id='split-arrow'),

])
def test_original_sweep_token_spacing(context_kind, acquire, release, violation):
    """Raw comment controls remain direct-only; sweep preprocessing differs."""
    optional_source_pins()
    from core.audit.sweep import run_smt_verb_direct
    result = run_smt_verb_direct(file_path="sample.c", function_name="Read",
                                 verb="check-lock-discipline",
                                 source=function_source(context_kind, acquire, release),
                                 hypothesis="return while the acquired mutex remains held")
    if violation is None:
        assert result.outcome == "inconclusive", result
        assert result.details == {"source_scope_status": "unavailable"}, result
        assert result.raw_output is None, result
        assert result.matches == [], result
        assert result.errors == [], result
        return
    assert result.outcome == ("confirmed" if violation else "inconclusive"), result
    assert result.details["violation_found"] is violation, result
    assert result.details["oracle_scope"] == "lexical-lock-discipline", result
