"""Optional certification failures do not replace sandbox execution policy."""

import ast
from pathlib import Path

import pytest

from core.llm.budget_errors import LLMBudgetExceededError
from core.sandbox import _spawn
from core.sandbox.errors import SandboxSetupError


_UNAVAILABLE_REASONS = (
    "private PID namespace retirement is unavailable",
    "native terminal certification is unavailable for this owner set",
)


def _original_disable_call(reason, owner):
    """Exercise the actual parent-only helper and marker without launching."""
    source = Path(_spawn.__file__)
    tree = ast.parse(source.read_text())
    run = next(node for node in tree.body
               if isinstance(node, ast.FunctionDef) and node.name == "run_sandboxed")
    disable = next(node for node in run.body
                   if isinstance(node, ast.FunctionDef)
                   and node.name == "_disable_native_retirement")
    calls = [node for node in ast.walk(run)
             if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Name)
             and node.func.id == "_disable_native_retirement"
             and any(isinstance(value, ast.Constant) and value.value == reason
                     for value in ast.walk(node))]
    assert len(calls) == 1
    factory = ast.parse(
        "def invoke(owner):\n"
        "    _native_retirement_owner = owner\n"
        "    _native_retirement_terminal_type = LLMBudgetExceededError\n"
    ).body[0]
    assert isinstance(factory, ast.FunctionDef)
    factory.body.extend((disable, ast.Expr(value=calls[0]),
                         ast.Return(value=ast.Name(
                             id="_native_retirement_owner", ctx=ast.Load()))))
    module = ast.fix_missing_locations(ast.Module(body=[factory], type_ignores=[]))
    namespace = {
        "LLMBudgetExceededError": LLMBudgetExceededError,
        "SandboxSetupError": SandboxSetupError,
        "_finish_native_retirement_transport": _spawn._finish_native_retirement_transport,
    }
    exec(compile(module, str(source), "exec"), namespace)
    return namespace["invoke"](owner)


class _Owner:
    def __init__(self, cleanup_error=None):
        self.errors = []
        self.cleanup_error = cleanup_error

    def fail_native_cleanup(self, error):
        self.errors.append(error)
        if self.cleanup_error is not None:
            raise self.cleanup_error


@pytest.mark.parametrize("reason", _UNAVAILABLE_REASONS)
def test_optional_certification_records_negative_and_disables_owner(reason):
    owner = _Owner()
    assert _original_disable_call(reason, owner) is None
    assert len(owner.errors) == 1
    assert type(owner.errors[0]) is RuntimeError
    assert str(owner.errors[0]) == reason


@pytest.mark.parametrize("reason", _UNAVAILABLE_REASONS)
@pytest.mark.parametrize("error_type", (
    SandboxSetupError, LLMBudgetExceededError, KeyboardInterrupt,
))
def test_optional_certification_preserves_actual_protected_cleanup(reason, error_type):
    fault = error_type("original protected cleanup failure")
    owner = _Owner(fault)
    with pytest.raises(error_type) as caught:
        _original_disable_call(reason, owner)
    assert caught.value is fault
    assert len(owner.errors) == 1
    assert type(owner.errors[0]) is RuntimeError


def test_disabled_profile_keeps_metadata_protection_refusal(monkeypatch):
    from core.sandbox import seccomp

    def forbidden():
        raise AssertionError("disabled profile reached a native availability probe")

    monkeypatch.setattr(seccomp, "check_seccomp_available", forbidden)
    assert seccomp._make_seccomp_preexec(None) is None
    with pytest.raises(seccomp.KeyMetadataProtectionRefused):
        seccomp._make_seccomp_preexec(None, deny_metadata_mutation=True)
