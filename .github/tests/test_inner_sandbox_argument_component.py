"""Pure argument-name validation and source-only caller ordering controls."""

import ast
import sys
from unittest.mock import patch as _import_path_patch
from typing import TYPE_CHECKING
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
_expected_profiles = (ROOT / 'core/sandbox/profiles.py').resolve()
if TYPE_CHECKING:
    from core.sandbox import profiles as PROFILES
else:
    with _import_path_patch.object(sys, 'path', [str(_expected_profiles.parent), *sys.path]):
        import profiles as PROFILES
if PROFILES.__file__ is None or Path(PROFILES.__file__).resolve() != _expected_profiles:
    raise ImportError('sandbox argument profiles belong to a different checkout')
if (PROFILES.__spec__ is None or PROFILES.__spec__.origin is None
        or Path(PROFILES.__spec__.origin).resolve() != _expected_profiles):
    raise ImportError('sandbox argument profiles have a foreign import origin')


def _message(names):
    return (
        'sandbox().run() does not accept sandbox kwargs '
        f'{names} — isolation is fixed by the enclosing '
        'sandbox() context. Open a new sandbox(...) block to change it.'
    )


class _Opaque:
    def __bool__(self):
        raise AssertionError('argument value must not be truth-tested')

    def __repr__(self):
        raise AssertionError('argument value must not be formatted')


class _KeysOnly(dict[str, object]):
    """Use actual kwargs dictionary semantics while trapping value retrieval."""

    def __init__(self, names: tuple[str, ...]):
        super().__init__((name, _Opaque()) for name in names)

    def __getitem__(self, name: str) -> object:
        raise AssertionError('validation must not retrieve argument values')


def test_tool_paths_uses_original_frozen_policy_and_exact_error():
    policy = PROFILES._SANDBOX_KWARGS
    assert isinstance(policy, frozenset) and 'tool_paths' in policy
    value = _Opaque()
    supplied = {'tool_paths': value}
    with pytest.raises(TypeError) as error:
        PROFILES._validate_inner_run_kwargs(supplied, policy)
    assert type(error.value) is TypeError
    assert str(error.value) == _message("['tool_paths']")
    assert list(supplied) == ['tool_paths'] and supplied['tool_paths'] is value


@pytest.mark.parametrize('names', [
    ('tool_paths', 'timeout', 'target', 'block_network'),
    ('block_network', 'target', 'timeout', 'tool_paths'),
])
def test_reserved_names_sorted_and_subprocess_name_omitted(names):
    supplied = {name: _Opaque() for name in names}
    identities = [(name, id(value)) for name, value in supplied.items()]
    with pytest.raises(TypeError) as error:
        PROFILES._validate_inner_run_kwargs(supplied, PROFILES._SANDBOX_KWARGS)
    assert str(error.value) == _message("['block_network', 'target', 'tool_paths']")
    assert [(name, id(value)) for name, value in supplied.items()] == identities


@pytest.mark.parametrize('names', [(), ('cwd', 'env', 'timeout', 'check', 'capture_output', 'text', 'encoding', 'input', 'stdin', 'stdout', 'stderr')])
def test_subprocess_arguments_and_empty_mapping_accepted_unchanged(names):
    supplied = {name: _Opaque() for name in names}
    identities = [(name, id(value)) for name, value in supplied.items()]
    assert PROFILES._validate_inner_run_kwargs(supplied, PROFILES._SANDBOX_KWARGS) is None
    assert [(name, id(value)) for name, value in supplied.items()] == identities


@pytest.mark.parametrize('names,rejected', [(('cwd', 'env'), False), (('cwd', 'tool_paths'), True)])
def test_only_names_read_from_mapping(names, rejected):
    supplied = _KeysOnly(names)
    if rejected:
        with pytest.raises(TypeError) as error:
            PROFILES._validate_inner_run_kwargs(supplied, PROFILES._SANDBOX_KWARGS)
        assert str(error.value) == _message("['tool_paths']")
    else:
        assert PROFILES._validate_inner_run_kwargs(supplied, PROFILES._SANDBOX_KWARGS) is None


def _assert_context_order(tree):
    owners = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == 'run' and any(isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == '_validate_inner_run_kwargs' for call in ast.walk(node))]
    assert len(owners) == 1
    owner = owners[0]
    assert [ast.unparse(decorator) for decorator in owner.decorator_list] == ['_guard_key_launch', '_own_input_spools']
    calls = [(index, statement.value) for index, statement in enumerate(owner.body) if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call) and isinstance(statement.value.func, ast.Name) and statement.value.func.id == '_validate_inner_run_kwargs']
    assert len(calls) == 1
    index, call = calls[0]
    assert ast.unparse(call) == '_validate_inner_run_kwargs(kwargs, _SANDBOX_KWARGS)'
    preflights = [i for i, statement in enumerate(owner.body) if isinstance(statement, ast.Try) and any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'prepare_key_descriptor_exclusion' for node in ast.walk(statement))]
    assert len(preflights) == 1 and preflights[0] < index
    preflight = owner.body[preflights[0]]
    assert isinstance(preflight, ast.Try)
    assert any(isinstance(node, ast.Raise) for handler in preflight.handlers for node in ast.walk(handler))
    failures = [i for i, statement in enumerate(owner.body) if isinstance(statement, ast.If) and '_key_launch_exclusions' in ast.unparse(statement.test) and any(isinstance(node, ast.Raise) for node in ast.walk(statement))]
    assert any(preflights[0] < failure < index for failure in failures)
    imports = [node for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module == 'profiles']
    assert any({'_SANDBOX_KWARGS', '_validate_inner_run_kwargs'} <= {alias.name for alias in node.names} for node in imports)


def test_context_keeps_original_preflight_before_name_validation():
    paths = [ROOT / 'core/sandbox/context.py']
    public_source = os.environ.get('OWNED_PUBLIC_CONTEXT_SOURCE')
    if public_source is not None:
        paths.append(Path(public_source))
    for path in paths:
        _assert_context_order(ast.parse(path.read_bytes()))
