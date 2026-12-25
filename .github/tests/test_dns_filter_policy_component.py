"""Pure UDP filter decisions and isolated unguarded-wrapper comparisons only."""

import ast
import importlib.util
import os
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = 'owned_dns_policy_component'
REASON = ('Sandbox: network namespace unavailable; Landlock only restricts TCP, '
          'and the required seccomp UDP/DNS block cannot engage — refusing network-blocked execution.')
INSTRUCTIONS = ('Enable network namespaces, or select a seccomp-enabled profile with working libseccomp. '
                'degraded_net_deny=False explicitly accepts open egress on this fallback; '
                'a containment-floor waiver does not waive the required UDP/DNS filter.')


def _load(scoped, name, source):
    spec = importlib.util.spec_from_file_location(name, source)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    scoped.setitem(sys.modules, name, module)
    spec.loader.exec_module(module)
    assert Path(module.__file__).resolve() == source.resolve()
    return module


@pytest.fixture
def policy(monkeypatch):
    names = [PACKAGE, PACKAGE + '.errors', PACKAGE + '.profiles']
    assert all(name not in sys.modules for name in names)
    with monkeypatch.context() as scoped:
        package = ModuleType(PACKAGE)
        package.__path__ = [str(ROOT / 'core/sandbox')]
        scoped.setitem(sys.modules, PACKAGE, package)
        errors = _load(scoped, PACKAGE + '.errors', ROOT / 'core/sandbox/errors.py')
        profiles = _load(scoped, PACKAGE + '.profiles', ROOT / 'core/sandbox/profiles.py')
        yield SimpleNamespace(errors=errors, profiles=profiles)

ORIGINAL_WRAPPER = 'def _require_degraded_udp_filter(seccomp_profile: str | None) -> None:\n    """Refuse a TCP-only Landlock fallback when seccomp cannot block UDP.\n\n    A profile without seccomp cannot supply the missing UDP layer.\n    Profile selection does not waive block_network; callers accepting\n    unrestricted fallback networking must use degraded_net_deny=False.\n    Explicitly disabled runs are handled before this gate.\n    """\n    if (not seccomp_profile or seccomp_profile == "none"\n            or not check_seccomp_available()):\n        from .errors import SandboxSetupError\n        raise SandboxSetupError(\n            "Sandbox: network namespace unavailable; Landlock only "\n            "restricts TCP, and the required seccomp UDP/DNS block "\n            "cannot engage \\N{em dash} refusing network-blocked execution.",\n            "Enable network namespaces, or select a seccomp-enabled "\n            "profile with working libseccomp. "\n            "degraded_net_deny=False explicitly accepts open egress "\n            "on this fallback; a containment-floor waiver does not "\n            "waive the required UDP/DNS filter.",\n        )\n'


@pytest.mark.parametrize('profile', [None, '', 'none', 'full', 'debug'])
@pytest.mark.parametrize('available', [False, True])
@pytest.mark.parametrize('strict', [False, True])
def test_original_profile_and_observed_availability_policy(policy, profile, available, strict):
    expected = profile in {'full', 'debug'} and available
    if strict or expected:
        result = policy.profiles._degraded_udp_filter_policy(profile, available, strict_required=strict)
        assert result is expected
    else:
        with pytest.raises(policy.errors.SandboxSetupError) as caught:
            policy.profiles._degraded_udp_filter_policy(profile, available)
        assert type(caught.value) is policy.errors.SandboxSetupError
        assert caught.value.reason == REASON
        assert caught.value.instructions == INSTRUCTIONS
        assert caught.value.setup_category is None
        assert not isinstance(caught.value, Exception)


@pytest.mark.parametrize('existing,demoted,expected', [
    (False, False, False), (False, True, True),
    (True, False, True), (True, True, True),
])
def test_filter_rebuild_carries_either_udp_denial_source(policy, existing, demoted, expected):
    assert policy.profiles._fallback_udp_block(existing, demoted) is expected


def _wrapper(source, filename, policy, probe):
    tree = ast.parse(source)
    matches = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == '_require_degraded_udp_filter']
    assert len(matches) == 1 and not matches[0].decorator_list
    node = matches[0]
    allowed = {'bool', 'check_seccomp_available', '_degraded_udp_filter_policy', 'SandboxSetupError'}
    assert all(isinstance(call.func, ast.Name) and call.func.id in allowed for call in ast.walk(node) if isinstance(call, ast.Call))
    assert not any(isinstance(child, (ast.AsyncFunctionDef, ast.ClassDef)) for child in ast.walk(node))
    namespace = {'__name__': PACKAGE + '.wrapper', '__package__': PACKAGE,
                 'check_seccomp_available': probe,
                 '_degraded_udp_filter_policy': policy.profiles._degraded_udp_filter_policy}
    # Only this undecorated policy wrapper is compiled, never sandbox()/run().
    exec(compile(ast.Module(body=[node], type_ignores=[]), filename, 'exec'), namespace)
    return namespace['_require_degraded_udp_filter']


@pytest.mark.parametrize('profile', [None, '', 'none', 'full', 'debug'])
@pytest.mark.parametrize('available', [False, True])
def test_original_and_current_unguarded_wrapper_keep_lazy_probe_order(policy, profile, available):
    sources = [(ORIGINAL_WRAPPER, 'original_udp_wrapper.py'),
               ((ROOT / 'core/sandbox/context.py').read_text(), str(ROOT / 'core/sandbox/context.py'))]
    outcomes = []
    for source, filename in sources:
        calls = []

        def probe():
            calls.append('capability')
            return available

        wrapper = _wrapper(source, filename, policy, probe)
        try:
            result = wrapper(profile)
        except policy.errors.SandboxSetupError as error:
            outcome = ('refused', type(error), error.reason, error.instructions, error.setup_category)
        else:
            outcome = ('returned', result)
        assert calls == (['capability'] if profile in {'full', 'debug'} else [])
        outcomes.append(outcome)
    assert outcomes[0] == outcomes[1]


@pytest.mark.parametrize('error', [RuntimeError('owned capability failure'), KeyboardInterrupt('owned interrupt'), SystemExit(7)])
def test_valid_profile_propagates_original_probe_failure_identity(policy, error):
    for source in [ORIGINAL_WRAPPER, (ROOT / 'core/sandbox/context.py').read_text()]:
        calls = []

        def probe():
            calls.append('capability')
            raise error

        wrapper = _wrapper(source, 'owned_unguarded_wrapper.py', policy, probe)
        with pytest.raises(type(error)) as caught:
            wrapper('full')
        assert caught.value is error and calls == ['capability']


def _result_stamps(tree):
    return [ast.dump(node, include_attributes=False) for node in ast.walk(tree)
            if isinstance(node, ast.Assign)
            and any('sandbox_info' in ast.unparse(target) for target in node.targets)]


def test_original_builder_fields_result_stamps_and_key_order_remain_source_only():
    tree = ast.parse((ROOT / 'core/sandbox/context.py').read_bytes())
    observed = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
            continue
        for keyword in node.keywords:
            value = keyword.value
            if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id == '_fallback_udp_block':
                assert [ast.unparse(arg) for arg in value.args] == ['seccomp_block_udp', '_demoted_net_deny']
                observed.append((node.func.id, keyword.arg))
                if node.func.id == '_la_make_seccomp':
                    mode = next(item.value for item in node.keywords if item.arg == 'audit_mode')
                    assert isinstance(mode, ast.Constant) and mode.value is True
    assert sorted(observed) == sorted([
        ('_make_preexec_fn', 'seccomp_block_udp'),
        ('_la_make_landlock', 'deny_all_udp'),
        ('_la_make_seccomp', 'block_udp'),
    ])
    stamps = [node for node in ast.walk(tree) if isinstance(node, ast.Assign)
              and any(ast.unparse(target) == "result.sandbox_info['degraded_net_deny']" for target in node.targets)]
    assert len(stamps) == 1 and isinstance(stamps[0].value, ast.Constant) and stamps[0].value.value is True
    runs = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == 'run'
            and any(isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == 'prepare_key_descriptor_exclusion' for call in ast.walk(node))]
    assert len(runs) == 1
    run = runs[0]
    assert [ast.unparse(node) for node in run.decorator_list] == ['_guard_key_launch', '_own_input_spools']
    preflight = next(node for node in ast.walk(run) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'prepare_key_descriptor_exclusion')
    gates = [node for node in ast.walk(run) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == '_require_degraded_udp_filter']
    assert gates and all(preflight.lineno < gate.lineno for gate in gates)
    failures = [node for node in run.body if isinstance(node, ast.If) and '_key_launch_exclusions' in ast.unparse(node.test) and any(isinstance(child, ast.Raise) for child in ast.walk(node))]
    assert failures and all(preflight.lineno < node.lineno < min(gate.lineno for gate in gates) for node in failures)
    original_path = os.environ.get('OWNED_DNS_POLICY_PRE_SOURCE')
    if original_path is not None:
        assert _result_stamps(tree) == _result_stamps(ast.parse(Path(original_path).read_bytes()))
