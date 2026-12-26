"""Pure UDP filter decisions and isolated unguarded-wrapper comparisons only."""

import ast
import importlib
import os
from pathlib import Path
import sys
from types import ModuleType, SimpleNamespace

import pytest

from core.testing.module_registry import fresh_module_tree

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = 'owned_dns_policy_component'
REASON = ('Sandbox: network namespace unavailable; Landlock only restricts TCP, '
          'and the required seccomp UDP/DNS block cannot engage — refusing network-blocked execution.')
INSTRUCTIONS = ('Enable network namespaces, or select a seccomp-enabled profile with working libseccomp. '
                'degraded_net_deny=False explicitly accepts open egress on this fallback; '
                'a containment-floor waiver does not waive the required UDP/DNS filter.')


def _load(scoped, name, source):
    module = importlib.import_module(name)
    scoped.setitem(sys.modules, name, module)
    if module.__file__ is None or Path(module.__file__).resolve() != source.resolve():
        raise ImportError("DNS policy module belongs to a different source tree")
    if (module.__spec__ is None or module.__spec__.origin is None
            or Path(module.__spec__.origin).resolve() != source.resolve()):
        raise ImportError("DNS policy module has a foreign import origin")
    return module


@pytest.fixture
def policy(monkeypatch):
    names = [PACKAGE, PACKAGE + '.errors', PACKAGE + '.profiles']
    assert all(name not in sys.modules for name in names)
    with fresh_module_tree(PACKAGE), monkeypatch.context() as scoped:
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
    assert sorted(observed) == sorted([
        ('_make_preexec_fn', 'seccomp_block_udp'),
        ('_la_make_landlock', 'deny_all_udp'),
    ])
    audit_calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                   and isinstance(node.func, ast.Name) and node.func.id == '_la_make_seccomp']
    assert len(audit_calls) == 1
    audit = audit_calls[0]
    assert audit.keywords[0].arg is None
    request = audit.keywords[0].value
    assert isinstance(request, ast.Call) and isinstance(request.func, ast.Name)
    assert request.func.id == '_audit_fallback_network_options'
    assert [ast.unparse(arg) for arg in request.args] == ['seccomp_block_udp', '_demoted_net_deny']
    assert not request.keywords
    assert not any(keyword.arg in {'block_udp', 'audit_mode'} for keyword in audit.keywords)
    profiles_tree = ast.parse((ROOT / 'core/sandbox/profiles.py').read_bytes())
    builders = [node for node in profiles_tree.body if isinstance(node, ast.FunctionDef)
                and node.name == '_audit_fallback_network_options']
    assert len(builders) == 1
    returns = [node for node in ast.walk(builders[0]) if isinstance(node, ast.Return)]
    assert len(returns) == 1 and isinstance(returns[0].value, ast.Dict)
    fields = returns[0].value
    assert [ast.literal_eval(key) for key in fields.keys] == ['block_udp', 'audit_mode']
    assert ast.unparse(fields.values[0]) == '_fallback_udp_block(seccomp_block_udp, demoted_net_deny)'
    assert isinstance(fields.values[1], ast.Constant) and fields.values[1].value is True
    audit_before = os.environ.get('OWNED_AUDIT_POLICY_PRE_SOURCE')
    if audit_before is not None:
        before_tree = ast.parse(Path(audit_before).read_bytes())
        originals = [node for node in ast.walk(before_tree) if isinstance(node, ast.Call)
                     and isinstance(node.func, ast.Name) and node.func.id == '_la_make_seccomp']
        assert len(originals) == 1
        expanded = ast.parse(ast.unparse(audit), mode='eval').body
        assert isinstance(expanded, ast.Call)
        expanded.keywords = [
            ast.keyword(arg='block_udp', value=ast.parse('_fallback_udp_block(seccomp_block_udp, _demoted_net_deny)', mode='eval').body),
            ast.keyword(arg='audit_mode', value=ast.Constant(value=True)),
            *expanded.keywords[1:],
        ]
        assert ast.dump(expanded, include_attributes=False) == ast.dump(originals[0], include_attributes=False)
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



@pytest.mark.parametrize('platform', ['linux', 'darwin', 'win32'])
@pytest.mark.parametrize('capable', [False, True])
@pytest.mark.parametrize('ports', [False, True])
@pytest.mark.parametrize('demoted', [False, True])
def test_observed_network_fallback_mode_scalar_matrix(policy, platform, capable, ports, demoted):
    # The old constructor had separate capable/no-ports and capable/ports
    # branches; the old demotion branch admitted only capable/no-ports.
    construction_deny = platform != 'darwin' and capable and not ports
    construction_allowlist = platform != 'darwin' and capable and ports
    demotion_deny = platform != 'darwin' and capable and not ports
    expected = ('deny-all' if (demotion_deny if demoted else construction_deny)
                else 'allowlist' if not demoted and construction_allowlist
                else 'unavailable')
    mode = policy.profiles._degraded_network_fallback_mode(
        platform, landlock_net_capable=capable,
        allowed_tcp_ports_present=ports, demoted=demoted,
    )
    assert mode == expected
    assert mode in {'deny-all', 'allowlist', 'unavailable'}


def test_fallback_mode_wiring_preserves_lazy_queries_and_original_guards():
    tree = ast.parse((ROOT / 'core/sandbox/context.py').read_bytes())
    def dump(node):
        return ast.dump(node, include_attributes=False)

    def value_for(name):
        matches = [node for node in ast.walk(tree) if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
        assert len(matches) == 1
        return matches[0]

    capable = value_for('_ll_net_capable')
    expected_capable = ast.parse('sys.platform != "darwin" and check_landlock_available() and _get_landlock_abi() >= 4', mode='eval').body
    assert dump(capable.value) == dump(expected_capable)
    demoted_capable = value_for('_demoted_landlock_net_capable')
    expected_demoted = ast.parse('landlock_available and _get_landlock_abi() >= 4', mode='eval').body
    assert dump(demoted_capable.value) == dump(expected_demoted)
    for assignment, capability, demoted in [
        (value_for('_network_fallback_mode'), '_ll_net_capable', False),
        (value_for('_demoted_network_fallback_mode'), '_demoted_landlock_net_capable', True),
    ]:
        call = assignment.value
        assert isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
        assert call.func.id == '_degraded_network_fallback_mode'
        assert [ast.unparse(arg) for arg in call.args] == ['sys.platform']
        fields = {keyword.arg: keyword.value for keyword in call.keywords}
        assert ast.unparse(fields['landlock_net_capable']) == capability
        expected_ports = ast.parse(f'bool(allowed_tcp_ports) if {capability} else False', mode='eval').body
        assert dump(fields['allowed_tcp_ports_present']) == dump(expected_ports)
        if demoted:
            assert isinstance(fields['demoted'], ast.Constant) and fields['demoted'].value is True
        else:
            assert 'demoted' not in fields
    udp_guards = [node for node in ast.walk(tree) if isinstance(node, ast.If)
                  and isinstance(node.test, ast.Name) and node.test.id == '_ll_net_capable'
                  and any(isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == '_degraded_udp_filter_policy' for call in ast.walk(node))]
    assert len(udp_guards) == 1
    assert capable.lineno < udp_guards[0].lineno < value_for('_network_fallback_mode').lineno
    assert udp_guards[0].end_lineno < value_for('_network_fallback_mode').lineno
    outer_test = ast.parse('sys.platform == "linux" and not effectively_disabled and need_unshare and block_network and degraded_net_deny', mode='eval').body
    outers = [node for node in ast.walk(tree) if isinstance(node, ast.If) and dump(node.test) == dump(outer_test)]
    assert len(outers) == 1 and outers[0].lineno < demoted_capable.lineno
    runs = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == 'run'
            and any(isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == 'prepare_key_descriptor_exclusion' for call in ast.walk(node))]
    assert len(runs) == 1
    assert [ast.unparse(decorator) for decorator in runs[0].decorator_list] == ['_guard_key_launch', '_own_input_spools']
    preflight = next(node for node in ast.walk(runs[0]) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'prepare_key_descriptor_exclusion')
    assert preflight.lineno < outers[0].lineno
    original_path = os.environ.get('OWNED_NETWORK_MODE_PRE_SOURCE')
    if original_path is not None:
        before = ast.parse(Path(original_path).read_bytes())
        assert _result_stamps(tree) == _result_stamps(before)
        assert dump(udp_guards[0]) in [dump(node) for node in ast.walk(before) if isinstance(node, ast.If)]
        original_runtime = ast.parse('landlock_available and _get_landlock_abi() >= 4 and not allowed_tcp_ports', mode='eval').body
        assert sum(isinstance(node, ast.If) and dump(node.test) == dump(original_runtime) for node in ast.walk(before)) == 1

        def selected_calls(source_tree, name):
            return [dump(node) for node in ast.walk(source_tree) if isinstance(node, ast.Call)
                    and ((isinstance(node.func, ast.Name) and node.func.id == name)
                         or (isinstance(node.func, ast.Attribute) and node.func.attr == name))]

        assert selected_calls(tree, '_degraded_untrusted_waiver') == selected_calls(before, '_degraded_untrusted_waiver')
        assert selected_calls(tree, 'SandboxSetupError') == selected_calls(before, 'SandboxSetupError')


@pytest.mark.parametrize('existing,demoted,expected', [
    (False, False, False), (False, True, True),
    (True, False, True), (True, True, True),
])
def test_audit_filter_request_keeps_udp_denial_and_literal_audit_mode(policy, existing, demoted, expected):
    options = policy.profiles._audit_fallback_network_options(existing, demoted)
    assert type(options) is dict
    assert options == {'block_udp': expected, 'audit_mode': True}
    assert options['block_udp'] is expected and options['audit_mode'] is True
    assert set(options) == {'block_udp', 'audit_mode'}
