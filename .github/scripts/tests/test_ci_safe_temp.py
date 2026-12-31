"""Finite Linux CI temporary-placement controls; no key or native backend use."""
from functools import cache
from pathlib import Path
import sys
from unittest import mock

import pytest



# Free-standing controls never enter the original root-creation class.
@cache
def _parent_provider_source():
    import yaml
    action = Path(__file__).resolve().parents[2] / 'actions/ci-safe-temp/action.yml'
    data = yaml.safe_load(action.read_text())
    runs = [step['run'] for step in data['runs']['steps']
            if isinstance(step.get('run'), str) and 'ci_safe_temp.py' in step['run']]
    assert len(runs) == 1
    marker = "<<'PY_PARENT'\n"
    assert runs[0].count(marker) == 1
    provider, tail = runs[0].split(marker, 1)[1].split('\nPY_PARENT\n', 1)
    assert tail.strip()
    return runs[0], provider


def _evaluate_parent_locator(environ, *, home='/home/owned-account', account_error=None):
    import contextlib
    import io
    from types import ModuleType, SimpleNamespace
    _, provider = _parent_provider_source()
    account = ModuleType('pwd')
    lookup = mock.Mock(return_value=SimpleNamespace(pw_dir=home), side_effect=account_error)
    setattr(account, 'getpwuid', lookup)
    uid = mock.Mock(return_value=6042)
    provider_os = ModuleType('os')
    setattr(provider_os, 'environ', dict(environ))
    setattr(provider_os, 'geteuid', uid)
    stdout, stderr = io.StringIO(), io.StringIO()
    status = 0
    # Actual locator, inert account/env modules; no host lookup/helper/admission.
    with mock.patch.dict(sys.modules, {'os': provider_os, 'pwd': account}), \
            contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        try:
            exec(compile(provider, '<owned-action-parent-locator>', 'exec'), {})
        except SystemExit as error:
            status = error.code if isinstance(error.code, int) else 1
    return status, stdout.getvalue(), lookup, uid


@pytest.mark.parametrize('parent', ['/home/owned image parent', '/runner/owned'])
def test_explicit_parent_locator_precedes_account_home(parent):
    status, output, lookup, uid = _evaluate_parent_locator({
        'RAPTOR_CI_TEMP_PARENT': parent, 'HOME': '/run/ignored-home',
        'XDG_RUNTIME_DIR': '/run/ignored-runtime',
    })
    assert status == 0 and output == parent + '\n'
    lookup.assert_not_called()
    uid.assert_not_called()


def test_parent_locator_uses_effective_account_home_not_environment():
    status, output, lookup, uid = _evaluate_parent_locator({
        'HOME': '/home/unrelated-environment', 'XDG_RUNTIME_DIR': '/run/ignored-runtime',
    })
    assert status == 0 and output == '/home/owned-account\n'
    uid.assert_called_once_with()
    lookup.assert_called_once_with(6042)


@pytest.mark.parametrize('parent', [
    '', 'relative', '/run', '/run/user/6042', '/home/x\n', '/home/x\r',
    '/home/x\0bad', '//home/x', '/home/./x', '/home/../x',
])
def test_invalid_explicit_parent_refuses_without_account_fallback(parent):
    status, output, lookup, uid = _evaluate_parent_locator({'RAPTOR_CI_TEMP_PARENT': parent})
    assert status != 0 and output == ''
    lookup.assert_not_called()
    uid.assert_not_called()


@pytest.mark.parametrize('home', ['', None])
def test_missing_account_parent_locator_refuses(home):
    status, output, lookup, uid = _evaluate_parent_locator({}, home=home)
    assert status != 0 and output == ''
    uid.assert_called_once_with()
    lookup.assert_called_once_with(6042)


@pytest.mark.parametrize('failure', [KeyError('owned missing account'), OSError('owned account failure')])
def test_account_lookup_failure_does_not_invent_parent(failure):
    status, output, lookup, _ = _evaluate_parent_locator({}, account_error=failure)
    assert status != 0 and output == ''
    lookup.assert_called_once_with(6042)






def test_image_parent_declaration_restores_existing_workdir():
    path = Path(__file__).resolve().parents[2] / 'docker/ci-deps.Dockerfile'
    declarations = [line.strip() for line in path.read_text().splitlines()
                    if line.strip().startswith(('WORKDIR ', 'ENV RAPTOR_CI_TEMP_PARENT='))]
    assert declarations == [
        'WORKDIR /home/raptor-ci-temp',
        'ENV RAPTOR_CI_TEMP_PARENT=/home/raptor-ci-temp',
        'WORKDIR /opt/raptor-ci',
    ]


def test_image_caller_passes_declared_parent_to_existing_action():
    import yaml
    path = Path(__file__).resolve().parents[2] / 'workflows/_tier.yml'
    data = yaml.safe_load(path.read_text())
    owners = [step for step in data['jobs']['image']['steps']
              if step.get('uses') == './.github/actions/ci-safe-temp']
    assert len(owners) == 1
    assert owners[0]['env']['RAPTOR_CI_TEMP_PARENT'] == '/home/raptor-ci-temp'
