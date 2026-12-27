"""Cache identity changes follow dependency, interpreter and host changes."""
from __future__ import annotations

from copy import deepcopy
import importlib
import hashlib
import os
import re
import shlex
import shutil
import subprocess
import sys
import json
from pathlib import Path

import pytest

from core.testing.module_registry import fresh_module_tree

SCRIPTS = Path(__file__).resolve().parents[1]
ROOT = SCRIPTS.parents[1]
with fresh_module_tree('ci_cache_key'), fresh_module_tree('ci_workflow_yaml'):
    _original_sys_path = sys.path
    try:
        sys.path = [str(SCRIPTS), *_original_sys_path]
        cache = importlib.import_module('ci_cache_key')
        workflow_source = importlib.import_module('ci_workflow_yaml')
        for _module, _filename in (
            (cache, 'ci_cache_key.py'),
            (workflow_source, 'ci_workflow_yaml.py'),
        ):
            _expected = SCRIPTS / _filename
            if not isinstance(_module.__file__, str) or Path(_module.__file__).resolve() != _expected:
                raise ImportError('cache test helper resolved outside script directory')
            if (_module.__spec__ is None or not isinstance(_module.__spec__.origin, str)
                    or Path(_module.__spec__.origin).resolve() != _expected):
                raise ImportError('cache test helper has an unexpected source origin')
    finally:
        sys.path = _original_sys_path

HOST = dict(system='Linux', machine='x86_64', release={'ID': 'ubuntu', 'VERSION_ID': '24.04'},
            libc=['glibc', '2.39'], image_os='ubuntu24', image_version='20261101.1')
PYTHON = dict(implementation='cpython', version='3.14.4', cache_tag='cpython-314',
              abi='cpython-314-x86_64-linux-gnu', base_prefix='/opt/python/3.14.4', base_executable='/opt/python/3.14.4/bin/python')


@pytest.fixture
def repo(tmp_path):
    (tmp_path / 'uv.lock').write_text('version = 1\n')
    (tmp_path / 'pyproject.toml').write_text('[project]\nname = "owned"\n')
    return tmp_path


def key(repo, **kwargs):
    return cache.venv_key(repo, HOST, PYTHON, **kwargs)


def test_unchanged_inputs_share_the_exact_identity(repo):
    assert key(repo) == cache.venv_key(repo, deepcopy(HOST), deepcopy(PYTHON))
    assert key(repo).startswith('venv-v3-')


@pytest.mark.parametrize('name', ['uv.lock', 'pyproject.toml', 'uv.toml', '.github/actions/setup-venv/action.yml'])
def test_install_input_changes_invalidate_the_environment(repo, name):
    before = key(repo)
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('changed = true\n')
    assert key(repo) != before


@pytest.mark.parametrize('field,value', [('system', 'Darwin'), ('machine', 'aarch64'),
                                        ('release', {'ID': 'ubuntu', 'VERSION_ID': '26.04'}),
                                        ('libc', ['musl', '1.2']), ('image_version', '20261108.1')])
def test_native_environments_do_not_cross_host_abis(repo, field, value):
    host = deepcopy(HOST)
    host[field] = value
    assert cache.venv_key(repo, host, PYTHON) != key(repo)


@pytest.mark.parametrize('field,value', [('implementation', 'pypy'), ('version', '3.14.5'),
                                        ('abi', 'cpython-314t-x86_64-linux-gnu'),
                                        ('base_prefix', '/new/python/3.14.4'),
                                        ('base_executable', '/new/python/bin/python')])
def test_interpreter_build_and_location_changes_invalidate_the_environment(repo, field, value):
    interpreter = deepcopy(PYTHON)
    interpreter[field] = value
    assert cache.venv_key(repo, HOST, interpreter) != key(repo)


@pytest.mark.parametrize('kwargs', [dict(export_args='--extra web'), dict(export_args='--no-dev'), dict(export_args='--no-dev --extra cvss'),
                                      dict(export_args='--extra cvss'), dict(prefix='venv-web'), dict(venv_path='other-venv'), dict(install_method='sync')])
def test_profile_and_workspace_locations_cannot_collide(repo, kwargs):
    assert key(repo, **kwargs) != key(repo)


def test_another_checkout_cannot_receive_old_console_script_shebangs(repo):
    other = repo / 'other'
    other.mkdir()
    for name in ('uv.lock', 'pyproject.toml'):
        (other / name).write_bytes((repo / name).read_bytes())
    assert key(other) != key(repo)


@pytest.mark.parametrize('prefix', ['', 'bad\nkey', 'bad/prefix'])
def test_invalid_prefix_cannot_enter_github_output(repo, prefix):
    with pytest.raises(ValueError):
        key(repo, prefix=prefix)


def test_missing_locked_inputs_do_not_produce_a_usable_key(repo):
    (repo / 'uv.lock').unlink()
    with pytest.raises(OSError):
        key(repo)


def test_locked_group_selection_and_resolution_are_part_of_the_identity(repo):
    (repo / 'pyproject.toml').write_text(
        '[dependency-groups]\nsandbox-wrappers = ["capstone>=5.0.8"]\n')
    selected = key(repo, export_args='--group sandbox-wrappers')
    assert selected != key(repo)
    (repo / 'uv.lock').write_text('version = 1\n# capstone 5.0.9\n')
    assert key(repo, export_args='--group sandbox-wrappers') != selected


def test_cli_passes_selected_dependency_groups_into_the_identity(repo, monkeypatch):
    monkeypatch.chdir(repo)
    monkeypatch.setattr(cache, 'host_identity', lambda: deepcopy(HOST))
    monkeypatch.setattr(cache, 'interpreter_identity', lambda: deepcopy(PYTHON))
    monkeypatch.setenv('VENV_CACHE_PREFIX', 'venv')
    monkeypatch.setenv('VENV_CACHE_EXPORT_ARGS', '--group sandbox-wrappers')
    monkeypatch.setenv('VENV_CACHE_INSTALL_METHOD', 'export')
    monkeypatch.setenv('VENV_PATH', '.venv')
    output = repo / 'output'
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    assert cache.main([]) == 0
    values = dict(line.split('=', 1) for line in output.read_text().splitlines())
    assert values['key'] == key(repo, export_args='--group sandbox-wrappers')


@pytest.fixture
def tool_repo(repo):
    location = repo / '.github/scripts/codeql-cli.json'
    location.parent.mkdir(parents=True)
    location.write_bytes((SCRIPTS / 'codeql-cli.json').read_bytes())
    return repo


def test_codeql_checksum_change_invalidates_even_an_unchanged_version(tool_repo):
    before = cache.codeql_metadata(tool_repo, HOST)
    path = tool_repo / '.github/scripts/codeql-cli.json'
    data = json.loads(path.read_text())
    data['sha256'] = 'a' * 64
    path.write_text(json.dumps(data))
    after = cache.codeql_metadata(tool_repo, HOST)
    assert before['version'] == after['version']
    assert before['key'] != after['key']


def test_portable_codeql_archive_does_not_invalidate_on_image_or_python_updates(tool_repo):
    host = dict(HOST, image_version='20261201.1', release={'ID': 'ubuntu', 'VERSION_ID': '26.04'})
    assert cache.codeql_metadata(tool_repo, host)['key'] == cache.codeql_metadata(tool_repo, HOST)['key']


@pytest.mark.parametrize('field,value', [('version', '2; command'), ('sha256', 'not-a-sha'), ('libraries_ref', 'main')])
def test_codeql_metadata_is_validated_before_reaching_shell_or_checkout(tool_repo, field, value):
    path = tool_repo / '.github/scripts/codeql-cli.json'
    data = json.loads(path.read_text())
    data[field] = value
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        cache.codeql_metadata(tool_repo, HOST)


def test_wrong_codeql_architecture_fails_before_cache_restore(tool_repo):
    with pytest.raises(ValueError, match='Linux x64'):
        cache.codeql_metadata(tool_repo, dict(HOST, machine='aarch64'))


def test_cli_outputs_are_small_and_the_week_does_not_affect_venv_identity(repo, monkeypatch):
    monkeypatch.chdir(repo)
    monkeypatch.setattr(cache, 'host_identity', lambda: deepcopy(HOST))
    monkeypatch.setattr(cache, 'interpreter_identity', lambda: deepcopy(PYTHON))
    monkeypatch.setenv('VENV_CACHE_PREFIX', 'venv')
    monkeypatch.setenv('VENV_CACHE_EXPORT_ARGS', '')
    monkeypatch.setenv('VENV_PATH', '.venv')
    output = repo / 'output'
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    assert cache.main([]) == 0
    values = dict(line.split('=', 1) for line in output.read_text().splitlines())
    assert values['key'] == key(repo)
    assert 'week' in values
    assert len(output.read_bytes()) < 512


def _source_step_scopes(text):
    try:
        return workflow_source.step_scopes(text)
    except workflow_source.SourceError as exc:
        raise AssertionError('unsupported workflow source') from exc


def test_all_assembled_venv_producers_and_consumers_use_the_same_helper():
    files = [ROOT / '.github/workflows/tests.yml', ROOT / '.github/actions/setup-venv/action.yml']
    for path in files:
        consumers = 0
        for steps in _source_step_scopes(path.read_text()):
            scoped_consumers = 0
            for step in steps:
                inputs = step.get('with', {})
                if inputs.get('path') == '${{ env.VENV_PATH }}':
                    assert inputs.get('key') == '${{ steps.venv-key.outputs.key }}', f'missing or wrong cache key in {path}'
                    scoped_consumers += 1
            if scoped_consumers:
                assert any(step.get('id') == 'venv-key' and
                           step.get('run', '').strip() == 'python3 .github/scripts/ci_cache_key.py'
                           for step in steps), path
                consumers += scoped_consumers
        assert consumers, f'no venv cache consumers discovered in {path}'
    composite = _source_step_scopes(files[1].read_text())
    assert any(step.get('env', {}).get('VENV_CACHE_EXPORT_ARGS') == '${{ inputs.uv-export-extra-args }}'
               for steps in composite for step in steps)
    assert all('restore-keys' not in step.get('with', {}) for steps in composite for step in steps)


def test_native_tool_cache_is_platform_scoped_refreshes_weekly_and_can_miss():
    workflow = (ROOT / '.github/workflows/nightly.yml').read_text()
    block = workflow.split('      - name: Restore apt toolchain cache', 1)[1].split('      - name: Install binary-analysis', 1)[0]
    assert 'continue-on-error: true' in block
    assert 'steps.native_venv.outputs.platform-key' in block
    assert 'steps.native_venv.outputs.week' in block
    assert 'APT_CACHE_USABLE:' in workflow
    assert '[[ "$APT_CACHE_USABLE" == true ]] && ls' in workflow
    scopes = [steps for steps in _source_step_scopes(workflow)
              if any(step.get('with', {}).get('path') == '${{ runner.temp }}/java-log-codeql'
                     for step in steps)]
    assert scopes, 'no CodeQL cache consumers discovered'
    for steps in scopes:
        input_maps = [step.get('with', {}) for step in steps]
        for inputs in input_maps:
            if inputs.get('path') == '${{ runner.temp }}/java-log-codeql':
                assert inputs.get('key') == '${{ steps.codeql_identity.outputs.key }}', 'missing or wrong CodeQL cache key'
        assert any(step.get('id') == 'codeql_identity' and
                   step.get('run', '').strip() == 'python3 .github/scripts/ci_cache_key.py --kind codeql'
                   for step in steps)
        assert any(step.get('env', {}).get('CODEQL_VERSION') == '${{ steps.codeql_identity.outputs.version }}' and
                   step.get('env', {}).get('CODEQL_SHA256') == '${{ steps.codeql_identity.outputs.sha256 }}'
                   for step in steps)
        assert any(inputs.get('repository') == 'github/codeql' for inputs in input_maps), 'missing library checkout inputs in this job'
    pin = json.loads((SCRIPTS / 'codeql-cli.json').read_text())['libraries_ref']
    assert re.fullmatch(r'[0-9a-f]{40}', pin)
    checkout_inputs = [step.get('with', {}) for steps in _source_step_scopes(workflow)
                       for step in steps if step.get('with', {}).get('repository') == 'github/codeql']
    assert checkout_inputs, 'no matching CodeQL libraries discovered'
    for checkout in checkout_inputs:
        assert checkout.get('ref') == pin, 'library checkout must use the exact immutable pin'
        assert checkout.get('persist-credentials') == 'false', 'library checkout must disable credential persistence'



def test_bytecode_restores_are_optional_and_prefix_hits_validate_entries():
    workflow = (ROOT / '.github/workflows/tests.yml').read_text()
    try:
        jobs = workflow_source.load_mapping(workflow).get('jobs', {})
    except workflow_source.SourceError as exc:
        raise AssertionError('unsupported workflow source') from exc
    assert isinstance(jobs, dict), 'literal workflow jobs required'
    job = jobs.get('python-unit-tests-fast', {})
    assert isinstance(job, dict), 'literal fast-test job required'
    steps = job.get('steps', [])
    assert isinstance(steps, list) and all(isinstance(step, dict) for step in steps)
    caches = [step for step in steps if step.get('id') == 'pycache']
    assert len(caches) == 1, 'unique bytecode cache owner required'
    assert caches[0].get('continue-on-error') == 'true'
    block = workflow.split('        id: pycache\n', 1)[1].split('      - name: Start LLM hostname tripwire', 1)[0]
    assert "steps.pycache.outcome != 'success' || steps.pycache.outputs.cache-hit != 'true'" in block
    assert 'steps.fast_venv.outputs.cache-key' in block
    assert "'packages/**/*.py', '*.py'" in block
    assert '\n            __pycache__\n' in block
    assert "'*.py', '.github/scripts/compile_checked_bytecode.py'" in block
    assert 'python .github/scripts/compile_checked_bytecode.py core packages *.py' in block


def test_builder_interpreter_is_the_one_fingerprinted_before_restore():
    for name in ('.github/actions/setup-venv/action.yml', '.github/workflows/tests.yml'):
        workflow = (ROOT / name).read_text()
        commands = [line.strip() for line in workflow.splitlines() if line.strip().startswith('uv venv')]
        assert commands
        assert all('uv venv --clear --python "$(command -v python3)" "$VENV_PATH"' == command for command in commands)


def test_every_explicit_uv_cache_key_covers_project_lock_and_config():
    import re
    files = list((ROOT / '.github/workflows').glob('*.y*ml')) + [ROOT / '.github/actions/setup-venv/action.yml']
    seen = 0
    cached_setups = 0
    for file in files:
        text = file.read_text()
        lines_by_step = text.splitlines()
        for index, line in enumerate(lines_by_step):
            if "uses: astral-sh/setup-uv@" not in line:
                continue
            indent = len(line) - len(line.lstrip())
            block = []
            for following in lines_by_step[index + 1:]:
                following_indent = len(following) - len(following.lstrip())
                if following.strip() and (following_indent < indent or (
                    following_indent <= indent and following.lstrip().startswith("- ")
                )):
                    break
                block.append(following)
            enabled = next((entry.strip() for entry in block
                            if entry.strip().startswith("enable-cache:")), None)
            if enabled and not re.fullmatch(r"enable-cache: false(?:\s+#.*)?", enabled):
                cached_setups += 1
                assert any("cache-dependency-glob: |" in entry for entry in block), file
        for match in re.finditer(r'(?m)^( +)cache-dependency-glob: \|\n', text):
            indent = len(match[1])
            lines = []
            for line in text[match.end():].splitlines():
                if len(line) - len(line.lstrip()) <= indent:
                    break
                lines.append(line.strip())
            assert {'uv.lock', 'pyproject.toml', 'uv.toml'} <= set(lines), file
            seen += 1
        assert not re.search(r'cache-dependency-glob: ["\']?uv\.lock', text), file
    # Non-vacuousness follows actual cache owners; removing redundant setup
    # steps must not require a stale minimum workflow/action count.
    assert seen >= cached_setups > 0


@pytest.mark.slow
@pytest.mark.skipif(sys.platform != 'linux', reason='the tier image uses GNU sha256sum and Bash')
@pytest.mark.parametrize('state', ['match', 'changed-lock', 'uv-config', 'missing-stamp', 'base-only-stamp', 'export-failure'])
def test_real_image_reconcile_guard_preserves_fresh_inputs_and_failures(tmp_path, state):
    if shutil.which('sha256sum') is None:
        pytest.skip('GNU sha256sum is required by the image workflow')
    for name in ('pyproject.toml', 'uv.lock'):
        (tmp_path / name).write_text('owned = true\n')
    stamp = tmp_path / 'baked.hash'
    stamp.write_text(''.join(hashlib.sha256((tmp_path / name).read_bytes()).hexdigest() + '  ' + name + '\n'
                             for name in ('pyproject.toml', 'uv.lock')))
    if state == 'changed-lock':
        (tmp_path / 'uv.lock').write_text('changed = true\n')
    elif state in ('uv-config', 'export-failure'):
        (tmp_path / 'uv.toml').write_text('# forces reconciliation\n')
    elif state in ('missing-stamp', 'base-only-stamp'):
        if state == 'base-only-stamp':
            (tmp_path / 'base-only.hash').write_bytes(stamp.read_bytes())
        stamp.unlink()
    tools = tmp_path / 'bin'
    tools.mkdir()
    uv = tools / 'uv'
    uv.write_text('#!' + sys.executable + '\n' + """import json, os, pathlib, sys
with open(os.environ['OWNED_CALLS'], 'a') as output:
    output.write(json.dumps(sys.argv[1:]) + '\\n')
if sys.argv[1] == 'export':
    if os.environ['FAIL_EXPORT'] == 'true':
        raise SystemExit(29)
    pathlib.Path(sys.argv[sys.argv.index('--output-file') + 1]).write_text('owned==1.0\\n')
""")
    uv.chmod(0o700)
    workflow = (ROOT / '.github/workflows/_tier.yml').read_text()
    block = workflow.split('      - name: Reconcile deps\n', 1)[1].split('      - name: Run tests\n', 1)[0]
    body = re.search(r'(?ms)^        run: \|\n((?:          [^\n]*\n|[ \t]*\n)+)', block)[1]
    import textwrap
    command = textwrap.dedent(body).replace('/etc/raptor-ci-deps-grammars.hash', shlex.quote(str(stamp)))
    command = command.replace('/etc/raptor-ci-deps.hash', shlex.quote(str(tmp_path / 'base-only.hash')))
    calls = tmp_path / 'calls.jsonl'
    env = dict(os.environ, PATH=str(tools) + os.pathsep + os.defpath, RUNNER_TEMP=str(tmp_path),
               OWNED_CALLS=str(calls), FAIL_EXPORT=str(state == 'export-failure').lower())
    result = subprocess.run(['/bin/bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', command],
                            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=10)
    assert result.returncode == (29 if state == 'export-failure' else 0), result.stderr
    observed = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
    if observed:
        assert observed[0] == ['export', '--locked', '--extra', 'grammars', '--no-hashes',
                               '--output-file', str(tmp_path / 'tier-requirements.txt')]
    if state == 'match':
        assert observed == []
    elif state == 'export-failure':
        assert len(observed) == 1 and observed[0][0] == 'export'
    else:
        assert observed[-1] == ['pip', 'sync', '--system', str(tmp_path / 'tier-requirements.txt')]
        assert (tmp_path / 'tier-requirements.txt').read_text() == 'owned==1.0\n'


@pytest.mark.parametrize('method', ['', 'invalid', 'sync\nkey'])
def test_invalid_install_method_cannot_create_a_cache_identity(repo, method):
    with pytest.raises(ValueError, match='invalid venv install method'):
        key(repo, install_method=method)


def test_cli_includes_selected_install_method_in_the_exact_key(repo, monkeypatch):
    monkeypatch.chdir(repo)
    monkeypatch.setattr(cache, 'host_identity', lambda: deepcopy(HOST))
    monkeypatch.setattr(cache, 'interpreter_identity', lambda: deepcopy(PYTHON))
    monkeypatch.setenv('VENV_CACHE_INSTALL_METHOD', 'sync')
    monkeypatch.setenv('VENV_CACHE_PREFIX', 'venv')
    monkeypatch.setenv('VENV_CACHE_EXPORT_ARGS', '')
    monkeypatch.setenv('VENV_PATH', '.venv')
    output = repo / 'output'
    monkeypatch.setenv('GITHUB_OUTPUT', str(output))
    assert cache.main([]) == 0
    values = dict(line.split('=', 1) for line in output.read_text().splitlines())
    assert values['key'] == key(repo, install_method='sync')
    assert values['key'] != key(repo)


@pytest.mark.parametrize('consumers,fault', [(1, None), (4, None),
                                          (1, 'wrong-key'), (0, None),
                                          (1, 'missing-producer')])
def test_venv_wiring_contract_has_no_consumer_population_quota(tmp_path, monkeypatch, consumers, fault):
    paths = [tmp_path / '.github/workflows/tests.yml',
             tmp_path / '.github/actions/setup-venv/action.yml']
    identity = ('      - name: Compute identity\n        id: venv-key\n'
                '        run: python3 .github/scripts/ci_cache_key.py\n')
    cache_step = ('      - name: Restore owned cache\n        uses: actions/cache/restore@owned\n'
                  '        with:\n          path: ${{ env.VENV_PATH }}\n'
                  '          key: ${{ steps.venv-key.outputs.key }}\n')
    if fault == 'wrong-key':
        cache_step = cache_step.replace('steps.venv-key.outputs.key', 'steps.other.outputs.key')
    if fault == 'missing-producer':
        identity = ''
    for index, path in enumerate(paths):
        path.parent.mkdir(parents=True, exist_ok=True)
        header = 'jobs:\n  owned:\n    steps:\n' if index == 0 else 'runs:\n  using: composite\n  steps:\n'
        text = header + identity + cache_step * consumers
        if index == 1:
            text += '      - name: Export arguments\n        env:\n          VENV_CACHE_EXPORT_ARGS: ${{ inputs.uv-export-extra-args }}\n'
        path.write_text(text)
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    if fault or not consumers:
        with pytest.raises(AssertionError):
            test_all_assembled_venv_producers_and_consumers_use_the_same_helper()
    else:
        test_all_assembled_venv_producers_and_consumers_use_the_same_helper()


@pytest.mark.parametrize('missing', ['producer-id', 'helper-command'])
@pytest.mark.parametrize('source_index', [0, 1])
def test_venv_consumer_requires_its_own_job_identity_producer(tmp_path, monkeypatch, missing, source_index):
    paths = ['.github/workflows/tests.yml', '.github/actions/setup-venv/action.yml']
    for index, name in enumerate(paths):
        text = (ROOT / name).read_text()
        if index == source_index:
            if missing == 'producer-id':
                text = text.replace('id: venv-key', 'id: unrelated-owned-id', 1)
            else:
                text = text.replace('run: python3 .github/scripts/ci_cache_key.py',
                                    'run: echo inert source fixture', 1)
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    with pytest.raises(AssertionError):
        test_all_assembled_venv_producers_and_consumers_use_the_same_helper()


@pytest.mark.parametrize('jobs,fault', [(1, None), (2, None), (3, None),
                                     (2, 'cache-key'), (2, 'checksum'),
                                     (2, 'library-ref'), (2, 'credentials'), (0, None)])
def test_codeql_wiring_contract_has_no_job_population_quota(tmp_path, monkeypatch, jobs, fault):
    text, pin = _owned_codeql_workflow(jobs)
    if fault == 'cache-key':
        text = text.replace('steps.codeql_identity.outputs.key', 'steps.other.outputs.key')
    elif fault == 'checksum':
        text = text.replace('steps.codeql_identity.outputs.sha256', 'steps.other.outputs.sha256')
    elif fault == 'library-ref':
        text = text.replace('ref: ' + pin, 'ref: ' + '0' * 40)
    elif fault == 'credentials':
        text = text.replace('persist-credentials: false', 'persist-credentials: true')
    target = tmp_path / '.github/workflows/nightly.yml'
    target.parent.mkdir(parents=True)
    target.write_text(text)
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    if fault or not jobs:
        with pytest.raises(AssertionError):
            test_native_tool_cache_is_platform_scoped_refreshes_weekly_and_can_miss()
    else:
        test_native_tool_cache_is_platform_scoped_refreshes_weekly_and_can_miss()


@pytest.mark.parametrize('missing', ['producer-id', 'helper-command', 'checksum', 'library'])
def test_each_codeql_job_keeps_its_own_identity_and_library_contract(tmp_path, monkeypatch, missing):
    text = (ROOT / '.github/workflows/nightly.yml').read_text()
    if missing == 'producer-id':
        text = text.replace('id: codeql_identity', 'id: unrelated-owned-id', 1)
    elif missing == 'helper-command':
        text = text.replace('run: python3 .github/scripts/ci_cache_key.py --kind codeql',
                            'run: echo inert source fixture', 1)
    elif missing == 'checksum':
        text = text.replace('CODEQL_SHA256: ${{ steps.codeql_identity.outputs.sha256 }}',
                            'UNRELATED: owned', 1)
    else:
        text = text.replace('repository: github/codeql', 'repository: example/owned', 1)
    path = tmp_path / '.github/workflows/nightly.yml'
    path.parent.mkdir(parents=True)
    path.write_text(text)
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    with pytest.raises(AssertionError):
        test_native_tool_cache_is_platform_scoped_refreshes_weekly_and_can_miss()


def _owned_codeql_workflow(jobs):
    pin = json.loads((SCRIPTS / 'codeql-cli.json').read_text())['libraries_ref']
    text = ('jobs:\n  apt:\n    steps:\n'
            '      - name: Restore apt toolchain cache\n        continue-on-error: true\n'
            '        env:\n          APT_CACHE_USABLE: owned\n'
            '        with:\n          key: ${{ steps.native_venv.outputs.platform-key }}-${{ steps.native_venv.outputs.week }}\n'
            '        run: |\n          [[ "$APT_CACHE_USABLE" == true ]] && ls\n'
            '      - name: Install binary-analysis\n        run: echo inert source fixture\n')
    codeql = ("    steps:\n"
              "      - name: Read identity\n        id: codeql_identity\n"
              "        run: python3 .github/scripts/ci_cache_key.py --kind codeql\n"
              "      - name: Restore CodeQL\n        uses: actions/cache/restore@owned\n"
              "        with:\n          path: ${{ runner.temp }}/java-log-codeql\n"
              "          key: ${{ steps.codeql_identity.outputs.key }}\n"
              "      - name: Install CodeQL CLI\n        env:\n"
              "          CODEQL_VERSION: ${{ steps.codeql_identity.outputs.version }}\n"
              "          CODEQL_SHA256: ${{ steps.codeql_identity.outputs.sha256 }}\n"
              "        run: echo inert source fixture\n"
              "      - name: Save CodeQL\n        uses: actions/cache/save@owned\n"
              "        with:\n          path: ${{ runner.temp }}/java-log-codeql\n"
              "          key: ${{ steps.codeql_identity.outputs.key }}\n"
              "      - name: Checkout matching libraries\n        uses: actions/checkout@owned\n"
              "        with:\n          repository: github/codeql\n          ref: " + pin + "\n"
              "          persist-credentials: false\n")
    text += ''.join(f'  owned-{index}:\n' + codeql for index in range(jobs))
    return text, pin


def _owned_cache_input_mapping(layout, path, key):
    start = '        with:\n'
    path_line = '          path: ' + path + '\n'
    key_line = '          key: ' + key + '\n'
    if layout == 'flow':
        return '        with: {path: "' + path + '", key: "' + key + '"}\n'
    if layout == 'quoted':
        return '        "with":\n          "path": "' + path + '"\n          "key": "' + key + '"\n'
    if layout == 'indented':
        return start + '  ' + path_line + '  ' + key_line
    if layout == 'key-first':
        return start + key_line + path_line
    if layout == 'extra-input-between':
        return start + path_line + '          enableCrossOsArchive: false\n' + key_line
    if layout == 'blank-line-between':
        return start + path_line + '\n' + key_line
    if layout == 'wrong-key':
        return start + path_line + '          key: wrong-owner\n'
    if layout == 'missing-key':
        return start + path_line
    if layout == 'duplicate-key':
        return start + path_line + key_line + '          key: wrong-owner\n'
    if layout == 'env-decoy':
        return '        env:\n' + path_line + key_line
    if layout == 'script-decoy':
        return '        run: |\n' + path_line + key_line
    assert layout == 'outside-input-key'
    return start + path_line + '        key: ' + key + '\n'


@pytest.mark.parametrize('source_index', [0, 1])
@pytest.mark.parametrize('layout,accepted', [
    ('flow', True), ('quoted', True), ('indented', True),
    ('key-first', True), ('extra-input-between', True), ('blank-line-between', True),
    ('wrong-key', False), ('missing-key', False), ('duplicate-key', False),
    ('env-decoy', False), ('script-decoy', False), ('outside-input-key', False),
])
def test_venv_key_wiring_uses_same_step_inputs_not_adjacent_lines(tmp_path, monkeypatch, source_index, layout, accepted):
    identity = ('      - name: Compute identity\n        id: venv-key\n'
                '        run: python3 .github/scripts/ci_cache_key.py\n')
    expected_path = '${{ env.VENV_PATH }}'
    expected_key = '${{ steps.venv-key.outputs.key }}'
    normal = '        with:\n          path: ' + expected_path + '\n          key: ' + expected_key + '\n'
    names = ['.github/workflows/tests.yml', '.github/actions/setup-venv/action.yml']
    for index, name in enumerate(names):
        mapping = _owned_cache_input_mapping(layout, expected_path, expected_key) if index == source_index else normal
        header = 'jobs:\n  owned:\n    steps:\n' if index == 0 else 'runs:\n  using: composite\n  steps:\n'
        source = header + identity + '      - name: Owned cache\n        uses: actions/cache/restore@owned\n' + mapping
        if index == 1:
            source += '      - name: Arguments\n        env:\n          VENV_CACHE_EXPORT_ARGS: ${{ inputs.uv-export-extra-args }}\n'
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source)
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    if accepted:
        test_all_assembled_venv_producers_and_consumers_use_the_same_helper()
    else:
        with pytest.raises(AssertionError):
            test_all_assembled_venv_producers_and_consumers_use_the_same_helper()


@pytest.mark.parametrize('layout,accepted', [
    ('flow', True), ('quoted', True), ('indented', True),
    ('key-first', True), ('extra-input-between', True), ('blank-line-between', True),
    ('wrong-key', False), ('missing-key', False), ('duplicate-key', False), ('outside-input-key', False),
])
def test_codeql_key_wiring_uses_same_step_inputs_not_adjacent_lines(tmp_path, monkeypatch, layout, accepted):
    source, _ = _owned_codeql_workflow(1)
    expected_path = '${{ runner.temp }}/java-log-codeql'
    expected_key = '${{ steps.codeql_identity.outputs.key }}'
    normal = '        with:\n          path: ' + expected_path + '\n          key: ' + expected_key + '\n'
    assert normal in source
    source = source.replace(normal, _owned_cache_input_mapping(layout, expected_path, expected_key), 1)
    target = tmp_path / '.github/workflows/nightly.yml'
    target.parent.mkdir(parents=True)
    target.write_text(source)
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    if accepted:
        test_native_tool_cache_is_platform_scoped_refreshes_weekly_and_can_miss()
    else:
        with pytest.raises(AssertionError):
            test_native_tool_cache_is_platform_scoped_refreshes_weekly_and_can_miss()


@pytest.mark.parametrize('layout,accepted', [
    ('reordered', True), ('ref-first', True), ('credentials-first', True),
    ('comment-expression', True), ('credential-comment', True),
    ('wrong-ref', False), ('computed-ref', False), ('wrong-credentials', False),
    ('missing-ref', False), ('missing-credentials', False), ('decoy-ref', False),
    ('decoy-credentials', False), ('all-env', False), ('duplicate-ref', False),
    ('foreign-repository', False), ('credential-prefix', False),
])
def test_library_checkout_contract_binds_same_inputs_not_source_order(tmp_path, monkeypatch, layout, accepted):
    source, pin = _owned_codeql_workflow(1)
    repository = '          repository: github/codeql\n'
    reference = '          ref: ' + pin + '\n'
    credentials = '          persist-credentials: false\n'
    normal = '        with:\n' + repository + reference + credentials
    replacement = normal
    if layout == 'reordered':
        replacement = '        with:\n' + credentials + reference + repository
    elif layout == 'ref-first':
        replacement = '        with:\n' + reference + repository + credentials
    elif layout == 'credentials-first':
        replacement = '        with:\n' + credentials + repository + reference
    elif layout == 'comment-expression':
        source += '          # ref: ${{ steps.codeql_identity.outputs.libraries_ref }}\n'
    elif layout == 'credential-comment':
        replacement = normal.replace(credentials, credentials.rstrip() + ' # explicit false remains required\n')
    elif layout == 'wrong-ref':
        replacement = normal.replace(reference, '          ref: ' + '0' * 40 + '\n')
    elif layout == 'computed-ref':
        replacement = normal.replace(reference, '          ref: ${{ steps.codeql_identity.outputs.libraries_ref }}\n')
    elif layout == 'wrong-credentials':
        replacement = normal.replace(credentials, '          persist-credentials: true\n')
    elif layout == 'missing-ref':
        replacement = normal.replace(reference, '')
    elif layout == 'missing-credentials':
        replacement = normal.replace(credentials, '')
    elif layout == 'decoy-ref':
        replacement = '        with:\n' + repository + credentials + '        env:\n' + reference
    elif layout == 'decoy-credentials':
        replacement = '        with:\n' + repository + reference + '        env:\n' + credentials
    elif layout == 'all-env':
        replacement = '        env:\n' + repository + reference + credentials
    elif layout == 'duplicate-ref':
        replacement = normal.replace(reference, reference + '          ref: ' + '0' * 40 + '\n')
    elif layout == 'foreign-repository':
        replacement = normal.replace(repository, '          repository: example/owned\n')
    else:
        assert layout == 'credential-prefix'
        replacement = normal.replace(credentials, '          persist-credentials: false-but-not-a-boolean\n')
    assert normal in source
    source = source.replace(normal, replacement, 1)
    path = tmp_path / '.github/workflows/nightly.yml'
    path.parent.mkdir(parents=True)
    path.write_text(source)
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    if accepted:
        test_native_tool_cache_is_platform_scoped_refreshes_weekly_and_can_miss()
    else:
        with pytest.raises(AssertionError):
            test_native_tool_cache_is_platform_scoped_refreshes_weekly_and_can_miss()


@pytest.mark.parametrize('variant,accepted', [
    ('canonical', True), ('quoted-true', True),
    ('comment-decoy', False), ('foreign-input', False), ('foreign-step', False),
    ('missing-owner', False), ('duplicate-owner', False), ('foreign-job', False),
])
def test_bytecode_optional_restore_binds_its_actual_cache_owner(
        tmp_path, monkeypatch, variant, accepted):
    text = ('jobs:\n  python-unit-tests-fast:\n    steps:\n'
            '      - name: Owned bytecode source fixture\n        id: pycache\n'
            '        continue-on-error: true\n        with:\n          path: |\n'
            '            core/**/__pycache__\n            packages/**/__pycache__\n            __pycache__\n'
            "          key: pycache-v2-${{ steps.fast_venv.outputs.cache-key }}-${{ hashFiles('core/**/*.py', 'packages/**/*.py', '*.py', '.github/scripts/compile_checked_bytecode.py') }}\n"
            '      - name: Inert compiler source fixture\n'
            "        if: ${{ steps.pycache.outcome != 'success' || steps.pycache.outputs.cache-hit != 'true' }}\n"
            '        run: python .github/scripts/compile_checked_bytecode.py core packages *.py\n'
            '      - name: Start LLM hostname tripwire\n        run: echo inert source fixture\n')
    original = text
    if variant == 'quoted-true':
        text = text.replace('continue-on-error: true', 'continue-on-error: "true"', 1)
    elif variant == 'comment-decoy':
        text = text.replace('        continue-on-error: true\n',
                            '        # continue-on-error: true\n', 1)
    elif variant == 'foreign-input':
        text = text.replace('        continue-on-error: true\n', '', 1)
        text = text.replace('        with:\n', '        with:\n          continue-on-error: true\n', 1)
    elif variant == 'foreign-step':
        text = text.replace('        continue-on-error: true\n', '', 1)
        text = text.replace('      - name: Inert compiler source fixture\n',
                            '      - id: unrelated-owned\n        continue-on-error: true\n'
                            '        run: echo inert source fixture\n'
                            '      - name: Inert compiler source fixture\n', 1)
    elif variant == 'missing-owner':
        text = text.replace('id: pycache', 'id: unrelated-owned', 1)
    elif variant == 'duplicate-owner':
        text = text.replace('      - name: Inert compiler source fixture\n',
                            '      - id: pycache\n        run: echo inert source fixture\n'
                            '      - name: Inert compiler source fixture\n', 1)
    elif variant == 'foreign-job':
        text = text.replace('  python-unit-tests-fast:\n', '  unrelated-owned:\n', 1)
    else:
        assert variant == 'canonical'
    if variant != 'canonical':
        assert text != original
    path = tmp_path / '.github/workflows/tests.yml'
    path.parent.mkdir(parents=True)
    path.write_text(text)
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    if accepted:
        test_bytecode_restores_are_optional_and_prefix_hits_validate_entries()
    else:
        with pytest.raises(AssertionError):
            test_bytecode_restores_are_optional_and_prefix_hits_validate_entries()


@pytest.mark.parametrize('mode,status,checks,waits', [
    pytest.param('ready', 0, 1, 0, id='already-published'),
    pytest.param('late', 0, 3, 2, id='publisher-finishes'),
    pytest.param('missing', 7, 90, 89, id='bounded-missing'),
    pytest.param('auth', 13, 1, 0, id='authentication-failure'),
    pytest.param('login', 17, 0, 0, id='login-failure'),
    pytest.param('registry', 29, 1, 0, id='other-registry-failure'),
    pytest.param('other-missing', 31, 1, 0, id='different-tag-missing'),
    pytest.param('bad-digest', 4, 1, 0, id='invalid-digest'),
    pytest.param('bad-json', 4, 1, 0, id='invalid-manifest'),
])
def test_matching_image_publication_wait_preserves_exact_identity_and_failures(tmp_path, mode, status, checks, waits):
    source = workflow_source.load_mapping((ROOT / '.github/workflows/_tier.yml').read_text())
    owner = source['jobs']['resolve-image']
    step = next(s for s in owner['steps'] if s.get('id') == 'resolve')
    script = tmp_path / 'resolve.sh'
    script.write_text(step['run'])
    contents = [(".github/docker/ci-deps.Dockerfile", b"FROM owned\n"),
                ("pyproject.toml", b"[project]\nname='owned'\n"),
                ("uv.lock", b"version=1\n")]
    for name, body in contents:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    tag = 'ghcr.io/owned/raptor-ci-deps:req-' + hashlib.sha256(b''.join(body for _, body in contents)).hexdigest()[:12]
    digest = 'sha256:' + 'a' * 64
    tools = tmp_path / 'owned-tools'
    tools.mkdir()
    docker = tools / 'docker'
    docker.write_text(r'''#!/bin/bash
set -euo pipefail
if [ "$1" = login ]; then
  [ "$#" -eq 5 ] && [ "$2" = ghcr.io ] && [ "$3" = -u ] && [ "$4" = owned-actor ] && [ "$5" = --password-stdin ] || exit 99
  owned_token="$(cat)"
  [ "$owned_token" = owned-token ] || exit 99
  printf 'login\n' >> "$OWNED_TRACE"
  if [ "$OWNED_MODE" = login ]; then echo 'owned login refused' >&2; exit 17; fi
  exit 0
fi
[ "$#" -eq 6 ] && [ "$1" = buildx ] && [ "$2" = imagetools ] && [ "$3" = inspect ] && [ "$4" = "$OWNED_TAG" ] && [ "$5" = --format ] && [ "$6" = '{{json .Manifest}}' ] || exit 99
printf 'inspect %s\n' "$4" >> "$OWNED_TRACE"
owned_count=0
if [ -f "$OWNED_COUNT" ]; then owned_count="$(<"$OWNED_COUNT")"; fi
owned_count=$((owned_count + 1))
printf '%s' "$owned_count" > "$OWNED_COUNT"
case "$OWNED_MODE" in
 auth) echo "ERROR: unauthorized: ${OWNED_TAG}: not found" >&2; exit 13 ;;
 registry) echo 'ERROR: owned TLS refusal' >&2; exit 29 ;;
 other-missing) echo 'ERROR: ghcr.io/owned/other:req-absent: not found' >&2; exit 31 ;;
 missing) echo "ERROR: ${OWNED_TAG}: not found" >&2; exit 7 ;;
 late) if [ "$owned_count" -le 2 ]; then echo "ERROR: ${OWNED_TAG}: not found" >&2; exit 7; fi ;;
 bad-digest) printf '{"digest":"sha256:invalid"}\n'; exit 0 ;;
 bad-json) printf 'not-json\n'; exit 0 ;;
esac
printf '{"digest":"%s"}\n' "$OWNED_DIGEST"
''')
    sleeper = tools / 'sleep'
    sleeper.write_text('#!/bin/bash\nset -euo pipefail\n[ "$#" -eq 1 ] && [ "$1" = 10 ] || exit 99\nprintf "%s\\n" "$1" >> "$OWNED_SLEEPS"\n')
    jq = tools / 'jq'
    jq.write_text('#!' + sys.executable + '\n' + r'''import json,re,sys
assert sys.argv[1:3] == ['-er', '.digest | select(type == "string") | select(test("^sha256:[0-9a-f]{64}$"))']
try:
    with open(sys.argv[3]) as source:
        value = json.load(source).get('digest')
except (ValueError, AttributeError):
    raise SystemExit(4)
if not isinstance(value, str) or re.fullmatch(r'sha256:[0-9a-f]{64}', value) is None:
    raise SystemExit(4)
print(value)
''')
    hasher = tools / 'sha256sum'
    hasher.write_text('#!' + sys.executable + '\n'
                      'import hashlib,sys\n'
                      'assert len(sys.argv) == 1\n'
                      'print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest() + "  -")\n')
    for executable in (docker, sleeper, jq, hasher):
        executable.chmod(0o700)
    runner = tmp_path / 'runner'
    runner.mkdir()
    output = tmp_path / 'output'
    output.touch()
    trace, count, sleeps = (tmp_path / name for name in ('calls', 'count', 'sleeps'))
    env = {'PATH': str(tools) + ':/usr/bin:/bin', 'OWNER': 'OwNeD', 'ACTOR': 'owned-actor',
           'GH_TOKEN': 'owned-token', 'RUNNER_TEMP': str(runner), 'GITHUB_OUTPUT': str(output),
           'OWNED_MODE': mode, 'OWNED_TAG': tag, 'OWNED_DIGEST': digest,
           'OWNED_TRACE': str(trace), 'OWNED_COUNT': str(count), 'OWNED_SLEEPS': str(sleeps)}
    result = subprocess.run(['/bin/bash', '--noprofile', '--norc', '-e', '-o', 'pipefail', str(script)],
                            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=10)
    assert result.returncode == status, result.stdout + result.stderr
    assert trace.read_text().splitlines() == ['login', *(['inspect ' + tag] * checks)]
    assert (int(count.read_text()) if count.exists() else 0) == checks
    assert (sleeps.read_text().splitlines() if sleeps.exists() else []) == ['10'] * waits
    assert 'owned-token' not in result.stdout + result.stderr
    if status == 0:
        assert output.read_text() == 'reference=ghcr.io/owned/raptor-ci-deps@' + digest + '\n'
        assert tag in result.stdout and digest in result.stdout
    else:
        assert output.read_text() == ''
