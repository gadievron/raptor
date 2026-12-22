"""Scheduled runners reuse exact project envs and fingerprint standalone tools."""
from pathlib import Path
import importlib.util
import json
import os
import re
import subprocess
import sys
import textwrap
import venv
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parents[2]
PIN = '.github/scripts/semgrep-cli.txt'
# Finite mocked CLI witnesses; the source guard discovers installers independently.
CONSUMERS = [
    ('nightly-self-test.yml', 'self-test'),
    ('nightly.yml', 'slow-integration'),
    ('nightly.yml', 'semgrep-regressions'),
]


_workflow_spec = importlib.util.spec_from_file_location('scheduled_provisioning_workflow_source', ROOT / '.github/scripts/ci_workflow_yaml.py')
_workflow_source = importlib.util.module_from_spec(_workflow_spec)
_workflow_spec.loader.exec_module(_workflow_source)






def _run_bodies(items):
    for index,item in enumerate(items):
        if 'run' not in item:
            continue
        body = item['run']
        assert isinstance(body, str), 'literal run field required'
        yield index, item, '\n'.join(line for line in body.splitlines() if not line.lstrip().startswith('#'))


def _run_owner(items, marker):
    matches = [(index,item,body) for index,item,body in _run_bodies(items) if marker in body]
    assert len(matches) == 1, 'one source command owner required: ' + marker
    return matches[0]


def job(file, name):
    source = (ROOT / '.github/workflows' / file).read_text().split('\njobs:\n', 1)[1]
    match = re.search(r'^  ' + re.escape(name) + r':\n(.*?)(?=^  [\w-]+:|\Z)',
                      source, re.M | re.S)
    assert match is not None
    return match[1]


def steps(source):
    return re.split(r'^      - ', source, flags=re.M)[1:]


def named_step(source, name):
    matches = [body for body in steps(source) if body.splitlines()[0] == f'name: {name}']
    assert len(matches) == 1, f'expected one {name} step'
    return matches[0]




def script(body):
    run = re.search(r'^        run: \|\n((?:          .*\n|\n)+)', body, re.M)
    if run:
        return textwrap.dedent(run[1])
    run = re.search(r'^        run: (.+)$', body, re.M)
    assert run is not None
    return run[1]


def test_semgrep_pin_has_one_exact_version():
    assert re.fullmatch(r'semgrep==[0-9]+\.[0-9]+\.[0-9]+\n', (ROOT / PIN).read_text())


def test_all_semgrep_installers_use_the_pin_and_include_it_in_download_cache_inputs():
    owners = set()
    for path in (ROOT / '.github/workflows').glob('*.y*ml'):
        source = path.read_text().split('\njobs:\n', 1)[1]
        for match in re.finditer(r'^  ([\w-]+):\n(.*?)(?=^  [\w-]+:|\Z)', source, re.M | re.S):
            body = match[2]
            installers = [step for step in steps(body) if 'uv tool install' in step and 'semgrep' in step]
            if not installers:
                continue
            owners.add((path.name, match[1]))
            assert len(installers) == 1
            assert f'"$(cat {PIN})"' in script(installers[0])
            assert not re.search(r'semgrep==[0-9]', script(installers[0]))
            if (path.name, match[1]) == ('_tier.yml', 'image'):
                # The image already supplies uv. Its per-job tool env is
                # uncached and isolated from project dependency reconciliation.
                install = script(installers[0])
                assert 'export UV_TOOL_DIR="$RUNNER_TEMP/semgrep-tools"' in install
                assert 'export UV_TOOL_BIN_DIR="$RUNNER_TEMP/semgrep-bin"' in install
                assert 'echo "$UV_TOOL_BIN_DIR" >> "$GITHUB_PATH"' in install
                continue
            uv = named_step(body, 'Install uv')
            assert {'uv.lock', 'pyproject.toml', 'uv.toml', PIN} <= set(
                re.findall(r'^            (\S+)$', uv, re.M))
    assert owners == set(CONSUMERS) | {('_tier.yml', 'image')}


@pytest.mark.parametrize('file,name', [
    ('nightly-self-test.yml', 'self-test'), ('ubuntu26-canary.yml', 'sandbox-canary'),
    ('weekly_corpus.yml', 'corpus-drivers'), ('preflight.yml', 'preflight'),
])
def test_scheduled_jobs_use_shared_exact_venv_and_save_successful_rebuilds(file, name):
    source = job(file, name)
    restore = named_step(source, 'Restore or rebuild venv')
    assert '        uses: ./.github/actions/setup-venv\n' in restore
    assert "          save-on-rebuild: 'true'\n" in restore
    assert 'uv-export-extra-args' not in restore  # Same base/dev dependency selection.
    assert 'cache-key-prefix' not in restore  # Base environment, with method in its key.
    if file in {'preflight.yml', 'weekly_corpus.yml'}:
        assert '          install-method: sync\n' in restore
    assert 'uv venv' not in source
    assert 'uv sync' not in source
    assert source.index('actions/setup-python@') < source.index('uses: ./.github/actions/setup-venv')


def test_canary_still_probes_and_asserts_the_real_host_before_cache_restore():
    source, items = job_fields('ubuntu26-canary.yml', 'sandbox-canary')
    assert source.get('runs-on') == 'ubuntu-26.04'
    restores = [index for index,item in enumerate(items) if item.get('uses') == './.github/actions/setup-venv']
    assert len(restores) == 1
    restore = restores[0]
    stock = _run_owner(items, 'SXV_LANE=u26-stock')[0]
    enabled = _run_owner(items, 'SXV_LANE=u26-canary')[0]
    assertion = _run_owner(items, 'ubuntu-26.04 capability drift vs the u24')[0]
    userns = [index for index,item in enumerate(items) if item.get('uses') == './.github/actions/enable-userns']
    assert len(userns) == 1
    assert all(index < restore for index in (stock, userns[0], enabled, assertion))
    _run_owner(items, 'python -m pytest core/sandbox')


def test_selftest_still_runs_the_full_tier_zero_and_refuses_missing_toolchains():
    _, items = job_fields('nightly-self-test.yml', 'self-test')
    run_index, _, run = _run_owner(items, 'python libexec/raptor-self-test')
    assert '--timeout 600' in run
    refuse_index, refuse, refusal = _run_owner(items, 'command -v r2')
    assert refuse.get('if') == '${{ !cancelled() }}'
    assert 'command -v gcc' in refusal
    assert run_index < refuse_index  # Collect tool-independent signal before refusing absent tools.


@pytest.mark.parametrize('file,name', CONSUMERS)
def test_real_semgrep_install_shell_uses_the_setup_python_and_exact_pin(tmp_path, file, name):
    source = job(file, name)
    installer = next(body for body in steps(source) if 'uv tool install' in body and 'semgrep' in body)
    command = script(installer)
    assert 'source ' not in command, 'standalone tools must not bind to the project venv'
    pin = tmp_path / PIN
    pin.parent.mkdir(parents=True)
    pin.write_bytes((ROOT / PIN).read_bytes())
    tools = tmp_path / 'tools with spaces'
    tools.mkdir()
    (tools / 'python3').symlink_to(sys.executable)
    record = tmp_path / 'uv-argv.json'
    uv = tools / 'uv'
    uv.write_text(f'#!{sys.executable}\nimport json,os,pathlib,sys\npathlib.Path(os.environ["UV_RECORD"]).write_text(json.dumps(sys.argv[1:]))\n')
    uv.chmod(0o755)
    semgrep = tools / 'semgrep'
    semgrep.write_text('#!/bin/sh\nexit 0\n')
    semgrep.chmod(0o755)
    result = subprocess.run(
        ['/bin/bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', command],
        cwd=tmp_path, env=dict(os.environ, PATH=str(tools) + ':/usr/bin:/bin', UV_RECORD=str(record)),
        capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert json.loads(record.read_text()) == [
        'tool', 'install', '--python', str(tools / 'python3'), pin.read_text().strip(),
    ]


def test_tool_pin_changes_have_a_ci_lint_owner():
    with patch.object(sys, 'path', [str(ROOT / '.github/scripts'), *sys.path]):
        from test_scope import TIERS, file_in_dir
    assert any(file_in_dir(Path(PIN), owner) for owner in TIERS['ci_lint']['extra_triggers'])


def test_shuffled_nightly_reuses_grammar_profile_and_keeps_order_coverage():
    source = job('nightly_shuffled.yml', 'shuffled-fast')
    restore = named_step(source, 'Restore or rebuild venv (with grammars)')
    assert '        uses: ./.github/actions/setup-venv\n' in restore
    assert '          cache-key-prefix: venv-grammars\n' in restore
    assert '          install-method: sync\n' in restore
    assert '          uv-export-extra-args: --extra grammars\n' in restore
    assert "          save-on-rebuild: 'true'\n" in restore
    assert 'uv sync' not in source
    assert '        iteration: [1, 2, 3]\n' in source
    run = script(named_step(source, 'Shuffled default-tier tests (seed ${{ matrix.iteration }})'))
    assert 'seed="${{ github.run_id }}-${{ matrix.iteration }}"' in run
    assert 'RAPTOR_RANDOMISE_TESTS="$seed"' in run
    assert 'python -m pytest core packages engine' in run
    assert '-n auto --dist loadfile --no-loadscope-reorder' in run
    budget = script(named_step(source, 'Check default-tier skip count against its recorded budget'))
    assert '--lane nightly-default --full' in budget
    # Keep grammar extras aligned; install methods remain separately keyed.
    other = named_step(job('nightly.yml', 'intentional-crashes'), 'Restore or rebuild venv')
    assert 'cache-key-prefix: venv-grammars' in other
    assert 'uv-export-extra-args: --extra grammars' in other


def test_corpus_job_keeps_real_drivers_and_toolchain_skip_refusal():
    _, items = job_fields('weekly_corpus.yml', 'corpus-drivers')
    _, _, run = _run_owner(items, 'python -m pytest -m corpus core packages engine')
    assert '--junitxml="$RUNNER_TEMP/corpus-results.xml"' in run
    _run_owner(items, 'rustup component add llvm-tools')
    _, _, refuse = _run_owner(items, 'executed = tests - skipped')
    assert 'if errors:' in refuse
    assert 'if executed < 3:' in refuse and 'sys.exit(1)' in refuse


@pytest.mark.parametrize('file,name', [
    ('nightly_shuffled.yml', 'shuffled-fast'), ('weekly_corpus.yml', 'corpus-drivers'),
    ('ubuntu26-canary.yml', 'sandbox-canary'), ('preflight.yml', 'preflight'),
    ('nightly.yml', 'intentional-crashes'), ('mypy-nightly.yml', 'mypy'),
])
def test_warm_venv_callers_do_not_restore_an_unused_uv_download_cache(file, name):
    _, items = job_fields(file, name)
    actions = [item['uses'] for item in items if isinstance(item.get('uses'), str)]
    assert all(action.split('@', 1)[0] != 'astral-sh/setup-uv' for action in actions)
    commands = '\n'.join(body for _,_,body in _run_bodies(items))
    assert 'uv sync' not in commands
    assert 'uv run' not in commands
    assert './.github/actions/setup-venv' in actions


def test_preflight_activates_cached_environment_before_all_hazard_checks():
    source = job('preflight.yml', 'preflight')
    text = (ROOT / '.github/workflows/preflight.yml').read_text()
    assert '  VENV_PATH: .venv\n' in text
    run = script(named_step(source, 'Run changed tests under simulation'))
    activate = 'source "$VENV_PATH/bin/activate"'
    assert activate in run
    assert run.index(activate) < run.index('hide_modules.py')
    assert 'python .github/scripts/preflight_scope.py' in run
    assert '--base "$BASE_SHA" --repo . --run' in run
    assert 'if [ "$rc" -eq 5 ]; then exit 0; fi' in run
    assert 'hidden-optional-deps' in source and 'hidden-tree-sitter' in source
    assert 'duration-guard' in source and 'tree-hygiene' in source
    assert 'shuffle-a' in source and 'shuffle-b' in source


@pytest.mark.parametrize('file,name', [
    ('mypy-nightly.yml', 'mypy'), ('nightly.yml', 'cpp-query-regressions'),
    ('tests.yml', 'python-unit-tests-sca'), ('tests.yml', 'python-unit-tests-sandbox'),
    ('tests.yml', 'python-unit-tests-exploit-feasibility'),
])
def test_remaining_consumers_save_exact_fallback_before_checks(file, name):
    source = job(file, name)
    restore = next(step for step in steps(source)
                   if 'uses: ./.github/actions/setup-venv\n' in step)
    assert "          save-on-rebuild: 'true'\n" in restore
    if (file,name)==('tests.yml','python-unit-tests-sca'):
        # SCA corpus definitions use the same locked grammar profile as deps.
        assert '          cache-key-prefix: venv-grammars\n' in restore
        assert '          uv-export-extra-args: --extra grammars\n' in restore
    else:
        assert 'cache-key-prefix' not in restore
        assert 'uv-export-extra-args' not in restore
    assert 'install-method' not in restore
    assert source.index('actions/setup-python@') < source.index('uses: ./.github/actions/setup-venv')


def test_floor_canary_owns_its_inputs_and_keeps_fresh_install_and_same_test_subset():
    source = (ROOT / '.github/workflows/python-floor-canary.yml').read_text()
    events = source.split('\nconcurrency:', 1)[0]
    assert set(re.findall(r"^      - '([^']+)'$", events, re.M)) == {
        'pyproject.toml', 'uv.lock', 'uv.toml', '.github/workflows/python-floor-canary.yml',
        '.github/scripts/pytest_workers.py', '.github/actions/enable-userns/action.yml',
    }
    body = job('python-floor-canary.yml', 'floor-canary')
    assert body.count('uses: ./.github/actions/enable-userns') == 1
    assert body.index('uses: actions/checkout@') < body.index('uses: ./.github/actions/enable-userns')
    assert body.index('uses: ./.github/actions/enable-userns') < body.index('- name: Import smoke')
    assert 'RAPTOR_ALLOW_DEGRADED_UNTRUSTED' not in body
    install = named_step(body, 'Create venv from the lockfile on the floor interpreter')
    assert '        shell: bash\n' in install
    assert 'uv export --locked --extra grammars --no-hashes | uv pip install -r -' in script(install)
    assert 'uses: ./.github/actions/setup-venv' not in body  # Fresh install is the canary's contract.
    run = script(named_step(body, 'Fast test subset'))
    assert 'python .github/scripts/pytest_workers.py core/inventory core/dataflow' in run
    assert 'python -m pytest core/inventory core/dataflow -q -n "$workers" --dist loadfile' in run
    assert '-n auto' not in run
    assert 'python - <<' in script(named_step(body, 'Import smoke'))
    assert '  PYTHON_VERSION: \'3.13\'' in source


@pytest.mark.parametrize('failure', ['', 'venv', 'export', 'pip'])
def test_floor_install_binds_setup_python_and_propagates_failures(tmp_path, failure):
    body = job('python-floor-canary.yml', 'floor-canary')
    command = script(named_step(body, 'Create venv from the lockfile on the floor interpreter'))
    tools = tmp_path / 'tools with spaces'
    tools.mkdir()
    (tools / 'python3').symlink_to(sys.executable)
    record = tmp_path / 'uv-arguments.jsonl'
    uv = tools / 'uv'
    uv.write_text(f'#!{sys.executable}\n' + textwrap.dedent('''\
        import json, os, pathlib, sys
        args = sys.argv[1:]
        payload = {"argv": args}
        if args[0] == "pip":
            payload["stdin"] = sys.stdin.read()
        with open(os.environ["UV_RECORD"], "a") as output:
            output.write(json.dumps(payload) + "\\n")
        if args[0] == os.environ["FAIL_STAGE"]:
            sys.exit(19)
        if args[0] == "venv":
            activate = pathlib.Path(args[-1]) / "bin/activate"
            activate.parent.mkdir(parents=True)
            activate.write_text(":\\n")
        elif args[0] == "export":
            print("floor-fixture==1.0")
            if "--extra" in args and args[args.index("--extra") + 1] == "grammars":
                print("floor-grammar-fixture==1.0")
    '''))
    uv.chmod(0o755)
    venv = tmp_path / 'environment with spaces'
    result = subprocess.run(
        ['/bin/bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', command],
        cwd=tmp_path,
        env=dict(os.environ, PATH=str(tools) + ':/usr/bin:/bin', VENV_PATH=str(venv),
                 UV_RECORD=str(record), FAIL_STAGE=failure),
        capture_output=True, text=True, timeout=10,
    )
    assert (result.returncode == 0) is (not failure), result.stdout + result.stderr
    calls = [json.loads(line) for line in record.read_text().splitlines()]
    assert calls[0]['argv'] == ['venv', '--python', str(tools / 'python3'), str(venv)]
    if not failure:
        by_command = {call['argv'][0]: call for call in calls}
        assert by_command['export']['argv'] == ['export', '--locked', '--extra', 'grammars', '--no-hashes']
        assert by_command['pip'] == {'argv': ['pip', 'install', '-r', '-'],
                                     'stdin': 'floor-fixture==1.0\nfloor-grammar-fixture==1.0\n'}


def test_mypy_remains_a_full_tree_type_check_after_restore():
    _, items = job_fields('mypy-nightly.yml', 'mypy')
    run, _, command = _run_owner(items, 'python .github/scripts/check_mypy_universe.py')
    assert 'source $VENV_PATH/bin/activate' in command
    restores = [index for index,item in enumerate(items) if item.get('uses') == './.github/actions/setup-venv']
    assert len(restores) == 1 and restores[0] < run


RUNTIME_CONSUMERS = [
    ('sca-pr-gate.yml', 'diff'), ('sca-compromise-check.yml', 'compromise-check'),
    ('typosquat-reaudit.yml', 'reaudit'),
]

CVSS_CONSUMERS = [
    ('sca-stress-sweep.yml', 'sweep', 'venv-runtime-cvss', '--no-dev --extra cvss'),
    ('refresh-sca-project-samples.yml', 'collect', 'venv-runtime-cvss', '--no-dev --extra cvss'),
    ('sca-self-bump.yml', 'self-bump', 'venv-cvss', '--extra cvss'),
]

INTERPRETER_CONSUMERS = RUNTIME_CONSUMERS + [(file, name) for file, name, _, _ in CVSS_CONSUMERS]


@pytest.mark.parametrize('file,name', RUNTIME_CONSUMERS)
def test_sca_consumers_share_only_the_runtime_profile(file, name):
    source = job(file, name)
    restore = named_step(source, 'Restore or rebuild runtime venv')
    assert 'uses: ./.github/actions/setup-venv' in restore
    assert '          cache-key-prefix: venv-runtime\n' in restore
    assert '          uv-export-extra-args: --no-dev\n' in restore
    assert "          save-on-rebuild: 'true'\n" in restore
    assert 'install-method:' not in restore  # Preserve locked export/install.
    assert 'astral-sh/setup-uv@' not in source
    assert 'uv pip install' not in source
    text = (ROOT / '.github/workflows' / file).read_text()
    assert '\nenv:\n  VENV_PATH: .venv\n' in text
    expose = named_step(source, 'Expose runtime interpreter to subsequent steps')
    assert source.index('actions/setup-python@') < source.index(restore)
    assert source.index(restore) < source.index(expose)
    assert 'shell: bash' in expose
    if file != 'typosquat-reaudit.yml':
        paths = set(re.findall(r"^      - '([^']+)'$", text, re.M))
        assert {'uv.toml', '.github/scripts/ci_cache_key.py'} <= paths
        if file == 'sca-compromise-check.yml':
            assert {'pyproject.toml', 'uv.lock', '.github/workflows/sca-compromise-check.yml',
                    '.github/actions/setup-venv/action.yml',
                    '.github/actions/enable-userns/action.yml'} <= paths
    else:
        assert 'pull_request:' not in text


@pytest.mark.parametrize('file,name', INTERPRETER_CONSUMERS)
@pytest.mark.parametrize('absolute', [False, True])
def test_sca_path_handoff_selects_the_restored_interpreter(tmp_path, file, name, absolute):
    source = job(file, name)
    command = script(named_step(source, 'Expose runtime interpreter to subsequent steps'))
    checkout = tmp_path / 'checkout with spaces'
    checkout.mkdir()
    environment = checkout / 'runtime environment'
    venv.EnvBuilder(with_pip=False, symlinks=True).create(environment)
    paths = tmp_path / 'github-path'
    paths.write_text('/earlier/tool/location\n')
    env = dict(os.environ, GITHUB_PATH=str(paths),
               VENV_PATH=str(environment) if absolute else environment.name)
    result = subprocess.run(
        ['/bin/bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', command],
        cwd=checkout, env=env, capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert paths.read_text().splitlines() == ['/earlier/tool/location', str(environment / 'bin')]
    # Model the runner applying GITHUB_PATH before the next step. Execute
    # both names used by the workflows and env-python script shebangs.
    for executable in ('python', 'python3'):
        child = subprocess.run(
            [executable, '-I', '-c', 'import sys; print(sys.prefix)'],
            cwd=checkout, env=dict(env, PATH=str(environment / 'bin') + os.pathsep + env['PATH']),
            capture_output=True, text=True, timeout=10,
        )
        assert child.returncode == 0, child.stdout + child.stderr
        assert Path(child.stdout.strip()) == environment


def test_runtime_cache_does_not_replace_the_compromise_or_reaudit_checks():
    compromise = job('sca-compromise-check.yml', 'compromise-check')
    run = script(named_step(compromise, 'Run compromise-detection harness'))
    assert 'packages/sca/scripts/raptor-sca-compromise-check' in run
    assert 'test/data/sca-e2e/compromise-corpus' in run and '--no-offline' in run
    assert "_RAPTOR_TRUSTED: '1'" in compromise
    reaudit = job('typosquat-reaudit.yml', 'reaudit')
    run = script(named_step(reaudit, 'Re-audit reviewed-legit (mechanical, no LLM)'))
    assert 'python -m packages.sca.supply_chain.typosquat_audit --reaudit' in run
    assert 'name: Open / update issue when entries are flagged' in reaudit


@pytest.mark.parametrize('file,name,prefix,args', CVSS_CONSUMERS)
def test_cvss_jobs_cache_the_locked_extra_and_keep_dependency_groups(file, name, prefix, args):
    source = job(file, name)
    restore = named_step(source, 'Restore or rebuild CVSS venv')
    assert 'uses: ./.github/actions/setup-venv' in restore
    assert f'          cache-key-prefix: {prefix}\n' in restore
    assert f'          uv-export-extra-args: {args}\n' in restore
    assert "          save-on-rebuild: 'true'\n" in restore
    assert 'install-method:' not in restore
    assert 'astral-sh/setup-uv@' not in source
    assert 'uv pip install' not in source
    assert 'cvss==' not in source
    expose = named_step(source, 'Expose runtime interpreter to subsequent steps')
    assert source.index('actions/setup-python@') < source.index(restore) < source.index(expose)
    assert '\nenv:\n  VENV_PATH: .venv\n' in (ROOT / '.github/workflows' / file).read_text()


def test_shuffled_nightly_uses_the_pr_fast_tripwire_lifecycle():
    source = job('nightly_shuffled.yml', 'shuffled-fast')
    pr = job('tests.yml', 'python-unit-tests-fast')
    start = 'Start LLM hostname tripwire'
    stop = 'Stop LLM hostname tripwire and check connections'
    assert script(named_step(source, start)) == script(named_step(pr, start))
    assert script(named_step(source, stop)) == script(named_step(pr, stop))
    assert '        if: always()\n' in named_step(source, stop)
    test = 'Shuffled default-tier tests (seed ${{ matrix.iteration }})'
    for name in (start, test, stop):
        step = named_step(source, name)
        assert re.findall(r'^        continue-on-error: (.+)$', step, re.M) in ([], ['false'])
        if name != stop:
            assert not re.search(r'^        if:', step, re.M)
    assert source.index(start) < source.index('Shuffled default-tier tests') < source.index(stop)
    assert source.index(stop) < source.index('Check default-tier skip count')


def _shuffled_guard_shell(tmp_path, command, *, fail_verb='', pytest_status=0):
    """Execute the workflow shell with owned commands and no host changes."""
    bin_dir = tmp_path / '.venv/bin'
    bin_dir.mkdir(parents=True)
    trace = tmp_path / 'trace'
    trace.mkdir()
    runner = tmp_path / 'runner temp'
    runner.mkdir()
    (bin_dir / 'activate').write_text(f'export PATH="{bin_dir}:$PATH"\n')
    python = bin_dir / 'python'
    python.write_text(f'#!{sys.executable}\n' + textwrap.dedent('''
        import json, os, sys, time
        from pathlib import Path
        args = sys.argv[1:]
        verb = 'pytest' if args[:2] == ['-m', 'pytest'] else args[1]
        trace = Path(os.environ['GUARD_TRACE'])
        (trace / (verb + '.json')).write_text(json.dumps({
            'args': args, 'seed': os.environ.get('RAPTOR_RANDOMISE_TESTS'),
            'budget': os.environ.get('RAPTOR_MAX_SESSION_SECONDS'),
        }))
        if verb == 'pytest':
            raise SystemExit(int(os.environ['PYTEST_STATUS']))
        directory = Path(args[args.index('--directory') + 1])
        if verb == os.environ['FAIL_VERB']:
            if verb == 'serve':
                (directory / 'failed').touch()
            raise SystemExit(1)
        if verb == 'prepare':
            directory.mkdir()
        elif verb == 'serve':
            (directory / 'ready').touch()
        elif verb == 'wait':
            deadline = time.monotonic() + 5
            while not (directory / 'ready').exists():
                if (directory / 'failed').exists():
                    raise SystemExit(1)
                assert time.monotonic() < deadline, 'fake server did not start'
                time.sleep(0.005)
        elif verb != 'stop':
            raise AssertionError('unexpected command: ' + verb)
    '''))
    python.chmod(0o755)
    sudo = bin_dir / 'sudo'
    sudo.write_text('#!/bin/sh\n[ "$1" = "$PWD/.venv/bin/python" ] || exit 73\nexec "$@"\n')
    sudo.chmod(0o755)
    rendered = command.replace('${{ github.run_id }}', '12345').replace('${{ matrix.iteration }}', '2')
    # Reap the owned fake background command even when the workflow shell fails.
    harness = "trap 'status=$?; wait; exit \"$status\"' EXIT\n" + rendered
    result = subprocess.run(
        ['/bin/bash', '--noprofile', '--norc', '-eo', 'pipefail', '-c', harness],
        cwd=tmp_path, capture_output=True, text=True, timeout=10,
        env=dict(os.environ, VENV_PATH='.venv', RUNNER_TEMP=str(runner),
                 PATH=str(bin_dir) + os.pathsep + os.environ.get('PATH', ''),
                 GUARD_TRACE=str(trace), FAIL_VERB=fail_verb, PYTEST_STATUS=str(pytest_status)),
    )
    calls = {path.stem: json.loads(path.read_text()) for path in trace.glob('*.json')}
    return result, calls, runner


@pytest.mark.parametrize('status', [0, 1, 2], ids=['success', 'test-or-guard-failure', 'interrupted'])
def test_shuffled_pytest_shell_keeps_guards_selection_and_exit_status(tmp_path, status):
    source = job('nightly_shuffled.yml', 'shuffled-fast')
    run = script(named_step(source, 'Shuffled default-tier tests (seed ${{ matrix.iteration }})'))
    result, calls, runner = _shuffled_guard_shell(tmp_path, run, pytest_status=status)
    assert result.returncode == status, result.stdout + result.stderr
    assert set(calls) == {'pytest'}
    assert calls['pytest'] == {
        'args': ['-m', 'pytest', 'core', 'packages', 'engine',
                 '-p', 'core.testing.llm_tripwire',
                 '--llm-tripwire-dir', str(runner / 'llm-tripwire'),
                 '--llm-tripwire-host-dir', str(runner / 'llm-hosts'),
                 '-n', 'auto', '--dist', 'loadfile', '--no-loadscope-reorder',
                 '-q', '--durations=25', '--tb=short',
                 '--junitxml=' + str(runner / 'fast-iter-2.xml')],
        'seed': '12345-2', 'budget': '2400',
    }


@pytest.mark.parametrize('failure', ['', 'prepare', 'serve', 'wait'],
                         ids=['success', 'prepare-failure', 'serve-failure', 'wait-failure'])
def test_shuffled_tripwire_start_shell_reaches_readiness_or_fails(tmp_path, failure):
    source = job('nightly_shuffled.yml', 'shuffled-fast')
    run = script(named_step(source, 'Start LLM hostname tripwire'))
    result, calls, runner = _shuffled_guard_shell(tmp_path, run, fail_verb=failure)
    assert result.returncode == (1 if failure else 0), result.stdout + result.stderr
    assert set(calls) == ({'prepare'} if failure == 'prepare' else {'prepare', 'serve', 'wait'})
    assert calls['prepare']['args'] == [
        'core/testing/llm_hosts_tripwire.py', 'prepare', '--directory', str(runner / 'llm-hosts'),
    ]
    if failure != 'prepare':
        assert calls['serve']['args'] == [
            str(tmp_path / 'core/testing/llm_hosts_tripwire.py'), 'serve',
            '--directory', str(runner / 'llm-hosts'), '--hosts-file', '/etc/hosts',
        ]
        assert calls['wait']['args'] == [
            'core/testing/llm_hosts_tripwire.py', 'wait', '--directory', str(runner / 'llm-hosts'),
        ]


@pytest.mark.parametrize('failure', ['', 'stop'], ids=['clean', 'connections-detected'])
def test_shuffled_cleanup_shell_preserves_connection_verdict(tmp_path, failure):
    source = job('nightly_shuffled.yml', 'shuffled-fast')
    run = script(named_step(source, 'Stop LLM hostname tripwire and check connections'))
    result, calls, runner = _shuffled_guard_shell(tmp_path, run, fail_verb=failure)
    assert result.returncode == (1 if failure else 0), result.stdout + result.stderr
    assert set(calls) == {'stop'}
    assert calls['stop']['args'] == [
        str(tmp_path / 'core/testing/llm_hosts_tripwire.py'), 'stop',
        '--directory', str(runner / 'llm-hosts'),
    ]


def test_shuffled_nightly_retains_guard_evidence_with_existing_report():
    source = job('nightly_shuffled.yml', 'shuffled-fast')
    upload = named_step(source, 'Upload test results')
    assert '        if: always()\n' in upload
    assert '          retention-days: 14\n' in upload
    assert set(re.findall(r'^            (.+)$', upload, re.M)) == {
        '${{ runner.temp }}/fast-iter-${{ matrix.iteration }}.xml',
        '${{ runner.temp }}/llm-tripwire/**/*.jsonl',
        '${{ runner.temp }}/llm-hosts/*.jsonl',
        '${{ runner.temp }}/llm-hosts/endpoints.json',
        '${{ runner.temp }}/llm-hosts/server.log',
    }
    assert sum('uses: actions/upload-artifact@' in step for step in steps(source)) == 1










@pytest.mark.parametrize('variant,accepted', [
    ('original-block', True), ('flow-jobs', True), ('renamed-labels', True),
    ('canary-run-env-decoy', False), ('canary-action-env-decoy', False),
    ('selftest-condition-env-decoy', False), ('selftest-order', False),
    ('mypy-cache-action-env-decoy', False), ('corpus-refusal-comment', False),
    ('warm-env-example', True),
])
def test_owned_scheduled_job_policies_use_action_and_command_fields(tmp_path, monkeypatch, variant, accepted):
    files = ['ubuntu26-canary.yml', 'nightly-self-test.yml', 'weekly_corpus.yml', 'mypy-nightly.yml']
    originals = {name: (ROOT / '.github/workflows' / name).read_text() for name in files}
    sources = {name: _workflow_source.load_mapping(text) for name,text in originals.items()}
    def run_item(file, name, marker):
        matches = [item for item in sources[file]['jobs'][name]['steps']
                   if isinstance(item.get('run'), str) and marker in item['run']]
        assert len(matches) == 1
        return matches[0]
    def action_item(file, name, action):
        matches = [item for item in sources[file]['jobs'][name]['steps'] if item.get('uses') == action]
        assert len(matches) == 1
        return matches[0]
    if variant == 'renamed-labels':
        for source in sources.values():
            for owner in source['jobs'].values():
                for item in owner.get('steps', []):
                    if 'name' in item:
                        item['name'] = 'Display only'
    elif variant == 'canary-run-env-decoy':
        item = run_item('ubuntu26-canary.yml', 'sandbox-canary', 'SXV_LANE=u26-stock')
        item['env'] = {'EXAMPLE': item.pop('run')}
    elif variant == 'canary-action-env-decoy':
        item = action_item('ubuntu26-canary.yml', 'sandbox-canary', './.github/actions/enable-userns')
        item['env'] = {'EXAMPLE': item.pop('uses')}
    elif variant == 'selftest-condition-env-decoy':
        item = run_item('nightly-self-test.yml', 'self-test', 'command -v r2')
        item.setdefault('env', {})['EXAMPLE'] = item['if']
        item['if'] = 'false'
    elif variant == 'selftest-order':
        items = sources['nightly-self-test.yml']['jobs']['self-test']['steps']
        first = items.index(run_item('nightly-self-test.yml', 'self-test', 'python libexec/raptor-self-test'))
        second = items.index(run_item('nightly-self-test.yml', 'self-test', 'command -v r2'))
        items[first],items[second] = items[second],items[first]
    elif variant == 'mypy-cache-action-env-decoy':
        item = action_item('mypy-nightly.yml', 'mypy', './.github/actions/setup-venv')
        item['env'] = {'EXAMPLE': item.pop('uses')}
    elif variant == 'corpus-refusal-comment':
        item = run_item('weekly_corpus.yml', 'corpus-drivers', 'executed = tests - skipped')
        item['run'] = '\n'.join('# ' + line for line in item['run'].splitlines())
    elif variant == 'warm-env-example':
        sources['mypy-nightly.yml']['jobs']['mypy'].setdefault('env', {})['EXAMPLE'] = 'uv sync; uv run; astral-sh/setup-uv@review-only'
    directory = tmp_path / '.github/workflows'
    directory.mkdir(parents=True)
    for name in files:
        (directory / name).write_text(originals[name] if variant == 'original-block' else json.dumps(sources[name]))
    monkeypatch.setitem(globals(), 'ROOT', tmp_path)
    def verify_fields():
        test_canary_still_probes_and_asserts_the_real_host_before_cache_restore()
        test_selftest_still_runs_the_full_tier_zero_and_refuses_missing_toolchains()
        test_corpus_job_keeps_real_drivers_and_toolchain_skip_refusal()
        test_mypy_remains_a_full_tree_type_check_after_restore()
        test_warm_venv_callers_do_not_restore_an_unused_uv_download_cache('mypy-nightly.yml', 'mypy')
    if accepted:
        verify_fields()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError, IndexError)):
            verify_fields()


