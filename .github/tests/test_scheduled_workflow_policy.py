"""Scheduled workflow input, cache, job and report contracts."""
import json
from pathlib import Path
import re
import sys
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree, module_registry_scope

# Use the actual workflow selectors in a private module. The synthetic
# checkouts must never redirect another test's command source.
_here = Path(__file__).resolve().parent
# Provisioning also imports Ruff's two local dependencies during collection.
with (
    fresh_module_tree("test_scheduled_ci_provisioning"),
    fresh_module_tree("ci_change_scope"),
    fresh_module_tree("ci_tool_requirement"),
    patch.object(sys, "path", [str(_here), *sys.path]),
):
    import test_scheduled_ci_provisioning as _schedule

_expected = _here / "test_scheduled_ci_provisioning.py"
if _schedule.__file__ is None or Path(_schedule.__file__).resolve() != _expected:
    raise ImportError("Scheduled workflow checks belong to a different source tree")
if (_schedule.__spec__ is None or _schedule.__spec__.loader is None
        or _schedule.__spec__.origin is None
        or Path(_schedule.__spec__.origin).resolve() != _expected):
    raise ImportError("Scheduled workflow checks have a foreign import origin")

PIN = _schedule.PIN
CONSUMERS = _schedule.CONSUMERS
RUNTIME_CONSUMERS = _schedule.RUNTIME_CONSUMERS
CVSS_CONSUMERS = _schedule.CVSS_CONSUMERS
_workflow_source = _schedule._workflow_source
job = _schedule.job
steps = _schedule.steps
named_step = _schedule.named_step
script = _schedule.script
_SCRIPT = _schedule._SCRIPT
_preflight_job = _schedule._preflight_job
_preflight_steps = _schedule._preflight_steps
_preflight_step = _schedule._preflight_step


def _job_fields(file, name):
    owner = job(file, name)
    return owner, steps(owner)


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


def _pinned_action_step(source, action):
    """Select the unique action owner, independent of its display label."""
    owners = [item for item in steps(source) if isinstance(item.get('uses'), str)
              and (item['uses'] == action or item['uses'].startswith(action + '@'))]
    assert len(owners) == 1, f'missing or ambiguous setup action: {action}'
    owner = owners[0]
    assert re.fullmatch(re.escape(action) + r'@[0-9a-f]{40}', owner['uses']), f'setup action must have one immutable literal reference: {action}'
    return owner


def test_semgrep_pin_has_one_exact_version():
    assert re.fullmatch(r'semgrep==[0-9]+\.[0-9]+\.[0-9]+\n', (_schedule.ROOT / PIN).read_text())


def test_tool_pin_changes_have_a_ci_lint_owner():
    scripts = _schedule.ROOT / '.github/scripts'
    expected = scripts / 'test_scope.py'
    with (
        module_registry_scope('test_scope', 'codeql_scope') as modules,
        patch.object(sys, 'path', [str(scripts), *sys.path]),
    ):
        from test_scope import TIERS, file_in_dir

        dispatch = modules['test_scope']
        if (dispatch.__file__ is None or Path(dispatch.__file__).resolve() != expected
                or dispatch.__spec__ is None or dispatch.__spec__.loader is None
                or dispatch.__spec__.origin is None
                or Path(dispatch.__spec__.origin).resolve() != expected):
            raise ImportError("CI tier rules belong to a different source tree")
    assert any(file_in_dir(Path(PIN), owner) for owner in TIERS['ci_lint']['extra_triggers'])


def test_all_semgrep_installers_use_the_pin_and_include_it_in_download_cache_inputs():
    owners = set()
    for path in (_schedule.ROOT / '.github/workflows').glob('*.y*ml'):
        if not path.is_file() or path.suffix not in {'.yml', '.yaml'}:
            continue
        jobs = _workflow_source.load_mapping(path.read_text()).get('jobs')
        assert isinstance(jobs, dict), f'literal jobs required in {path.name}'
        for name, body in jobs.items():
            assert isinstance(body, dict), f'literal job required: {path.name}/{name}'
            items = steps(body)
            scripts = [item['run'] for item in items if 'run' in item]
            assert all(isinstance(script, str) for script in scripts), 'literal run field required'
            installers = [script for script in scripts if 'uv tool install' in script and 'semgrep' in script]
            if not installers:
                continue
            owners.add((path.name, name))
            assert len(installers) == 1
            assert f'"$(cat {PIN})"' in installers[0]
            assert not re.search(r'semgrep==[0-9]', installers[0])
            if (path.name, name) == ('_tier.yml', 'image'):
                install = installers[0]
                assert 'export UV_TOOL_DIR="$RUNNER_TEMP/semgrep-tools"' in install
                assert 'export UV_TOOL_BIN_DIR="$RUNNER_TEMP/semgrep-bin"' in install
                assert 'echo "$UV_TOOL_BIN_DIR" >> "$GITHUB_PATH"' in install
                continue
            setup = _pinned_action_step(body, 'astral-sh/setup-uv')
            inputs = setup.get('with', {}).get('cache-dependency-glob')
            assert isinstance(inputs, str), 'literal cache dependency globs required'
            assert {'uv.lock', 'pyproject.toml', 'uv.toml', PIN} <= set(inputs.splitlines())
    assert owners, "no Semgrep installer jobs discovered"


@pytest.mark.parametrize('file,name', [
    ('nightly-self-test.yml', 'self-test'), ('ubuntu26-canary.yml', 'sandbox-canary'),
    ('weekly_corpus.yml', 'corpus-drivers'), ('preflight.yml', 'preflight'),
])
def test_scheduled_jobs_use_shared_exact_venv_and_save_successful_rebuilds(file, name):
    _, items = _job_fields(file, name)
    restores = [(index, item) for index,item in enumerate(items)
                if item.get('uses') == './.github/actions/setup-venv']
    assert len(restores) == 1, 'one shared venv action required'
    restore_index, restore = restores[0]
    inputs = restore.get('with')
    assert isinstance(inputs, dict), 'literal setup inputs required'
    assert inputs.get('save-on-rebuild') == 'true'
    assert 'uv-export-extra-args' not in inputs  # Same base/dev dependency selection.
    assert 'cache-key-prefix' not in inputs  # Base environment, with method in its key.
    if file in {'preflight.yml', 'weekly_corpus.yml'}:
        assert inputs.get('install-method') == 'sync'
    scripts = [item['run'] for item in items if 'run' in item]
    assert all(isinstance(script, str) for script in scripts), 'literal run field required'
    commands = '\n'.join(scripts)
    assert 'uv venv' not in commands
    assert 'uv sync' not in commands
    python = [index for index,item in enumerate(items)
              if isinstance(item.get('uses'), str) and item['uses'].startswith('actions/setup-python@')]
    assert len(python) == 1 and python[0] < restore_index


def test_canary_still_probes_and_asserts_the_real_host_before_cache_restore():
    source, items = _job_fields('ubuntu26-canary.yml', 'sandbox-canary')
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
    _, items = _job_fields('nightly-self-test.yml', 'self-test')
    run_index, _, run = _run_owner(items, 'python libexec/raptor-self-test')
    assert '--timeout 600' in run
    refuse_index, refuse, refusal = _run_owner(items, 'command -v r2')
    assert refuse.get('if') == '${{ !cancelled() }}'
    assert 'command -v gcc' in refusal
    assert run_index < refuse_index  # Collect tool-independent signal before refusing absent tools.


def test_shuffled_nightly_reuses_grammar_profile_and_keeps_order_coverage():
    source = job('nightly_shuffled.yml', 'shuffled-fast')
    restore = named_step(source, 'Restore or rebuild venv (with grammars)')
    assert restore.get('uses') == './.github/actions/setup-venv'
    inputs = restore['with']
    assert inputs.get('cache-key-prefix') == 'venv-grammars'
    assert inputs.get('install-method') == 'sync'
    assert inputs.get('uv-export-extra-args') == '--extra grammars'
    assert inputs.get('save-on-rebuild') == 'true'
    assert all('uv sync' not in body for _,_,body in _run_bodies(steps(source)))
    assert source['strategy']['matrix']['iteration'] == ['1', '2', '3']
    run = script(named_step(source, 'Shuffled default-tier tests (seed ${{ matrix.iteration }})'))
    assert 'seed="${{ github.run_id }}-${{ matrix.iteration }}"' in run
    assert 'RAPTOR_RANDOMISE_TESTS="$seed"' in run
    assert 'selection=(core packages engine' in run and 'python -m pytest "${selection[@]}"' in run
    assert '-n auto --dist loadfile --no-loadscope-reorder' in run
    budget = script(named_step(source, 'Check default-tier skip count against its recorded budget'))
    assert '--lane nightly-default --full' in budget
    # Every session's skips count: a folder with its own session has its own report.
    assert 'for folder in "" core/sandbox packages/exploit_feasibility; do' in run
    assert 'for folder in sandbox exploit_feasibility; do' in budget
    assert '"$RUNNER_TEMP/fast-iter-${{ matrix.iteration }}-${folder}.xml"' in budget
    # Keep grammar extras aligned; install methods remain separately keyed.
    other = named_step(job('nightly.yml', 'intentional-crashes'), 'Restore or rebuild venv')
    assert other['with'].get('cache-key-prefix') == 'venv-grammars'
    assert other['with'].get('uv-export-extra-args') == '--extra grammars'


def test_corpus_job_keeps_real_drivers_and_toolchain_skip_refusal():
    _, items = _job_fields('weekly_corpus.yml', 'corpus-drivers')
    _, _, run = _run_owner(items, 'python -m pytest -m corpus core/analysis/tests/test_binary_oracle_precision.py')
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
    _, items = _job_fields(file, name)
    actions = [item['uses'] for item in items if isinstance(item.get('uses'), str)]
    assert all(action.split('@', 1)[0] != 'astral-sh/setup-uv' for action in actions)
    commands = '\n'.join(body for _,_,body in _run_bodies(items))
    assert 'uv sync' not in commands
    assert 'uv run' not in commands
    assert './.github/actions/setup-venv' in actions


def test_preflight_activates_cached_environment_before_all_hazard_checks():
    source = job('preflight.yml', 'preflight')
    workflow = _workflow_source.load_mapping((_schedule.ROOT / '.github/workflows/preflight.yml').read_text())
    assert workflow['env'].get('VENV_PATH') == '.venv'
    run = script(named_step(source, 'Run changed tests under simulation'))
    activate = 'source "$VENV_PATH/bin/activate"'
    assert activate in run
    assert run.index(activate) < run.index('hide_modules.py')
    assert 'python .github/scripts/preflight_scope.py' in run
    assert '--base "$BASE_SHA" --repo . --run' in run
    assert 'if [ "$rc" -eq 5 ]; then exit 0; fi' in run
    simulations = [item['sim'] for item in source['strategy']['matrix']['include']]
    assert 'hidden-optional-deps' in simulations and 'hidden-tree-sitter' in simulations
    assert any('duration-guard' in sim and 'tree-hygiene' in sim for sim in simulations)
    assert 'shuffle-a' in simulations and 'shuffle-b' in simulations


@pytest.mark.parametrize('file,name', [
    ('mypy-nightly.yml', 'mypy'), ('nightly.yml', 'cpp-query-regressions'),
    ('tests.yml', 'python-unit-tests-sca'), ('tests.yml', 'python-unit-tests-sandbox'),
    ('tests.yml', 'python-unit-tests-exploit-feasibility'),
])
def test_remaining_consumers_save_exact_fallback_before_checks(file, name):
    _, items = _job_fields(file, name)
    restores = [(index, item) for index,item in enumerate(items) if item.get('uses') == './.github/actions/setup-venv']
    assert len(restores) == 1
    index, restore = restores[0]
    inputs = restore['with']
    assert inputs.get('save-on-rebuild') == 'true'
    if (file, name) == ('tests.yml', 'python-unit-tests-sca'):
        assert inputs.get('cache-key-prefix') == 'venv-grammars'
        assert inputs.get('uv-export-extra-args') == '--extra grammars'
    else:
        assert 'cache-key-prefix' not in inputs
        assert 'uv-export-extra-args' not in inputs
    assert 'install-method' not in inputs
    python = [i for i,item in enumerate(items) if isinstance(item.get('uses'), str) and item['uses'].startswith('actions/setup-python@')]
    assert len(python) == 1 and python[0] < index


def test_floor_canary_owns_its_inputs_and_keeps_fresh_install_and_same_test_subset():
    workflow = _workflow_source.load_mapping((_schedule.ROOT / '.github/workflows/python-floor-canary.yml').read_text())
    assert set(workflow['on']['pull_request']['paths']) == {
        'pyproject.toml', 'uv.lock', 'uv.toml', '.github/workflows/python-floor-canary.yml',
        '.github/scripts/pytest_workers.py', '.github/actions/enable-userns/action.yml',
    }
    body, items = _job_fields('python-floor-canary.yml', 'floor-canary')
    userns = [i for i,item in enumerate(items) if item.get('uses') == './.github/actions/enable-userns']
    checkout = [i for i,item in enumerate(items) if isinstance(item.get('uses'), str) and item['uses'].startswith('actions/checkout@')]
    assert len(userns) == len(checkout) == 1
    assert checkout[0] < userns[0] < items.index(named_step(body, 'Import smoke'))
    assert 'RAPTOR_ALLOW_DEGRADED_UNTRUSTED' not in json.dumps(body)
    install = named_step(body, 'Create venv from the lockfile on the floor interpreter')
    assert install.get('shell') == 'bash'
    assert 'uv export --locked --extra grammars --no-hashes | uv pip install -r -' in script(install)
    assert all(item.get('uses') != './.github/actions/setup-venv' for item in items)
    run = script(named_step(body, 'Fast test subset'))
    assert 'python .github/scripts/pytest_workers.py core/inventory core/dataflow' in run
    assert 'python -m pytest core/inventory core/dataflow -q -n "$workers" --dist loadfile' in run
    assert '-n auto' not in run
    assert 'python - <<' in script(named_step(body, 'Import smoke'))
    assert workflow['env'].get('PYTHON_VERSION') == '3.13'


def test_mypy_remains_a_full_tree_type_check_after_restore():
    _, items = _job_fields('mypy-nightly.yml', 'mypy')
    run, _, command = _run_owner(items, 'python .github/scripts/check_mypy_universe.py')
    assert 'source $VENV_PATH/bin/activate' in command
    restores = [index for index,item in enumerate(items) if item.get('uses') == './.github/actions/setup-venv']
    assert len(restores) == 1 and restores[0] < run


@pytest.mark.parametrize('file,name', RUNTIME_CONSUMERS)
def test_sca_consumers_share_only_the_runtime_profile(file, name):
    source, items = _job_fields(file, name)
    restore = named_step(source, 'Restore or rebuild runtime venv')
    assert restore.get('uses') == './.github/actions/setup-venv'
    inputs = restore['with']
    assert inputs.get('cache-key-prefix') == 'venv-runtime'
    assert inputs.get('uv-export-extra-args') == '--no-dev'
    assert inputs.get('save-on-rebuild') == 'true'
    assert 'install-method' not in inputs  # Preserve locked export/install.
    assert all(not str(item.get('uses', '')).startswith('astral-sh/setup-uv@') for item in items)
    assert all('uv pip install' not in body for _,_,body in _run_bodies(items))
    workflow = _workflow_source.load_mapping((_schedule.ROOT / '.github/workflows' / file).read_text())
    assert workflow['env'].get('VENV_PATH') == '.venv'
    expose = named_step(source, 'Expose runtime interpreter to subsequent steps')
    python = [i for i,item in enumerate(items) if isinstance(item.get('uses'), str) and item['uses'].startswith('actions/setup-python@')]
    assert len(python) == 1 and python[0] < items.index(restore) < items.index(expose)
    assert expose.get('shell') == 'bash'
    if file != 'typosquat-reaudit.yml':
        paths = set(workflow['on']['pull_request']['paths'])
        assert {'uv.toml', '.github/scripts/ci_cache_key.py'} <= paths
        if file == 'sca-compromise-check.yml':
            assert {'pyproject.toml', 'uv.lock', '.github/workflows/sca-compromise-check.yml',
                    '.github/actions/setup-venv/action.yml',
                    '.github/actions/enable-userns/action.yml'} <= paths
    else:
        assert 'pull_request' not in workflow['on']


def test_runtime_cache_does_not_replace_the_compromise_or_reaudit_checks():
    compromise = job('sca-compromise-check.yml', 'compromise-check')
    step = named_step(compromise, 'Run compromise-detection harness')
    run = script(step)
    assert 'packages/sca/scripts/raptor-sca-compromise-check' in run
    assert 'test/data/sca-e2e/compromise-corpus' in run and '--no-offline' in run
    assert step['env'].get('_RAPTOR_TRUSTED') == '1'
    reaudit = job('typosquat-reaudit.yml', 'reaudit')
    run = script(named_step(reaudit, 'Re-audit reviewed-legit (mechanical, no LLM)'))
    assert 'python -m packages.sca.supply_chain.typosquat_audit --reaudit' in run
    named_step(reaudit, 'Open / update issue when entries are flagged')


@pytest.mark.parametrize('file,name,prefix,args', CVSS_CONSUMERS)
def test_cvss_jobs_cache_the_locked_extra_and_keep_dependency_groups(file, name, prefix, args):
    source, items = _job_fields(file, name)
    restore = named_step(source, 'Restore or rebuild CVSS venv')
    assert restore.get('uses') == './.github/actions/setup-venv'
    inputs = restore['with']
    assert inputs.get('cache-key-prefix') == prefix
    assert inputs.get('uv-export-extra-args') == args
    assert inputs.get('save-on-rebuild') == 'true'
    assert 'install-method' not in inputs
    assert all(not str(item.get('uses', '')).startswith('astral-sh/setup-uv@') for item in items)
    commands = '\n'.join(body for _,_,body in _run_bodies(items))
    assert 'uv pip install' not in commands
    assert 'cvss==' not in commands
    expose = named_step(source, 'Expose runtime interpreter to subsequent steps')
    python = [i for i,item in enumerate(items) if isinstance(item.get('uses'), str) and item['uses'].startswith('actions/setup-python@')]
    assert len(python) == 1 and python[0] < items.index(restore) < items.index(expose)
    workflow = _workflow_source.load_mapping((_schedule.ROOT / '.github/workflows' / file).read_text())
    assert workflow['env'].get('VENV_PATH') == '.venv'


def test_shuffled_nightly_uses_the_pr_fast_tripwire_lifecycle():
    source = job('nightly_shuffled.yml', 'shuffled-fast')
    pr = job('tests.yml', 'python-unit-tests-fast')
    start = 'Start LLM hostname tripwire'
    stop = 'Stop LLM hostname tripwire and check connections'
    assert script(named_step(source, start)) == script(named_step(pr, start))
    assert script(named_step(source, stop)) == script(named_step(pr, stop))
    assert named_step(source, stop).get('if') == 'always()'
    test = 'Shuffled default-tier tests (seed ${{ matrix.iteration }})'
    for name in (start, test, stop):
        step = named_step(source, name)
        assert step.get('continue-on-error', 'false') == 'false'
        if name != stop:
            assert 'if' not in step
    items = steps(source)
    assert items.index(named_step(source, start)) < items.index(named_step(source, test)) < items.index(named_step(source, stop))
    assert items.index(named_step(source, stop)) < items.index(named_step(source, 'Check default-tier skip count against its recorded budget'))
    cohort = named_step(source, 'Run pristine entry cohort')
    assert cohort.get('if') == '${{ !cancelled() }}'
    assert cohort.get('continue-on-error', 'false') == 'false'
    assert items.index(named_step(source, test)) < items.index(cohort) < items.index(named_step(source, stop))
    detector = named_step(source, 'Run process-isolated detector controls')
    assert detector.get('if') == '${{ !cancelled() }}'
    assert detector.get('continue-on-error', 'false') == 'false'
    assert items.index(named_step(source, test)) < items.index(detector) < items.index(cohort)


def test_shuffled_nightly_retains_guard_evidence_with_existing_report():
    source = job('nightly_shuffled.yml', 'shuffled-fast')
    upload = named_step(source, 'Upload test results')
    assert upload.get('if') == 'always()'
    assert upload['with'].get('retention-days') == '14'
    assert set(upload['with']['path'].splitlines()) == {
        '${{ runner.temp }}/fast-iter-${{ matrix.iteration }}.xml',
        '${{ runner.temp }}/fast-iter-${{ matrix.iteration }}-*.xml',
        '${{ runner.temp }}/core-key-iter-${{ matrix.iteration }}-*.xml',
        '${{ runner.temp }}/core-key-iter-${{ matrix.iteration }}.pids.tsv',
        '${{ runner.temp }}/pytest-detector-fresh-*.xml',
        '${{ runner.temp }}/pytest-detector-fresh-pids.txt',
        '${{ runner.temp }}/pytest-pristine-entry.xml',
        '${{ runner.temp }}/pytest-pristine-entry-pid.txt',
        '${{ runner.temp }}/llm-tripwire/**/*.jsonl',
        '${{ runner.temp }}/llm-hosts/*.jsonl',
        '${{ runner.temp }}/llm-hosts/endpoints.json',
        '${{ runner.temp }}/llm-hosts/server.log',
    }
    # Each separately executed partition owns its narrow report upload.
    # Keep the original aggregate report and guard logs unchanged above.
    uploads = [item for item in steps(source)
               if str(item.get('uses', '')).startswith('actions/upload-artifact@')]
    expected_names = {
        'Upload test results',
        'Upload process-isolated witness reader results',
        'Upload process-isolated witness writer custody results',
        'Upload isolated original-route control results',
        'Upload process-isolated audit verification results',
        'Upload process-isolated orchestration metadata ownership results',
        'Upload process-isolated models configuration results',
        'Upload process-isolated metadata capacity results',
        'Upload process-isolated witness store results',
        'Upload process-isolated writer FIFO results',
        'Upload process-isolated resume terminal results',
        'Upload process-isolated journal index outage results',
        'Upload process-isolated journal checkpoint results',
        'Upload process-isolated journal slim results',
        'Upload process-isolated journal append results',
        'Upload process-isolated key metadata fixture results',
        'Upload process-isolated direct loader results',
        'Upload process-isolated frame preparation results',
        'Upload process-isolated binary inspection results',
        'Upload process-isolated structured cache thread results',
    }
    assert len(uploads) == len(expected_names)
    assert {item.get('name') for item in uploads} == expected_names
    partitions = (
        ('Upload process-isolated witness reader results', 'witness-fresh'),
        ('Upload process-isolated witness writer custody results', 'witness-writer-fresh'),
        ('Upload process-isolated audit verification results', 'dark-verify-fresh'),
        ('Upload process-isolated orchestration metadata ownership results', 'orchestration-owner-fresh'),
        ('Upload process-isolated models configuration results', 'models-config-fresh'),
        ('Upload process-isolated metadata capacity results', 'metadata-capacity-fresh'),
        ('Upload process-isolated witness store results', 'witness-store-fresh'),
        ('Upload process-isolated writer FIFO results', 'writer-fifo-fresh'),
        ('Upload process-isolated resume terminal results', 'resume-terminal-fresh'),
        ('Upload process-isolated journal index outage results', 'journal-index-outage-fresh'),
        ('Upload process-isolated journal checkpoint results', 'journal-checkpoint-fresh'),
        ('Upload process-isolated journal slim results', 'journal-slim-fresh'),
        ('Upload process-isolated journal append results', 'journal-append-fresh'),
        ('Upload process-isolated key metadata fixture results', 'key-metadata-fresh'),
        ('Upload process-isolated direct loader results', 'direct-loader-fresh'),
        ('Upload process-isolated frame preparation results', 'frame-preparation-fresh'),
        ('Upload process-isolated binary inspection results', 'binary-autodetect-fresh'),
        ('Upload process-isolated structured cache thread results', 'structured-cache-thread-fresh'),
    )
    isolated = named_step(source, 'Upload isolated original-route control results')
    assert isolated['uses'] == 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9'
    assert isolated['if'] == "${{ always() && steps.native_route_controls.outputs.selected == 'true' }}"
    assert 'continue-on-error' not in isolated
    assert isolated['with']['if-no-files-found'] == 'error'
    assert isolated['with']['retention-days'] == '7'
    assert isolated['with']['name'] == 'pytest-native-route-controls-${{ matrix.iteration }}'
    assert isolated['with']['path'].splitlines() == [
        '${{ runner.temp }}/pytest-native-route-controls.xml',
        '${{ runner.temp }}/pytest-native-route-controls-pid.txt',
    ]
    artifact_names = {upload['with']['name']}
    artifact_names.add(isolated['with']['name'])
    for label, prefix in partitions:
        retained = named_step(source, label)
        assert retained['uses'] == 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9'
        assert retained.get('if') == '${{ always() }}'
        assert 'continue-on-error' not in retained
        assert retained['with']['if-no-files-found'] == 'error'
        assert retained['with']['retention-days'] == '7'
        assert retained['with']['name'] == 'pytest-' + prefix + '-${{ matrix.iteration }}'
        assert retained['with']['name'] not in artifact_names
        artifact_names.add(retained['with']['name'])
        assert retained['with']['path'].splitlines() == [
            '${{ runner.temp }}/pytest-' + prefix + '-*.xml',
            '${{ runner.temp }}/pytest-' + prefix + '-pids.txt',
        ]


@pytest.mark.parametrize("variant", [
    "one-installer", "four-installers", "wrong-pin", "missing-cache-input",
    "no-installers", "lookalike-file", "lookalike-directory",
])
def test_semgrep_installer_contract_has_no_population_quota(tmp_path, monkeypatch, variant):
    workflows = tmp_path / ".github/workflows"
    workflows.mkdir(parents=True)
    donor = job("nightly-self-test.yml", "self-test")
    if variant in ("four-installers", "wrong-pin", "missing-cache-input"):
        for name in {name for name, _ in CONSUMERS}:
            (workflows / name).write_bytes((_schedule.ROOT / ".github/workflows" / name).read_bytes())
        if variant == "wrong-pin":
            for item in steps(donor):
                if 'run' in item:
                    item['run'] = item['run'].replace('"$(cat ' + PIN + ')"', '"semgrep==9.9.9"')
        elif variant == "missing-cache-input":
            setup = _pinned_action_step(donor, 'astral-sh/setup-uv')
            setup['with']['cache-dependency-glob'] = '\n'.join(line for line in setup['with']['cache-dependency-glob'].splitlines() if line != PIN)
        path = workflows / "nightly-self-test.yml"
        source = _workflow_source.load_mapping(path.read_text())
        source['jobs']['extra-semgrep'] = donor
        path.write_text(json.dumps(source))
    else:
        source = {'jobs': {'owned-semgrep': donor}}
        if variant == "no-installers":
            source = {'jobs': {'unrelated': {'steps': [{'run': 'echo owned'}]}}}
        (workflows / "owned.yml").write_text(json.dumps(source))
        if variant == "lookalike-file":
            (workflows / "ignored.yoml").write_text("not a workflow")
        elif variant == "lookalike-directory":
            (workflows / "ignored.yaml").mkdir()
    monkeypatch.setitem(vars(_schedule), "ROOT", tmp_path)
    if variant in ("wrong-pin", "missing-cache-input", "no-installers"):
        with pytest.raises(AssertionError):
            test_all_semgrep_installers_use_the_pin_and_include_it_in_download_cache_inputs()
    else:
        test_all_semgrep_installers_use_the_pin_and_include_it_in_download_cache_inputs()


@pytest.mark.parametrize('variant,accepted', [
    ('original-title', True), ('renamed-title', True), ('unnamed', True),
    ('quoted-ref', True), ('wrong-action', False), ('tag-ref', False),
    ('ambiguous-action', False), ('missing-input', False), ('missing-action', False),
])
def test_semgrep_cache_guard_uses_action_owner_not_display_label(tmp_path, monkeypatch, variant, accepted):
    reference = 'astral-sh/setup-uv@' + 'a' * 40
    if variant == 'wrong-action':
        reference = 'actions/setup-python@' + 'a' * 40
    elif variant == 'tag-ref':
        reference = 'astral-sh/setup-uv@v10'
    elif variant == 'quoted-ref':
        reference = repr(reference)
    title = 'Prepare tool download cache' if variant == 'renamed-title' else 'Install uv'
    setup = ('      - uses: ' + reference + '\n' if variant == 'unnamed'
             else '      - name: ' + title + '\n        uses: ' + reference + '\n')
    dependencies = ['uv.lock', 'pyproject.toml', 'uv.toml', PIN]
    if variant == 'missing-input':
        dependencies.remove('uv.toml')
    setup += '        with:\n          cache-dependency-glob: |\n' + ''.join('            ' + name + '\n' for name in dependencies)
    if variant == 'missing-action':
        setup = ''
    elif variant == 'ambiguous-action':
        setup += '      - name: Later uv setup\n        uses: astral-sh/setup-uv@v10\n'
    install = ('      - name: Install standalone Semgrep\n        run: |\n'
               '          uv tool install "$(cat ' + PIN + ')"\n')
    workflow = tmp_path / '.github/workflows/owned.yml'
    workflow.parent.mkdir(parents=True)
    workflow.write_text('jobs:\n  owned:\n    steps:\n' + setup + install)
    monkeypatch.setitem(vars(_schedule), 'ROOT', tmp_path)
    if accepted:
        test_all_semgrep_installers_use_the_pin_and_include_it_in_download_cache_inputs()
    else:
        with pytest.raises(AssertionError):
            test_all_semgrep_installers_use_the_pin_and_include_it_in_download_cache_inputs()


@pytest.mark.parametrize('variant,accepted', [
    ('flow-jobs', True), ('renamed-label', True), ('unrelated-flow-workflow', True),
    ('run-env-decoy', False), ('missing-cache-pin', False),
    ('mutable-setup-ref', False), ('duplicate-setup', False), ('inline-version', False),
])
def test_owned_semgrep_census_reads_actual_installer_and_cache_fields(tmp_path, monkeypatch, variant, accepted):
    import json
    setup = {'name': 'Owned setup', 'uses': 'astral-sh/setup-uv@' + 'a' * 40,
             'with': {'cache-dependency-glob': 'uv.lock\npyproject.toml\nuv.toml\n.github/scripts/semgrep-cli.txt'}}
    install = {'name': 'Owned install', 'run': 'uv tool install --python "$(command -v python3)" "$(cat .github/scripts/semgrep-cli.txt)"'}
    items = [setup, install]
    if variant == 'renamed-label':
        setup['name'] = 'Display only'
        install['name'] = 'Display only'
    elif variant == 'run-env-decoy':
        install['env'] = {'EXAMPLE': install.pop('run')}
    elif variant == 'missing-cache-pin':
        setup['with']['cache-dependency-glob'] = 'uv.lock\npyproject.toml\nuv.toml'
    elif variant == 'mutable-setup-ref':
        setup['uses'] = 'astral-sh/setup-uv@main'
    elif variant == 'duplicate-setup':
        items.append(dict(setup))
    elif variant == 'inline-version':
        install['run'] += ' semgrep==1.2.3'
    workflows = tmp_path / '.github/workflows'
    workflows.mkdir(parents=True)
    source = {'jobs': {'owned': {'steps': items}}}
    # Block layout is retained for controls aimed at fields, so their original
    # failure is not masked by the separate flow-jobs witness.
    if variant == 'flow-jobs':
        text = json.dumps(source)
    else:
        text = 'jobs:\n  owned:\n    steps:\n'
        for item in items:
            text += '      - name: ' + item['name'] + '\n'
            for key, value in item.items():
                if key == 'name':
                    continue
                if isinstance(value, dict):
                    text += '        ' + key + ':\n'
                    for field, literal in value.items():
                        text += '          ' + field + ': |\n' + ''.join('            ' + line + '\n' for line in literal.splitlines())
                else:
                    text += '        ' + key + ': ' + value + '\n'
    (workflows / 'owned.yml').write_text(text)
    if variant == 'unrelated-flow-workflow':
        (workflows / 'unrelated.yml').write_text(json.dumps({'jobs': {'other': {'steps': [{'run': 'echo owned'}]}}}))
    monkeypatch.setitem(vars(_schedule), 'ROOT', tmp_path)
    if accepted:
        test_all_semgrep_installers_use_the_pin_and_include_it_in_download_cache_inputs()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            test_all_semgrep_installers_use_the_pin_and_include_it_in_download_cache_inputs()


@pytest.mark.parametrize('variant,accepted', [
    ('flow-jobs', True), ('renamed-label', True), ('save-env-decoy', False),
    ('extra-env-example', True), ('command-env-example', True),
    ('producer-env-decoy', False), ('duplicate-restore', False),
    ('wrong-profile', False), ('reversed-setup', False),
])
def test_owned_scheduled_venv_policy_reads_actual_action_and_inputs(tmp_path, monkeypatch, variant, accepted):
    setup = {'name': 'Owned Python', 'uses': 'actions/setup-python@' + 'a' * 40}
    restore = {'name': 'Restore or rebuild venv', 'uses': './.github/actions/setup-venv',
               'with': {'save-on-rebuild': 'true'}}
    owner = {'steps': [setup, restore]}
    if variant == 'renamed-label':
        restore['name'] = 'Display only'
    elif variant == 'save-env-decoy':
        restore['env'] = {'save-on-rebuild': restore['with'].pop('save-on-rebuild')}
    elif variant == 'extra-env-example':
        restore['env'] = {'uv-export-extra-args': '--example'}
    elif variant == 'command-env-example':
        owner['env'] = {'EXAMPLE': 'uv venv'}
    elif variant == 'producer-env-decoy':
        owner['steps'].pop(0)
        owner['env'] = {'EXAMPLE': setup['uses']}
    elif variant == 'duplicate-restore':
        owner['steps'].append(dict(restore, name='Additional restore'))
    elif variant == 'wrong-profile':
        restore['with']['uv-export-extra-args'] = '--no-dev'
    elif variant == 'reversed-setup':
        owner['steps'].reverse()
    source = {'jobs': {'self-test': owner}}
    if variant == 'flow-jobs':
        text = json.dumps(source)
    else:
        text = 'jobs:\n  self-test:\n'
        if 'env' in owner:
            text += '    env:\n' + ''.join('      ' + key + ': ' + value + '\n' for key,value in owner['env'].items())
        text += '    steps:\n'
        for item in owner['steps']:
            text += '      - name: ' + item['name'] + '\n'
            for key,value in item.items():
                if key == 'name':
                    continue
                if isinstance(value, dict):
                    text += '        ' + key + ':\n'
                    for field,literal in value.items():
                        text += '          ' + field + ': ' + ("'true'" if literal == 'true' else literal) + '\n'
                else:
                    text += '        ' + key + ': ' + value + '\n'
    path = tmp_path / '.github/workflows/nightly-self-test.yml'
    path.parent.mkdir(parents=True)
    path.write_text(text)
    monkeypatch.setitem(vars(_schedule), 'ROOT', tmp_path)
    if accepted:
        test_scheduled_jobs_use_shared_exact_venv_and_save_successful_rebuilds('nightly-self-test.yml', 'self-test')
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            test_scheduled_jobs_use_shared_exact_venv_and_save_successful_rebuilds('nightly-self-test.yml', 'self-test')


@pytest.mark.parametrize('variant,accepted', [
    ('original-block', True), ('flow-jobs', True), ('renamed-labels', True),
    ('canary-run-env-decoy', False), ('canary-action-env-decoy', False),
    ('selftest-condition-env-decoy', False), ('selftest-order', False),
    ('mypy-cache-action-env-decoy', False), ('corpus-refusal-comment', False),
    ('warm-env-example', True),
])
def test_owned_scheduled_job_policies_use_action_and_command_fields(tmp_path, monkeypatch, variant, accepted):
    files = ['ubuntu26-canary.yml', 'nightly-self-test.yml', 'weekly_corpus.yml', 'mypy-nightly.yml']
    originals = {name: (_schedule.ROOT / '.github/workflows' / name).read_text() for name in files}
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
    monkeypatch.setitem(vars(_schedule), 'ROOT', tmp_path)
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


@pytest.mark.parametrize('variant,accepted', [
    ('block', True), ('flow', True), ('quoted-run', True), ('aliases', True),
    ('mutable-action', False), ('duplicate-action', False),
    ('run-env-decoy', False), ('duplicate-command', False),
])
def test_owned_scheduled_readers_decode_fields_without_executing_them(tmp_path, monkeypatch, variant, accepted):
    ref = 'astral-sh/setup-uv@' + 'a' * 40
    program = 'printf owned > NEVER-EXECUTE'
    setup = {'name': 'Tool', 'uses': ref}
    command = {'name': 'Command', 'run': program}
    items = [setup, command]
    if variant == 'mutable-action':
        setup['uses'] = 'astral-sh/setup-uv@main'
    elif variant == 'duplicate-action':
        items.append(dict(setup))
    elif variant == 'run-env-decoy':
        command['env'] = {'EXAMPLE': command.pop('run')}
    elif variant == 'duplicate-command':
        items.append(dict(command))
    if variant == 'flow':
        text = json.dumps({'jobs': {'owned': {'steps': items}}})
    elif variant == 'aliases':
        text = ('action: &action ' + ref + '\nprogram: &program ' + json.dumps(program)
                + '\njobs:\n  owned:\n    steps:\n      - name: Tool\n        uses: *action\n'
                + '      - name: Command\n        run: *program\n')
    else:
        text = 'name: Owned\njobs:\n  owned:\n    steps:\n'
        for item in items:
            text += '      - name: ' + item['name'] + '\n'
            for key, value in item.items():
                if key == 'name':
                    continue
                if isinstance(value, dict):
                    text += '        env: ' + json.dumps(value) + '\n'
                else:
                    literal = json.dumps(value) if variant == 'quoted-run' and key == 'run' else value
                    text += '        ' + key + ': ' + literal + '\n'
    workflow = tmp_path / '.github/workflows/owned.yml'
    workflow.parent.mkdir(parents=True)
    workflow.write_text(text)
    monkeypatch.setitem(vars(_schedule), 'ROOT', tmp_path)
    def read():
        owner = job('owned.yml', 'owned')
        _pinned_action_step(owner, 'astral-sh/setup-uv')
        return script(named_step(owner, 'Command')).strip()
    if accepted:
        assert read() == program
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            read()
    assert not (tmp_path / 'NEVER-EXECUTE').exists()


@pytest.mark.parametrize('variant', [
    'missing-reader', 'duplicate-name', 'success-only-upload',
    'missing-pid', 'broad-glob', 'unpinned-upload',
])
def test_shuffled_standalone_witness_uploads_refuse_missing_or_broad_evidence(monkeypatch, variant):
    source = json.loads(json.dumps(job('nightly_shuffled.yml', 'shuffled-fast')))
    reader = named_step(source, 'Upload process-isolated witness reader results')
    writer = named_step(source, 'Upload process-isolated witness writer custody results')
    if variant == 'missing-reader':
        source['steps'].remove(reader)
    elif variant == 'duplicate-name':
        writer['name'] = reader['name']
    elif variant == 'success-only-upload':
        writer['if'] = 'success()'
    elif variant == 'missing-pid':
        writer['with']['path'] = '${{ runner.temp }}/pytest-witness-writer-fresh-*.xml'
    elif variant == 'broad-glob':
        writer['with']['path'] = '${{ runner.temp }}/*.xml'
    else:
        writer['uses'] = 'actions/upload-artifact@main'
    monkeypatch.setitem(globals(), 'job', lambda *_: source)
    with pytest.raises(AssertionError):
        test_shuffled_nightly_retains_guard_evidence_with_existing_report()


def test_workflow_uses_local_git_ranges_and_retains_all_simulations():
    changes = _preflight_job('changes')
    preflight = _preflight_job('preflight')
    assert changes.get('outputs') == {'run': '${{ steps.scope.outputs.run }}'}
    for job in (changes, preflight):
        checkouts = [step for step in _preflight_steps(job)
                     if isinstance(step.get('uses'), str) and step['uses'].startswith('actions/checkout@')]
        assert len(checkouts) == 1
        assert checkouts[0].get('with', {}).get('fetch-depth') == '2'
    scope = _preflight_step(changes, 'scope')
    run = _preflight_step(preflight, 'simulation')
    for step in (scope, run):
        assert step.get('env', {}).get('BASE_SHA') == '${{ github.event.pull_request.base.sha }}'
        assert '--base "$BASE_SHA" --repo .' in step['run']
    assert '--run' in run['run']
    assert 'TEST_FILES' not in run.get('env', {})
    assert all('gh api --paginate' not in step.get('run', '') for step in _preflight_steps(changes))
    matrix = preflight['strategy']['matrix']['include']
    assert isinstance(matrix, list) and all(isinstance(leg, dict) for leg in matrix)
    assert {leg.get('sim') for leg in matrix} == {
        'hidden-optional-deps', 'hidden-tree-sitter',
        'duration-guard-and-tree-hygiene', 'shuffle-a', 'shuffle-b',
    }
    # Duration and checkout hygiene observe one identical unshuffled run.
    duration = [leg for leg in matrix if leg.get('sim') == 'duration-guard-and-tree-hygiene']
    assert len(duration) == 1
    assert duration[0].get('max_test_seconds') == '10'
    assert duration[0].get('tree_check') == 'true'
    assert 'shuffle_seed' not in duration[0]
    hygiene = _preflight_step(preflight, 'checkout_hygiene')
    condition = hygiene.get('if', '')
    assert '!cancelled()' in condition
    assert "matrix.tree_check == 'true'" in condition
    assert "steps.simulation.outcome == 'success'" in condition
    assert "steps.simulation.outcome == 'failure'" in condition
    assert 'continue-on-error' not in hygiene
    aggregate = _preflight_job('preflight-passed')
    assert aggregate.get('if') == 'always()'
    assert aggregate.get('needs') == ['changes', 'preflight']


@pytest.mark.parametrize('variant,accepted', [
    ('flow-jobs', True), ('renamed-labels', True), ('reordered-fields', True),
    ('missing-simulation', False), ('wrong-range-env', False),
    ('hygiene-allowed-failure', False), ('missing-shuffle', False),
])
def test_owned_preflight_source_layout_and_policy(tmp_path, monkeypatch, variant, accepted):
    import json
    checkout = {'uses': 'actions/checkout@owned', 'with': {'fetch-depth': '2'}}
    scope = {'id': 'scope', 'env': {'BASE_SHA': '${{ github.event.pull_request.base.sha }}'},
             'run': 'python preflight_scope.py --base "$BASE_SHA" --repo .'}
    simulation = {'id': 'simulation', 'name': 'Run changed tests under simulation',
                  'env': dict(scope['env']), 'run': scope['run'] + ' --run'}
    hygiene = {'id': 'checkout_hygiene', 'name': 'Verify the run left the checkout clean',
               'if': "${{ !cancelled() && matrix.tree_check == 'true' && (steps.simulation.outcome == 'success' || steps.simulation.outcome == 'failure') }}",
               'run': 'echo owned hygiene'}
    jobs = {
        'changes': {'outputs': {'run': '${{ steps.scope.outputs.run }}'}, 'steps': [checkout, scope]},
        'preflight': {'strategy': {'matrix': {'include': [
            {'sim': 'hidden-optional-deps'}, {'sim': 'hidden-tree-sitter'},
            {'sim': 'duration-guard-and-tree-hygiene', 'max_test_seconds': '10', 'tree_check': 'true'},
            {'sim': 'shuffle-a', 'shuffle_seed': '1${{ github.run_id }}'},
            {'sim': 'shuffle-b', 'shuffle_seed': '2${{ github.run_id }}'},
        ]}}, 'steps': [checkout, simulation, hygiene]},
        'preflight-passed': {'if': 'always()', 'needs': ['changes', 'preflight']},
    }
    if variant == 'renamed-labels':
        simulation['name'] = 'Changed-file simulation'; hygiene['name'] = 'Checkout hygiene'
    elif variant == 'reordered-fields':
        jobs['preflight']['steps'] = [dict(reversed(list(step.items()))) for step in jobs['preflight']['steps']]
    elif variant == 'missing-simulation':
        simulation.pop('id')
    elif variant == 'wrong-range-env':
        simulation['env'] = {'BASE_SHA': 'wrong'}
    elif variant == 'hygiene-allowed-failure':
        hygiene['continue-on-error'] = 'true'
    elif variant == 'missing-shuffle':
        jobs['preflight']['strategy']['matrix']['include'].pop()
    workflow = _SCRIPT.parents[1] / 'workflows/preflight.yml'
    original = Path.read_text
    source = json.dumps({'jobs': jobs})
    def read(path, *args, **kwargs):
        return source if path == workflow else original(path, *args, **kwargs)
    monkeypatch.setattr(Path, 'read_text', read)
    if accepted:
        test_workflow_uses_local_git_ranges_and_retains_all_simulations()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            test_workflow_uses_local_git_ranges_and_retains_all_simulations()
