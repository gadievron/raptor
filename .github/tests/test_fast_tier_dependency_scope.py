"""The grammar-enabled fast tier does not consume the base venv warmer."""

from copy import deepcopy
from functools import lru_cache
from itertools import product
from pathlib import Path
import re
import sys
from unittest.mock import patch as _import_path_patch
import json

import pytest


WORKFLOW = Path(__file__).resolve().parents[1] / 'workflows/tests.yml'
_OUTPUTS = ('python', 'sandbox', 'sca', 'exploit_feasibility')

with _import_path_patch.object(sys, "path", [str(WORKFLOW.parents[1] / 'scripts'), *sys.path]):
    import ci_workflow_yaml as _SOURCE

if (_SOURCE.__file__ is None
        or Path(_SOURCE.__file__).resolve()
        != (WORKFLOW.parents[1] / 'scripts' / 'ci_workflow_yaml.py').resolve()):
    raise ImportError('workflow source reader belongs to a different checkout')


@lru_cache(maxsize=1)
def _workflow(text):
    return _SOURCE.load_mapping(text)


def _job(name):
    owner = _workflow(WORKFLOW.read_text())['jobs'][name]
    assert isinstance(owner, dict), 'literal job required: ' + name
    return deepcopy(owner)


def _base_dependencies_selected(outputs):
    condition = _job('deps').get('if')
    assert isinstance(condition, str), 'dependency selection must remain explicit'
    condition = condition.strip().removeprefix('(').removesuffix(')')
    fields = []
    for term in condition.split('||'):
        comparison = re.fullmatch(r"needs\.changes\.outputs\.(\w+) == 'true'", term.strip())
        assert comparison and comparison[1] in _OUTPUTS, term
        fields.append(comparison[1])
    return any(outputs[field] for field in fields)


@pytest.mark.parametrize('flags', [
    pytest.param(flags, id=''.join('1' if flag else '0' for flag in flags))
    for flags in product((False, True), repeat=4)
])
def test_base_warmer_follows_actual_consumers(flags):
    outputs = dict(zip(_OUTPUTS, flags))
    assert _base_dependencies_selected(outputs) == any(
        outputs[field] for field in ('sandbox', 'sca', 'exploit_feasibility')
    )


def test_fast_tier_owns_its_grammar_venv():
    fast = _job('python-unit-tests-fast')
    assert fast.get('needs') == ['changes']
    assert 'needs.deps.' not in json.dumps(fast)
    profiles = [item for item in fast['steps'] if item.get('id') == 'fast_venv']
    assert len(profiles) == 1, 'one grammar profile owner required'
    profile = profiles[0]
    assert profile.get('uses') == './.github/actions/setup-venv'
    inputs = profile['with']
    assert inputs.get('cache-key-prefix') == 'venv-grammars'
    assert inputs.get('uv-export-extra-args') == '--extra grammars'
    assert inputs.get('save-on-rebuild') == 'true'


def test_base_consumers_and_required_status_keep_dependencies():
    for job in ('python-unit-tests-sandbox', 'python-unit-tests-sca',
                'python-unit-tests-exploit-feasibility'):
        needs = _job(job).get('needs')
        assert isinstance(needs, list) and {'changes', 'deps'} <= set(needs)
    barrier = _job('tests-passed')
    assert isinstance(barrier.get('needs'), list) and 'deps' in barrier['needs']
    payloads = [step['env']['NEEDS_JSON'] for step in barrier['steps']
                if 'NEEDS_JSON' in step.get('env', {})]
    assert len(payloads) == 1, 'one results-only gate payload required'
    assert json.loads(payloads[0]).get('deps') == {'result': "${{ needs['deps'].result }}"}
    assert barrier.get('if') == 'always()'


@pytest.mark.parametrize('variant,accepted', [
    ('original-block', True), ('flow-layout', True), ('quoted-job-key', True),
    ('wrong-profile-decoy', False), ('disabled-save-decoy', False),
])
def test_owned_fast_dependency_contract_reads_fields_not_yaml_spelling(tmp_path, monkeypatch, variant, accepted):
    text = WORKFLOW.read_text()
    if variant == 'flow-layout':
        text = json.dumps(_workflow(text))
    elif variant == 'quoted-job-key':
        text = text.replace('  python-unit-tests-fast:\n', "  'python-unit-tests-fast':\n")
    elif variant in {'wrong-profile-decoy', 'disabled-save-decoy'}:
        start = text.index('  python-unit-tests-fast:\n')
        head, fast = text[:start], text[start:]
        if variant == 'wrong-profile-decoy':
            before = '          cache-key-prefix: venv-grammars\n'
            after = "          cache-key-prefix: wrong\n          unused-example: 'cache-key-prefix: venv-grammars'\n"
        else:
            before = "          save-on-rebuild: 'true'\n"
            after = '          save-on-rebuild: false\n          unused-example: "save-on-rebuild: \'true\'"\n'
        assert before in fast
        text = head + fast.replace(before, after, 1)
    path = tmp_path / 'owned.yml'
    path.write_text(text)
    monkeypatch.setitem(globals(), 'WORKFLOW', path)
    def verify():
        test_fast_tier_owns_its_grammar_venv()
        test_base_consumers_and_required_status_keep_dependencies()
        test_sca_uses_the_locked_grammar_profile_for_function_reachability()
        for flags in product((False, True), repeat=4):
            test_base_warmer_follows_actual_consumers(flags)
    if accepted:
        verify()
    else:
        with pytest.raises((AssertionError, KeyError, ValueError)):
            verify()


def test_sca_uses_the_locked_grammar_profile_for_function_reachability():
    sca = _job('python-unit-tests-sca')
    profiles = [item for item in sca['steps'] if item.get('uses') == './.github/actions/setup-venv']
    assert len(profiles) == 1, 'one SCA grammar restore owner required'
    inputs = profiles[0]['with']
    assert inputs.get('cache-key-prefix') == 'venv-grammars'
    assert inputs.get('uv-export-extra-args') == '--extra grammars'


def test_reusable_tiers_and_image_share_the_grammar_profile():
    root = WORKFLOW.parents[2]
    tier = (root / '.github/workflows/_tier.yml').read_text()
    image, runner = tier.split('  image:\n', 1)[1].split('  runner:\n', 1)
    for job in (image, runner):
        assert 'uv export --locked --extra grammars --no-hashes' in job
    reconcile = image.split('      - name: Reconcile deps\n', 1)[1].split('      - name:', 1)[0]
    assert '/etc/raptor-ci-deps-grammars.hash' in reconcile
    assert '/etc/raptor-ci-deps.hash' not in reconcile
    dockerfile = (root / '.github/docker/ci-deps.Dockerfile').read_text()
    assert 'uv export --locked --extra grammars --no-hashes' in dockerfile
    assert 'sha256sum pyproject.toml uv.lock > /etc/raptor-ci-deps-grammars.hash' in dockerfile
    assert 'tree_sitter_c, tree_sitter_go' in dockerfile
