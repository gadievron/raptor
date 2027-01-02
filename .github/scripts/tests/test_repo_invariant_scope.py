"""Test invariant step selection and CI skip-budget policy."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from core.testing.module_registry import fresh_module_tree, module_registry_scope


SCRIPTS = Path(__file__).resolve().parents[1]
with (
    patch.object(sys, "path", [str(SCRIPTS), *sys.path]),
    module_registry_scope("ci_workflow_yaml"),
):
    import ci_workflow_yaml as workflow_source

    _expected_reader = (SCRIPTS / "ci_workflow_yaml.py").resolve()
    if (workflow_source.__file__ is None
            or Path(workflow_source.__file__).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml resolved outside the repository")
    if (workflow_source.__spec__ is None or workflow_source.__spec__.origin is None
            or Path(workflow_source.__spec__.origin).resolve() != _expected_reader):
        raise ImportError("ci_workflow_yaml has a foreign import origin")

with (
    patch.object(sys, 'path', [str(SCRIPTS), *sys.path]),
    module_registry_scope(
        'repo_invariant_scope', 'check_env_docs', 'ci_change_scope', 'runtime_universe',
    ) as modules,
):
    modules.pop('repo_invariant_scope', None)
    import repo_invariant_scope as scope


@pytest.fixture(scope="module", autouse=True)
def _registered_helpers():
    with module_registry_scope('repo_invariant_scope') as modules:
        modules['repo_invariant_scope'] = scope
        yield


def write(repo, name):
    path = repo / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('value = 1\n')
    return name


@pytest.mark.parametrize('name, env, redos', [
    ('README.md', False, False), ('docs/architecture.md', False, False),
    ('LICENSE', False, False), ('docs/environment.md', True, False),
    ('docs/environment-internals.md', True, False),
    ('core/reader.py', True, True), ('entry.py', True, True),
    ('core/tests/test_reader.py', True, False),
    ('packages/x/fixtures/reader.py', True, False),
    ('core/scripts/verify.py', True, False),
    ('core/testing/state_isolation.py', True, True),
    ('core/testing_helpers/reader.py', True, True),
    ('core/build/reader.py', True, True),
    ('libexec/wrapper', True, True), ('bin/wrapper', True, False),
    ('.devcontainer/helper.py', True, False), ('.devcontainer/Dockerfile', True, False),
    ('core/config.json', False, True),
    ('core/llm/model_brokers/registry.json', True, True),
    ('core/tests/fixture.txt', False, False),
    ('.github/tests/data/redos_pins.json', True, True),
    ('.github/scripts/check_env_docs.py', True, True),
    ('.github/scripts/runtime_universe.py', True, True),
    ('.github/workflows/lint.yml', True, True),
])
def test_input_families(tmp_path, name, env, redos):
    result = scope.plan(tmp_path, [write(tmp_path, name)])
    assert {key: value for key, value in result.items() if key not in ('canonical_json_run', 'pipeline_run')} == {'env_docs_run': env, 'redos_run': redos}


@pytest.mark.parametrize('name', [
    'conftest.py', 'core/tests/conftest.py', 'pytest.ini', 'pyproject.toml',
    'uv.lock', 'uv.toml', 'requirements-dev.txt', '.gitattributes', '.gitmodules',
    '.gitignore', '.python-version',
])
def test_execution_and_discovery_changes_keep_both_steps(tmp_path, name):
    assert all(scope.plan(tmp_path, [write(tmp_path, name)]).values())


@pytest.mark.parametrize('changed', [None, ['deleted.py'], ['deleted.md'], ['../escape.md'], ['/absolute.md'], ['./README.md']])
def test_unknown_deleted_or_noncanonical_paths_keep_coverage(tmp_path, changed):
    write(tmp_path, 'README.md')
    assert all(scope.plan(tmp_path, changed).values())


def test_directory_change_is_not_empty_coverage(tmp_path):
    (tmp_path / 'new_submodule').mkdir()
    assert all(scope.plan(tmp_path, ['new_submodule']).values())


def test_known_empty_diff_can_skip_both(tmp_path):
    assert not any(scope.plan(tmp_path, []).values())


@pytest.mark.parametrize('which', ['env', 'redos'])
def test_roots_are_derived_and_support_nested_prefixes(tmp_path, monkeypatch, which):
    if which == 'env':
        monkeypatch.setattr(scope.env_docs, 'PY_ROOTS', ['new/nested'])
    else:
        monkeypatch.setattr(scope.runtime, 'RUNTIME_ROOTS', ('new/nested',))
    result = scope.plan(tmp_path, [write(tmp_path, 'new/nested/reader.py')])
    assert {key: value for key, value in result.items() if key not in ('canonical_json_run', 'pipeline_run')} == {'env_docs_run': which == 'env', 'redos_run': which == 'redos'}


def test_scanner_language_extensions_and_scope_share_detection(tmp_path, monkeypatch):
    path = tmp_path / 'core/new_extension.source'
    path.parent.mkdir()
    path.write_text("import os\nos.getenv('RAPTOR_FUTURE_LANGUAGE')\n")
    original = scope.env_docs.source_kind
    monkeypatch.setattr(scope.env_docs, 'source_kind',
                        lambda path: 'python' if path.suffix == '.source' else original(path))
    assert scope.plan(tmp_path, ['core/new_extension.source'])['env_docs_run']
    inventory = scope.env_docs.scan_tree(tmp_path)
    assert 'RAPTOR_FUTURE_LANGUAGE' in inventory.vars


def test_workflow_gates_only_reviewed_steps_and_preserves_failure_reporting():
    try:
        source = workflow_source.load_mapping((SCRIPTS.parent / 'workflows/lint.yml').read_text())
    except workflow_source.SourceError as exc:
        raise AssertionError('unsupported workflow source') from exc
    jobs = source.get('jobs')
    assert isinstance(jobs, dict), 'workflow jobs missing'
    job = jobs['repo-invariants']
    assert isinstance(job, dict) and 'needs' not in job  # Independent runner queue.
    steps = job.get('steps')
    assert isinstance(steps, list) and all(isinstance(step, dict) for step in steps)

    def by_id(identity):
        selected = [step for step in steps if step.get('id') == identity]
        assert len(selected) == 1, 'missing or ambiguous step: ' + identity
        return selected[0]

    selected = by_id('invariant_scope')
    base = selected.get('env', {}).get('BASE_SHA', '')
    assert 'github.event.merge_group.base_sha' in base
    assert 'steps.push_base.outputs.base' in base
    assert 'github.event.before' not in base
    assert selected.get('run') == 'python3 .github/scripts/repo_invariant_scope.py'
    env_docs = [step for step in steps if step.get('run') == 'python3 .github/scripts/check_env_docs.py']
    assert len(env_docs) == 1, 'missing or ambiguous env-docs command'
    canonical = [step for step in steps if step.get('run') == 'python3 .github/scripts/check_canonical_json.py']
    assert len(canonical) == 1, 'missing or ambiguous canonical-JSON command'
    pipeline = [step for step in steps if step.get('run') == 'python3 .github/scripts/check_workflow_pipefail.py']
    assert len(pipeline) == 1, 'missing or ambiguous pipeline command'
    pytest_step = by_id('invariant_pytest')
    for step, output in [(env_docs[0], 'env_docs_run'), (canonical[0], 'canonical_json_run'),
                         (pytest_step, 'redos_run'), (pipeline[0], 'pipeline_run'),
                         (by_id('pipeline_yaml'), 'pipeline_run')]:
        condition = step.get('if', '')
        assert "!cancelled()" in condition
        assert "steps.invariant_python.outcome == 'success'" in condition
        assert "steps.invariant_scope.outputs." + output + " != 'false'" in condition
    # A failed checkout leaves Python skipped. A failed install must not start
    # pytest, but failure in an independent detector must not hide its peers.
    python = by_id('invariant_python')
    assert python.get('if') is None
    assert by_id('redos_census').get('if') == (
        "${{ !cancelled() && steps.invariant_pytest.outcome == 'success' }}")
    # Keep every step: duplicate display labels and unnamed steps are legal,
    # and must never erase a detector from the policy check.
    for step in steps:
        run = step.get('run', '')
        assert isinstance(run, str), 'literal run command required'
        if 'python3 .github/scripts/check_' in run:
            condition = step.get('if', '')
            assert "!cancelled()" in condition
            assert step.get('continue-on-error') is None
            if 'check_skip_budget.py' in run:
                assert "steps.redos_census.outcome == 'failure'" in condition
                assert "steps.redos_census.outcome == 'success'" in condition
                assert "--lane redos-census --full" in run
            else:
                assert "steps.invariant_python.outcome == 'success'" in condition
                assert 'success()' not in condition
                if ('check_env_docs.py' not in run and 'check_canonical_json.py' not in run
                        and 'check_workflow_pipefail.py' not in run):
                    assert 'invariant_scope' not in condition
    needs = jobs['lint-passed'].get('needs')
    assert 'repo-invariants' in (needs if isinstance(needs, list) else [needs])


@pytest.mark.parametrize('variant,accepted', [
    ('renamed-labels', True), ('quoted-jobs', True), ('block-needs', True),
    ('unverified-base', False), ('safe-duplicate-label', True),
    ('hidden-failing-duplicate', False), ('unnamed-detector', False),
])
def test_invariant_policy_tracks_steps_not_display_label_dictionary(monkeypatch, variant, accepted):
    path = SCRIPTS.parent / 'workflows/lint.yml'
    original_read = Path.read_text
    source = original_read(path)
    detector = ("      - name: Run miswiring detector against baseline\n"
                "        if: ${{ !cancelled() && steps.invariant_python.outcome == 'success' }}\n"
                "        run: python3 .github/scripts/check_miswiring.py\n")
    assert source.count(detector) == 1
    if variant == 'renamed-labels':
        for name in ('Set up Python', 'Install pytest', 'Run env-var documentation drift check', 'Run ReDoS idiom census'):
            source = source.replace('- name: ' + name + '\n', '- name: Owned ' + name + '\n')
    elif variant == 'quoted-jobs':
        source = source.replace('  repo-invariants:\n', '  "repo-invariants":\n').replace('  lint-passed:\n', '  "lint-passed":\n')
    elif variant == 'block-needs':
        before = '    needs: [ruff-pr, ruff-tree, command-metadata, repo-invariants]'
        assert source.count(before) == 1
        source = source.replace(before, '    needs:\n      - ruff-pr\n      - ruff-tree\n      - command-metadata\n      - repo-invariants')
    elif variant == 'unverified-base':
        source = source.replace('steps.push_base.outputs.base', 'steps.push_base.outputs.other')
        source = source.replace(detector, '      # steps.push_base.outputs.base\n' + detector)
    elif variant == 'safe-duplicate-label':
        source = source.replace(detector, detector * 2, 1)
    elif variant == 'hidden-failing-duplicate':
        bad = detector.replace('        run:', '        continue-on-error: true\n        run:', 1)
        source = source.replace(detector, bad + detector, 1)
    else:
        bad = ("      - run: python3 .github/scripts/check_owned_source_fixture.py\n"
               "        if: ${{ !cancelled() && steps.invariant_python.outcome == 'success' }}\n"
               "        continue-on-error: true\n")
        source = source.replace(detector, bad + detector, 1)
    assert source != original_read(path)
    monkeypatch.setattr(Path, 'read_text', lambda p, *a, **k: source if p == path else original_read(p, *a, **k))
    if accepted:
        test_workflow_gates_only_reviewed_steps_and_preserves_failure_reporting()
    else:
        with pytest.raises(AssertionError):
            test_workflow_gates_only_reviewed_steps_and_preserves_failure_reporting()


@pytest.mark.parametrize('name', ['README.md', 'docs/guide.md', 'LICENSE'])
def test_known_noncanonical_inputs_do_not_need_a_canonical_scan(tmp_path, name):
    # Missing output means run: mirrors the workflow's != false fallback.
    assert Path(scope.__file__).resolve() == (SCRIPTS / 'repo_invariant_scope.py').resolve()
    assert Path(scope.plan.__code__.co_filename).resolve() == Path(scope.__file__).resolve()
    assert scope.plan(tmp_path, [write(tmp_path, name)]).get('canonical_json_run', True) is False


def test_canonical_input_scope_covers_actual_gate_walk_including_dev_scripts(tmp_path):
    for name in ['core/runtime.py', 'core/scripts/verify.py', 'packages/p/runtime.py',
                 'plugins/hook.py', 'engine/check.py', 'entry.py',
                 'core/tests/fixture.py', 'core/testing/fixture.py']:
        write(tmp_path, name)
    launcher = tmp_path / 'libexec/owned'
    launcher.parent.mkdir()
    launcher.write_text('#!/usr/bin/env python3\nvalue = 1\n')
    with module_registry_scope("check_canonical_json", "ast_census", "runtime_universe") as modules:
        modules.pop("check_canonical_json", None)
        original_sys_path = sys.path
        try:
            sys.path = [str(SCRIPTS), *original_sys_path]
            import check_canonical_json as gate

            expected_gate = (SCRIPTS / "check_canonical_json.py").resolve()
            if gate.__file__ is None or Path(gate.__file__).resolve() != expected_gate:
                raise ImportError("check_canonical_json resolved outside the repository")
            if (gate.__spec__ is None or gate.__spec__.origin is None
                    or Path(gate.__spec__.origin).resolve() != expected_gate):
                raise ImportError("check_canonical_json has a foreign import origin")
        finally:
            sys.path = original_sys_path
    sources = list(gate.iter_python_files(tmp_path))
    assert tmp_path / 'core/scripts/verify.py' in sources
    assert launcher in sources
    assert tmp_path / 'core/tests/fixture.py' not in sources
    assert tmp_path / 'core/testing/fixture.py' not in sources
    for path in sources:
        assert scope.plan(tmp_path, [path.relative_to(tmp_path).as_posix()]).get('canonical_json_run', True)


@pytest.mark.parametrize('changed', [None, ['deleted.py'], ['../escape.md'], ['/absolute.md']])
def test_uncertain_changes_keep_the_canonical_scan(tmp_path, changed):
    assert scope.plan(tmp_path, changed).get('canonical_json_run', True) is True


@pytest.mark.parametrize('name', ['.github/scripts/check_canonical_json.py',
                                 '.github/scripts/canonical_json_baseline.json',
                                 '.github/scripts/runtime_universe.py', 'pyproject.toml', 'conftest.py'])
def test_canonical_gate_metadata_keeps_the_scan(tmp_path, name):
    assert scope.plan(tmp_path, [write(tmp_path, name)]).get('canonical_json_run', True) is True


@pytest.mark.parametrize('name', ['README.md', 'docs/guide.md', 'core/reader.py',
                                 'packages/p/reader.py', 'core/scripts/verify.py', 'libexec/owned'])
def test_known_nonpipeline_inputs_skip_pipeline_and_its_setup(tmp_path, name):
    assert Path(scope.__file__).resolve() == (SCRIPTS / 'repo_invariant_scope.py').resolve()
    assert Path(scope.plan.__code__.co_filename).resolve() == Path(scope.__file__).resolve()
    # Absent output retains execution, just like the workflow's != false guard.
    assert scope.plan(tmp_path, [write(tmp_path, name)]).get('pipeline_run', True) is False


@pytest.mark.parametrize('name', ['.github/workflows/owned.yml', '.github/actions/owned/action.yml',
                                 '.github/scripts/check_workflow_pipefail.py', '.github/scripts/ci_workflow_yaml.py',
                                 '.github/scripts/ci_tool_requirement.py', 'pyproject.toml', 'uv.lock',
                                 'requirements-ci.txt', 'conftest.py', 'sitecustomize.py'])
def test_pipeline_metadata_and_startup_inputs_keep_execution(tmp_path, name):
    assert scope.plan(tmp_path, [write(tmp_path, name)]).get('pipeline_run', True) is True


def test_pipeline_scope_covers_both_actual_scanned_source_families(tmp_path):
    workflow = tmp_path / '.github/workflows/owned.yml'
    action = tmp_path / '.github/actions/owned/action.yml'
    workflow.parent.mkdir(parents=True)
    action.parent.mkdir(parents=True)
    workflow.write_text('jobs: {owned: {steps: [{name: Owned, run: "false | true"}]}}')
    action.write_text('runs: {using: composite, steps: [{name: Owned, shell: sh, run: "false | true"}]}')
    with module_registry_scope("check_workflow_pipefail", "ci_workflow_yaml") as modules:
        modules.pop("check_workflow_pipefail", None)
        original_sys_path = sys.path
        try:
            sys.path = [str(SCRIPTS), *original_sys_path]
            import check_workflow_pipefail as gate

            expected_gate = (SCRIPTS / "check_workflow_pipefail.py").resolve()
            if gate.__file__ is None or Path(gate.__file__).resolve() != expected_gate:
                raise ImportError("check_workflow_pipefail resolved outside the repository")
            if (gate.__spec__ is None or gate.__spec__.origin is None
                    or Path(gate.__spec__.origin).resolve() != expected_gate):
                raise ImportError("check_workflow_pipefail has a foreign import origin")
        finally:
            sys.path = original_sys_path
    findings = gate.scan_tree(tmp_path)  # Source detection only, no shell execution.
    assert {item.key for item in findings} == {'owned.yml::owned::Owned', 'actions/owned/action.yml::runs::Owned'}
    for path in (workflow, action):
        assert scope.plan(tmp_path, [path.relative_to(tmp_path).as_posix()]).get('pipeline_run', True) is True


@pytest.mark.parametrize('changed', [None, ['deleted.md'], ['../escape.md'], ['/absolute.md']])
def test_pipeline_uncertainty_never_publishes_a_skip(tmp_path, changed):
    assert scope.plan(tmp_path, changed).get('pipeline_run', True) is True


def test_mixed_runtime_and_docs_keep_original_censuses_without_pipeline(tmp_path):
    changed = [write(tmp_path, 'core/reader.py'), write(tmp_path, 'README.md')]
    assert scope.plan(tmp_path, changed) == {
        'env_docs_run': True, 'redos_run': True, 'canonical_json_run': True, 'pipeline_run': False,
    }


# Skip reporting and budget enforcement use the same local gate as CI.
@pytest.fixture(scope="module")
def gate():
    expected = (SCRIPTS / "check_skip_budget.py").resolve()
    with fresh_module_tree("check_skip_budget"):
        with patch.object(sys, "path", [str(SCRIPTS), *sys.path]):
            import check_skip_budget

        if check_skip_budget.__file__ is None or Path(check_skip_budget.__file__).resolve() != expected:
            raise ImportError("Skip-budget gate belongs to a different checkout")
        spec = check_skip_budget.__spec__
        if spec is None or spec.origin is None or Path(spec.origin).resolve() != expected:
            raise ImportError("Skip-budget gate has a foreign import origin")
        return check_skip_budget


def _junit(tmp_path: Path, name: str, skipped: int, tests: int = 50,
           suites: int = 1) -> Path:
    """A junit file shaped like pytest's --junitxml output."""
    body = "".join(
        f'<testsuite name="pytest{i}" errors="0" failures="0" '
        f'skipped="{skipped}" tests="{tests}" time="1.0"></testsuite>'
        for i in range(suites)
    )
    p = tmp_path / name
    p.write_text(f"<?xml version='1.0'?><testsuites>{body}</testsuites>",
                 encoding="utf-8")
    return p


def _baseline(tmp_path: Path, entries: dict) -> Path:
    p = tmp_path / "baseline.json"
    p.write_text(json.dumps(entries), encoding="utf-8")
    return p


def _run(gate, monkeypatch, capsys, argv: list[str]) -> tuple[int, str]:
    monkeypatch.setattr("sys.argv", ["check_skip_budget.py", *argv])
    rc = gate.main()
    return rc, capsys.readouterr().out


class TestJunitParsing:
    def test_counts_skips(self, gate, tmp_path):
        xml = _junit(tmp_path, "a.xml", skipped=7)
        assert gate.count_skips(xml) == 7

    def test_sums_multiple_suites(self, gate, tmp_path):
        xml = _junit(tmp_path, "a.xml", skipped=3, suites=2)
        assert gate.count_skips(xml) == 6

    def test_missing_file_raises(self, gate, tmp_path):
        with pytest.raises(ValueError, match="cannot read"):
            gate.count_skips(tmp_path / "nope.xml")

    def test_xml_without_testsuite_raises(self, gate, tmp_path):
        p = tmp_path / "bad.xml"
        p.write_text("<notjunit/>", encoding="utf-8")
        with pytest.raises(ValueError, match="no <testsuite>"):
            gate.count_skips(p)


class TestGateSemantics:
    def test_growth_over_recorded_count_fails(
        self, gate, tmp_path, monkeypatch, capsys,
    ):
        xml = _junit(tmp_path, "a.xml", skipped=9)
        base = _baseline(tmp_path, {"lane-x": {"skips": 5}})
        rc, out = _run(gate, monkeypatch, capsys, [
            "--lane", "lane-x", "--junit-xml", str(xml),
            "--baseline", str(base),
        ])
        assert rc == 1
        assert "skip count changed vs baseline" in out
        assert "9 > recorded 5" in out

    def test_at_recorded_count_passes(
        self, gate, tmp_path, monkeypatch, capsys,
    ):
        xml = _junit(tmp_path, "a.xml", skipped=5)
        base = _baseline(tmp_path, {"lane-x": {"skips": 5}})
        rc, _ = _run(gate, monkeypatch, capsys, [
            "--lane", "lane-x", "--junit-xml", str(xml),
            "--baseline", str(base),
        ])
        assert rc == 0

    def test_shrink_is_silent_on_filtered_runs(
        self, gate, tmp_path, monkeypatch, capsys,
    ):
        # A path-filtered run collects a subset — a lower count is
        # expected, not stale headroom.
        xml = _junit(tmp_path, "a.xml", skipped=1)
        base = _baseline(tmp_path, {"lane-x": {"skips": 5}})
        rc, out = _run(gate, monkeypatch, capsys, [
            "--lane", "lane-x", "--junit-xml", str(xml),
            "--baseline", str(base),
        ])
        assert rc == 0
        assert "WARN" not in out

    def test_shrink_warns_on_full_runs(
        self, gate, tmp_path, monkeypatch, capsys,
    ):
        xml = _junit(tmp_path, "a.xml", skipped=1)
        base = _baseline(tmp_path, {"lane-x": {"skips": 5}})
        rc, out = _run(gate, monkeypatch, capsys, [
            "--lane", "lane-x", "--junit-xml", str(xml),
            "--baseline", str(base), "--full",
        ])
        assert rc == 0
        assert "WARN" in out
        assert "skip count changed vs baseline" in out

    def test_unrecorded_lane_notices_without_failing(
        self, gate, tmp_path, monkeypatch, capsys,
    ):
        # Adoption path: counts are runner-environment facts, seeded
        # from a CI run's own output — an unrecorded lane must report,
        # never block.
        xml = _junit(tmp_path, "a.xml", skipped=4)
        base = _baseline(tmp_path, {})
        rc, out = _run(gate, monkeypatch, capsys, [
            "--lane", "new-lane", "--junit-xml", str(xml),
            "--baseline", str(base),
        ])
        assert rc == 0
        assert "NOTICE" in out
        assert "--write-baseline" in out

    def test_multiple_junit_files_sum(
        self, gate, tmp_path, monkeypatch, capsys,
    ):
        a = _junit(tmp_path, "a.xml", skipped=3)
        b = _junit(tmp_path, "b.xml", skipped=4)
        base = _baseline(tmp_path, {"lane-x": {"skips": 6}})
        rc, out = _run(gate, monkeypatch, capsys, [
            "--lane", "lane-x", "--junit-xml", str(a),
            "--junit-xml", str(b), "--baseline", str(base),
        ])
        assert rc == 1
        assert "7 > recorded 6" in out

    def test_unreadable_junit_is_a_usage_error_not_a_pass(
        self, gate, tmp_path, monkeypatch, capsys,
    ):
        base = _baseline(tmp_path, {"lane-x": {"skips": 5}})
        rc, _ = _run(gate, monkeypatch, capsys, [
            "--lane", "lane-x", "--junit-xml", str(tmp_path / "gone.xml"),
            "--baseline", str(base),
        ])
        assert rc == 2

    def test_absent_baseline_is_the_adoption_path(
        self, gate, tmp_path, monkeypatch, capsys,
    ):
        xml = _junit(tmp_path, "a.xml", skipped=4)
        rc, out = _run(gate, monkeypatch, capsys, [
            "--lane", "lane-x", "--junit-xml", str(xml),
            "--baseline", str(tmp_path / "never-written.json"),
        ])
        assert rc == 0
        assert "NOTICE" in out

    def test_corrupt_baseline_fails_closed_in_read_mode(
        self, gate, tmp_path, monkeypatch, capsys,
    ):
        # A present-but-unparseable baseline must be exit 2, not the
        # NOTICE path: falling open would demote EVERY recorded lane
        # to non-enforcing behind one corrupt commit.
        xml = _junit(tmp_path, "a.xml", skipped=4)
        base = tmp_path / "baseline.json"
        base.write_text("{not json", encoding="utf-8")
        rc, out = _run(gate, monkeypatch, capsys, [
            "--lane", "lane-x", "--junit-xml", str(xml),
            "--baseline", str(base),
        ])
        assert rc == 2
        assert "NOTICE" not in out

    def test_misshapen_baseline_fails_closed_in_read_mode(
        self, gate, tmp_path, monkeypatch, capsys,
    ):
        xml = _junit(tmp_path, "a.xml", skipped=4)
        base = tmp_path / "baseline.json"
        base.write_text('["not", "an", "object"]', encoding="utf-8")
        rc, _ = _run(gate, monkeypatch, capsys, [
            "--lane", "lane-x", "--junit-xml", str(xml),
            "--baseline", str(base),
        ])
        assert rc == 2

    def test_non_integer_skips_row_is_an_error_not_a_notice(
        self, gate, tmp_path, monkeypatch, capsys,
    ):
        xml = _junit(tmp_path, "a.xml", skipped=4)
        base = _baseline(tmp_path, {"lane-x": {"skips": "5"}})
        rc, out = _run(gate, monkeypatch, capsys, [
            "--lane", "lane-x", "--junit-xml", str(xml),
            "--baseline", str(base),
        ])
        assert rc == 2
        assert "NOTICE" not in out


class TestWriteBaseline:
    def test_records_lane_and_preserves_other_rows_and_notes(
        self, gate, tmp_path, monkeypatch, capsys,
    ):
        xml = _junit(tmp_path, "a.xml", skipped=8)
        base = _baseline(tmp_path, {
            "lane-x": {"skips": 5, "note": "reviewed"},
            "lane-y": {"skips": 2, "note": "other lane"},
        })
        rc, _ = _run(gate, monkeypatch, capsys, [
            "--lane", "lane-x", "--junit-xml", str(xml),
            "--baseline", str(base), "--write-baseline",
        ])
        assert rc == 0
        data = json.loads(base.read_text(encoding="utf-8"))
        assert data["lane-x"] == {"skips": 8, "note": "reviewed"}
        assert data["lane-y"] == {"skips": 2, "note": "other lane"}

    def test_unreadable_baseline_refuses_the_rewrite(
        self, gate, tmp_path, monkeypatch,
    ):
        xml = _junit(tmp_path, "a.xml", skipped=8)
        base = tmp_path / "baseline.json"
        base.write_text("{not json", encoding="utf-8")
        monkeypatch.setattr("sys.argv", [
            "check_skip_budget.py", "--lane", "lane-x",
            "--junit-xml", str(xml), "--baseline", str(base),
            "--write-baseline",
        ])
        with pytest.raises(SystemExit):
            gate.main()
        assert base.read_text(encoding="utf-8") == "{not json"


@pytest.mark.parametrize('count', [-1, -100])
def test_negative_xml_skip_counts_are_rejected(gate, tmp_path, count):
    xml = _junit(tmp_path, 'bad.xml', skipped=count)
    with pytest.raises(ValueError, match='non-negative integer'):
        gate.count_skips(xml)


@pytest.mark.parametrize('count', [True, False, -1])
def test_boolean_or_negative_baseline_count_is_invalid(
    gate, tmp_path, monkeypatch, capsys, count,
):
    xml = _junit(tmp_path, 'a.xml', skipped=0)
    base = _baseline(tmp_path, {'lane-x': {'skips': count}})
    rc, _ = _run(gate, monkeypatch, capsys, [
        '--lane', 'lane-x', '--junit-xml', str(xml), '--baseline', str(base),
    ])
    assert rc == 2


@pytest.mark.parametrize('data', [[], {'lane-x': {'skips': 2}, 'lane-y': 3}])
def test_refresh_refuses_to_erase_misshapen_baseline(gate, tmp_path, data):
    base = _baseline(tmp_path, data)
    original = base.read_bytes()
    with pytest.raises(SystemExit):
        gate.write_baseline(base, 'lane-x', 5)
    assert base.read_bytes() == original


@pytest.mark.parametrize('reported', [0, 2], ids=['underreported', 'overreported'])
def test_detailed_skip_counter_mismatch_is_an_error(gate, tmp_path, reported):
    xml = tmp_path / 'report.xml'
    xml.write_text(f'<testsuite skipped="{reported}"><testcase name="test_x"><skipped/></testcase></testsuite>')
    with pytest.raises(ValueError, match='does not match testcase records'):
        gate.count_skips(xml)


@pytest.mark.parametrize('wrapper', [False, True], ids=['suite-root', 'suites-root'])
def test_nested_rollups_count_skipped_records_once(gate, tmp_path, wrapper):
    body = ('<testsuite skipped="2">'
            '<testsuite skipped="1"><testcase name="a"><skipped/></testcase></testsuite>'
            '<testsuite skipped="1"><testcase name="b"><skipped/></testcase></testsuite>'
            '</testsuite>')
    if wrapper:
        body = '<testsuites>' + body + '</testsuites>'
    xml = tmp_path / 'report.xml'
    xml.write_text(body)
    assert gate.count_skips(xml) == 2


def test_multiple_skip_phase_records_keep_their_count(gate, tmp_path):
    xml = tmp_path / 'report.xml'
    xml.write_text('<testsuite skipped="2"><testcase name="a"><skipped/><skipped/></testcase></testsuite>')
    assert gate.count_skips(xml) == 2


@pytest.mark.parametrize('write', [False, True], ids=['check', 'record-baseline'])
def test_invalid_report_cannot_pass_or_refresh_baseline(gate, tmp_path, monkeypatch, capsys, write):
    xml = tmp_path / 'report.xml'
    xml.write_text('<testsuite skipped="0"><testcase name="a"><skipped/></testcase></testsuite>')
    baseline = _baseline(tmp_path, {'lane-x': {'skips': 5, 'note': 'keep'}})
    before = baseline.read_bytes()
    argv = ['check_skip_budget.py', '--lane', 'lane-x', '--junit-xml', str(xml), '--baseline', str(baseline)]
    if write:
        argv.append('--write-baseline')
    monkeypatch.setattr('sys.argv', argv)
    assert gate.main() == 2
    assert 'does not match testcase records' in capsys.readouterr().err
    assert baseline.read_bytes() == before


@pytest.mark.parametrize('wrapper,expected', [(False, 7), (True, 11)],
                         ids=['suite-root', 'suites-root'])
def test_summary_only_nested_counters_keep_historical_behavior(gate, tmp_path, wrapper, expected):
    body = '<testsuite skipped="7"><testsuite skipped="4"/></testsuite>'
    if wrapper:
        body = '<testsuites>' + body + '</testsuites>'
    xml = tmp_path / 'summary.xml'
    xml.write_text(body)
    assert gate.count_skips(xml) == expected


def test_xml_parse_error_precedes_counter_validation(gate, tmp_path):
    xml = tmp_path / 'truncated.xml'
    xml.write_text('<testsuite skipped="bad"><testcase></testsuite>')
    with pytest.raises(ValueError, match='cannot read junit XML') as error:
        gate.count_skips(xml)
    assert isinstance(error.value.__cause__, gate.ET.ParseError)


@pytest.mark.parametrize('kind', ['parse', 'read', 'interrupt', 'exit'])
def test_reader_closes_owned_stream_on_parser_failure(gate, tmp_path, monkeypatch, kind):
    xml = tmp_path / 'report.xml'
    xml.write_text('<testsuite skipped="0"/>')
    opened = []
    primary = {'parse': gate.ET.ParseError('owned parse error'),
               'read': OSError('owned read error'),
               'interrupt': KeyboardInterrupt('owned interrupt'),
               'exit': SystemExit(9)}[kind]

    native_open = open

    def recording_open(path, mode):
        stream = native_open(path, mode)
        opened.append(stream)
        return stream

    def fail_parse(stream, *, events):
        assert not stream.closed
        assert events == ('start', 'end')
        raise primary

    parser = SimpleNamespace(**(vars(gate.ET) | {'iterparse': fail_parse}))
    monkeypatch.setattr(gate, 'ET', parser)
    monkeypatch.setattr(gate, 'open', recording_open, raising=False)
    expected = ValueError if kind in {'parse', 'read'} else type(primary)
    with pytest.raises(expected) as observed:
        gate.count_skips(xml)
    assert len(opened) == 1 and opened[0].closed
    if expected is ValueError:
        assert observed.value.__cause__ is primary
    else:
        assert observed.value is primary


@pytest.mark.parametrize('malformed', [False, True], ids=['valid', 'malformed'])
def test_borrowed_stream_is_not_closed(gate, malformed):
    body = b'<testsuite><testcase>' if malformed else b'<testsuite skipped="3"/>'
    with io.BytesIO(body) as stream:
        if malformed:
            with pytest.raises(ValueError, match='cannot read junit XML'):
                gate.count_skips(stream)
        else:
            assert gate.count_skips(stream) == 3
        assert not stream.closed


def test_string_filename_remains_supported(gate, tmp_path):
    xml = _junit(tmp_path, 'string-path.xml', skipped=3)
    assert gate.count_skips(str(xml)) == 3


@pytest.mark.parametrize('state', ['missing', 'malformed', 'recorded'])
def test_explicit_report_preserves_counts_without_baseline(gate, tmp_path, monkeypatch, capsys, state):
    first = _junit(tmp_path, 'first.xml', skipped=2)
    second = _junit(tmp_path, 'second.xml', skipped=3)
    baseline = tmp_path / 'unused.json'
    if state == 'malformed':
        baseline.write_text('{broken')
    elif state == 'recorded':
        baseline.write_text('{"ci-lint": {"skips": 0, "note": "keep"}}')
    before = baseline.read_bytes() if baseline.exists() else None
    def forbidden(*args, **kwargs):
        raise AssertionError('informational report touched baseline policy')
    monkeypatch.setattr(gate, 'load_baseline', forbidden)
    monkeypatch.setattr(gate, 'write_baseline', forbidden)
    rc, out = _run(gate, monkeypatch, capsys, [
        '--lane', 'ci-lint', '--junit-xml', str(first), '--junit-xml', str(second),
        '--baseline', str(baseline), '--report-only',
    ])
    assert rc == 0
    assert '5 skip(s)' in out and 'report only' in out and 'no budget enforced' in out
    assert '--write-baseline' not in out and 'NOTICE' not in out
    assert (baseline.read_bytes() if baseline.exists() else None) == before


@pytest.mark.parametrize('kind', ['missing', 'malformed', 'inconsistent'])
def test_informational_report_still_refuses_bad_xml(gate, tmp_path, monkeypatch, capsys, kind):
    xml = tmp_path / 'input.xml'
    if kind == 'malformed':
        xml.write_text('<broken')
    elif kind == 'inconsistent':
        xml.write_text('<testsuite skipped="0"><testcase name="a"><skipped/></testcase></testsuite>')
    monkeypatch.setattr(gate, 'load_baseline', lambda *args: pytest.fail('baseline read after report error'))
    rc, out = _run(gate, monkeypatch, capsys, ['--lane', 'ci-lint', '--junit-xml', str(xml), '--report-only'])
    assert rc == 2
    assert 'report only' not in out


@pytest.mark.parametrize('conflict', ['--full', '--write-baseline'])
def test_report_mode_cannot_mix_with_enforcement_or_recording(gate, tmp_path, monkeypatch, conflict):
    xml = _junit(tmp_path, 'input.xml', skipped=1)
    baseline = _baseline(tmp_path, {'lane-x': {'skips': 0}})
    before = baseline.read_bytes()
    monkeypatch.setattr('sys.argv', ['check_skip_budget.py', '--lane', 'lane-x',
                                  '--junit-xml', str(xml), '--baseline', str(baseline),
                                  '--report-only', conflict])
    with pytest.raises(SystemExit) as caught:
        gate.main()
    assert caught.value.code == 2
    assert baseline.read_bytes() == before
